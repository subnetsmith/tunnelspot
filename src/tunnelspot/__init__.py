"""tunnelspot: flag DNS tunnelling patterns in a Pi-hole / dnsmasq query log.

DNS tunnels and many malware beacons hide data in the subdomain part of a name,
e.g. "mzxw6ytboi4dgnzt.t.example.net". That shows up in a query log as one
parent domain getting lots of *unique*, *long*, *random-looking* subdomains,
often with TXT or NULL queries (they carry the most data back). Normal sites
reuse a handful of names, so counting unique subdomains per parent separates
the two well.
"""

import argparse
import gzip
import json
import os
import math
import re
import sys
from collections import Counter
from dataclasses import dataclass, field

__version__ = "0.2.0"

# dnsmasq (and Pi-hole's pihole.log) query line:
# "Nov 29 19:00:01 dnsmasq[812]: query[A] www.example.com from 192.168.50.20"
# Also seen in real logs, so also accepted:
# - Pi-hole's misc.extraLogging / dnsmasq log-queries=extra|proto put a query id
#   and source port first: "dnsmasq[812]: UDP 17 192.168.50.20/53311 query[A] ..."
# - types dnsmasq has no name for are logged as "query[type=65]"
# - syslog copies add a hostname, or use ISO / OpenWrt logread timestamps.
QUERY_RE = re.compile(
    r"^(?P<ts>[\w:.+-]+(?: +[\w:.+-]+)*?)(?: +[\w.-]+)?? +\S*?dnsmasq\[\d+\]: "
    r"(?:(?:TCP |UDP )?\d+ (?:\S+/\d+ )?)?"
    r"query\[(?P<qtype>[A-Za-z0-9=]+)\] (?P<name>\S+) from (?P<client>\S+)$"
)
# Only these characters are allowed through to the report, so a crafted name
# in the log cannot inject terminal escape codes into the output.
NAME_RE = re.compile(r"^[a-z0-9_-]+(\.[a-z0-9_-]+)+$")
CLIENT_RE = re.compile(r"^[0-9a-fA-F:.]{2,45}$")
MAX_LINE = 2048  # a DNS name is at most 253 chars; longer lines are junk

# Reverse lookups and local names are noisy by design and never tunnels here.
SKIP_SUFFIXES = (".in-addr.arpa", ".ip6.arpa", ".local", ".lan", ".home.arpa")

# shortcut: a tiny list of two-part public suffixes instead of the full Public
# Suffix List; upgrade to the PSL if you see wrong parents for other countries.
TWO_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.nz", "co.jp", "com.br", "co.in", "co.za", "com.cn",
}

# Query types tunnels like: TXT and NULL carry the most bytes per answer.
DATA_QTYPES = {"TXT", "NULL", "ANY"}


def split_name(name):
    """Return (parent, subdomain) for a lowercased DNS name.

    The parent is the registrable domain ("example.net", or "example.co.uk"),
    because that is what the tunnel's owner has to buy and control; everything
    to its left is free for them to fill with data.
    """
    labels = name.split(".")
    keep = 3 if ".".join(labels[-2:]) in TWO_PART_SUFFIXES else 2
    if len(labels) <= keep:
        return name, ""
    return ".".join(labels[-keep:]), ".".join(labels[:-keep])


def entropy(text):
    """Shannon entropy in bits per character. Random base32 is near 5, words near 3."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


@dataclass
class Parent:
    queries: int = 0
    data_queries: int = 0
    subs: set = field(default_factory=set)
    clients: Counter = field(default_factory=Counter)
    first: str = ""
    last: str = ""

    def mean_len(self):
        return sum(len(s) for s in self.subs) / len(self.subs) if self.subs else 0.0

    def mean_entropy(self):
        # Dots are structure, not data, so leave them out of the measure.
        if not self.subs:
            return 0.0
        return sum(entropy(s.replace(".", "")) for s in self.subs) / len(self.subs)


def read_log(lines, ignore=()):
    """Group query lines by parent domain. Returns (parents, lines_read, queries)."""
    parents = {}
    read = queries = 0
    for raw in lines:
        read += 1
        if len(raw) > MAX_LINE:
            continue
        m = QUERY_RE.match(raw.rstrip("\r\n"))
        if not m:
            continue
        name = m["name"].lower().rstrip(".")
        client = m["client"]
        if not NAME_RE.match(name) or not CLIENT_RE.match(client):
            continue
        if name.endswith(SKIP_SUFFIXES):
            continue
        parent, sub = split_name(name)
        if any(parent == d or parent.endswith("." + d) for d in ignore):
            continue
        queries += 1
        p = parents.setdefault(parent, Parent(first=m["ts"]))
        p.queries += 1
        p.last = m["ts"]
        p.clients[client] += 1
        if m["qtype"] in DATA_QTYPES:
            p.data_queries += 1
        if sub:
            p.subs.add(sub)
    return parents, read, queries


def reasons(p, min_unique, min_entropy, min_len):
    """Why a parent looks like a tunnel; an empty list means it does not.

    Random-looking names alone are not enough: CDNs and video servers use short
    hashed names too (d1x2y3z4.cloudfront.net). A tunnel wants bandwidth, so it
    also needs long names or TXT/NULL answers.
    """
    if len(p.subs) < min_unique or p.mean_entropy() < min_entropy:
        return []
    why = ["random-looking"]
    if p.mean_len() >= min_len:
        why.append("long names")
    if p.data_queries * 2 >= p.queries:
        why.append("mostly TXT/NULL")
    return why if len(why) > 1 else []


def fix_lines(parent, client):
    """The commands to run for a flagged parent: find, block, or allow it."""
    return [
        f"Check what on {client} sends these queries.",
        f"Block it on Pi-hole:  pihole --wild {parent}",
        f"Or in dnsmasq.conf:   local=/{parent}/   (never forward it, then restart dnsmasq)",
        f"Known and trusted?    tunnelspot --ignore {parent}",
    ]


def open_input(path):
    """Open a log file, a .gz rotated log, or '-' for stdin, as text."""
    if path == "-":
        return sys.stdin
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def positive_int(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


# Where the query log really lives, in the order to try: Pi-hole v5.x and v6,
# old Pi-hole, plain dnsmasq with log-facility, then the current folder.
DEFAULT_LOGS = (
    "/var/log/pihole/pihole.log",
    "/var/log/pihole.log",
    "/var/log/dnsmasq.log",
    "pihole.log",
)


def find_logs():
    """The default logs that exist, each followed by its first rotated copy."""
    found = []
    for path in DEFAULT_LOGS:
        for candidate in (path, path + ".1"):
            if os.path.isfile(candidate):
                found.append(candidate)
    return found


def use_colour(stream):
    # Colour only for a person at a terminal; https://no-color.org says any
    # non-empty NO_COLOR turns it off.
    return stream.isatty() and not os.environ.get("NO_COLOR")


def report_rows(parents, args):
    rows = []
    for name, p in parents.items():
        why = reasons(p, args.min_unique, args.min_entropy, args.min_length)
        if why or (args.all and len(p.subs) >= args.min_unique):
            rows.append((name, p, why))
    rows.sort(key=lambda r: (not r[2], -len(r[1].subs), r[0]))
    return rows


def as_json(paths, read, queries, parents, rows):
    out = {"files": paths, "lines": read, "queries": queries,
           "parents": len(parents), "results": []}
    for name, p, why in rows:
        client = p.clients.most_common(1)[0][0]
        out["results"].append({
            "parent": name,
            "flagged": bool(why),
            "why": why,
            "queries": p.queries,
            "unique_subdomains": len(p.subs),
            "mean_length": round(p.mean_len(), 1),
            "mean_bits": round(p.mean_entropy(), 2),
            "txt_percent": round(100 * p.data_queries / p.queries),
            "top_client": client,
            "clients": len(p.clients),
            "first": p.first,
            "last": p.last,
            "example": max(sorted(p.subs), key=len) + "." + name if p.subs else name,
            "fix": fix_lines(name, client) if why else [],
        })
    return json.dumps(out, indent=2)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="tunnelspot",
        description="Flag DNS tunnelling patterns in a Pi-hole / dnsmasq query log. "
                    "With no files it reads " + ", ".join(DEFAULT_LOGS[:3]) + " or ./pihole.log.",
    )
    ap.add_argument("logs", nargs="*", help="log files (.gz ok), or - for stdin")
    ap.add_argument("--min-unique", type=positive_int, default=20,
                    help="unique subdomains a parent needs before it is judged (default 20)")
    ap.add_argument("--min-entropy", type=float, default=3.5,
                    help="mean bits per character counted as random (default 3.5)")
    ap.add_argument("--min-length", type=positive_int, default=30,
                    help="mean subdomain length counted as long (default 30)")
    ap.add_argument("--ignore", action="append", default=[], metavar="DOMAIN",
                    help="skip this domain and everything under it (repeatable)")
    ap.add_argument("--all", action="store_true",
                    help="also list parents with many unique subdomains that were not flagged")
    ap.add_argument("--json", action="store_true", help="print the result as JSON")
    ap.add_argument("--version", action="version", version=f"tunnelspot {__version__}")
    args = ap.parse_args(argv)

    ignore = [d.lower().strip(".") for d in args.ignore]
    for d in ignore:
        if not NAME_RE.match(d):
            ap.error(f"--ignore needs a domain like example.com, got {d!r}")

    paths = args.logs or find_logs()
    if not paths:
        print("tunnelspot: no query log found. Looked in: " + ", ".join(DEFAULT_LOGS),
              file=sys.stderr)
        print("Try: tunnelspot /path/to/pihole.log   (needs log-queries on in dnsmasq;"
              " Pi-hole has it on by default)", file=sys.stderr)
        return 3

    def all_lines():
        for path in paths:
            with open_input(path) as fh:
                yield from fh

    try:
        parents, read, queries = read_log(all_lines(), ignore)
    except OSError as e:
        print(f"tunnelspot: cannot read {e.filename}: {e.strerror}", file=sys.stderr)
        return 3

    rows = report_rows(parents, args)
    flagged = any(why for _, _, why in rows)
    if args.json:
        print(as_json(paths, read, queries, parents, rows))
        return 3 if queries == 0 else (1 if flagged else 0)

    if not args.logs:
        print("Reading " + ", ".join(paths))
    print(f"Read {read} lines, {queries} queries, {len(parents)} parent domains")
    if queries == 0:
        print("No query lines to check. Is this a pihole.log / dnsmasq log with log-queries on?")
        return 3
    if not rows:
        print("Nothing looks like tunnelling.")
        return 0

    colour = use_colour(sys.stdout)
    red = "\033[31m" if colour else ""
    end = "\033[0m" if colour else ""

    print()
    print(f"  {'PARENT':<24} {'QUERIES':>7} {'UNIQUE':>6} {'LEN':>5} {'BITS':>5} "
          f"{'TXT%':>4}  {'TOP CLIENT':<16} WHY")
    for name, p, why in rows:
        client, _ = p.clients.most_common(1)[0]
        txt = round(100 * p.data_queries / p.queries)
        print(f"  {name:<24} {p.queries:>7} {len(p.subs):>6} {p.mean_len():>5.1f} "
              f"{p.mean_entropy():>5.2f} {txt:>4}  {client:<16} "
              f"{red + ', '.join(why) + end if why else '-'}")
    for name, p, why in rows:
        if why:
            client, _ = p.clients.most_common(1)[0]
            example = max(sorted(p.subs), key=len)  # sorted: same pick every run
            print(f"\n{red}{name}{end}: {p.first} to {p.last}, {len(p.clients)} client(s)")
            print(f"  e.g. {example}.{name}")
            for fix in fix_lines(name, client):
                print(f"  {fix}")
    return 1 if flagged else 0


if __name__ == "__main__":
    sys.exit(main())
