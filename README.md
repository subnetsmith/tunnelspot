# tunnelspot

[![tests](https://github.com/subnetsmith/tunnelspot/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/tunnelspot/actions/workflows/ci.yml)

Reads a Pi-hole or dnsmasq query log and flags domains that get many unique, long, random-looking subdomains, which is what DNS tunnels and many malware beacons look like.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-dark.svg">
  <img alt="Terminal: tunnelspot sample/pihole.log, with its real output on the included sample: one machine sends data out through TXT queries to tunnel.example" src="docs/demo-light.svg">
</picture>

## Install

```
pipx install git+https://github.com/subnetsmith/tunnelspot
```

Python 3.9 or newer. No other dependencies.

## Use

On a Pi-hole, run it with no arguments. It reads `/var/log/pihole/pihole.log`, then `/var/log/pihole.log` and `/var/log/dnsmasq.log`, then `./pihole.log` (and the `.1` copy of each), and says which files it read:

```
sudo tunnelspot
```

The sample in `sample/pihole.log` is made up: normal browsing, a CDN with hashed names, and one machine sending data out through TXT queries. The picture above is its output. Each flagged domain ends with what to do: find the machine, block the domain (`pihole --wild`, or `local=/domain/` in plain dnsmasq), or ignore it if you trust it.

`UNIQUE` is the number of different subdomains, `LEN` their mean length, `BITS` their mean entropy per character (English words are near 3, random base32 near 5). Exit code 1 means something was flagged.

`--all` also shows domains that had many unique names but were not flagged, so you can see why:

```
$ tunnelspot --all sample/pihole.log
Read 521 lines, 260 queries, 5 parent domains

  PARENT                   QUERIES UNIQUE   LEN  BITS TXT%  TOP CLIENT       WHY
  tunnel.example                51     51  42.0  4.36  100  192.168.50.77    random-looking, long names, mostly TXT/NULL
  example.net                   78     22  10.4  2.97    0  192.168.50.20    -
...
```

Read from a pipe with `-`. Without the tunnelling machine the log is clean (exit code 0):

```
$ grep -v 192.168.50.77 sample/pihole.log | tunnelspot -
Read 470 lines, 209 queries, 4 parent domains
Nothing looks like tunnelling.
```

`--json` prints the same result for scripts, with the fix lines in a `fix` list:

```
$ tunnelspot --json sample/pihole.log
{
  "files": [
    "sample/pihole.log"
  ],
  "lines": 521,
  "queries": 260,
  "parents": 5,
  "results": [
    {
      "parent": "tunnel.example",
      "flagged": true,
...
```

Options: `--min-unique N` (default 20), `--min-entropy BITS` (default 3.5), `--min-length N` (default 30), `--ignore DOMAIN` (repeatable; skips that domain and everything under it, for a CDN you trust), `--all`, `--json`. Rotated `.gz` logs work too. Colour only shows at a terminal; set `NO_COLOR=1` to turn it off.

Exit codes: 0 nothing flagged, 1 something flagged, 3 no query lines or a file could not be read. So it fits in a cron job.

## Why it's useful

Pi-hole shows you top domains and top clients, but a tunnel spreads its traffic over thousands of different names, so it never reaches a top list. Counting unique names per domain catches it.
It reads the log you already have, so there is nothing to install on the network.

## How it works

- It reads dnsmasq's `query[TYPE] name from client` lines. That includes Pi-hole's extra logging (`UDP 17 192.168.50.20/53311 query[A] ...`), unnamed types (`query[type=65]`), and syslog copies with a hostname or ISO / OpenWrt timestamps.
- It cuts each name into the domain someone had to register (`tunnel.example`, `example.co.uk`) and the part to its left, which the owner can fill with any data.
- For each registered domain it counts unique subdomains, their mean length, their Shannon entropy (how random the letters are) and the share of TXT/NULL queries, which carry the most data back.
- A domain is flagged only when its names look random and are also long or mostly TXT/NULL. Random alone is not enough, because CDNs use short hashed names too.

## Limits

- Reads log files only. It does not block anything or send any packets.
- Needs query logging on (`log-queries` in dnsmasq; on by default in Pi-hole).
- A slow tunnel with fewer than `--min-unique` names in the log is not judged. A tunnel that uses short names and only A queries is not flagged.
- Some anti-virus and reputation lookups use long hashed names and can be flagged. Check them, then pass `--ignore`.
- Knows only a short list of two-part country suffixes (`co.uk`, `com.au` and a few more), not the full Public Suffix List.
- Does not read Pi-hole's FTL database or journald, only the text log.

## Run the tests

```
pip install pytest
pytest
```

Only use on networks you own or have permission to monitor.
