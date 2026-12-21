import gzip
import json
import random

import tunnelspot
from tunnelspot import entropy, main, read_log, reasons, split_name


def line(name, qtype="A", client="192.168.50.20", ts="Nov 29 19:00:01"):
    return f"{ts} dnsmasq[812]: query[{qtype}] {name} from {client}\n"


def tunnel_lines(n=30, seed=1):
    r = random.Random(seed)
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    return [line("".join(r.choice(alphabet) for _ in range(40)) + ".t.tunnel.example", "TXT")
            for _ in range(n)]


def test_split_name():
    assert split_name("www.example.com") == ("example.com", "www")
    assert split_name("a.b.example.co.uk") == ("example.co.uk", "a.b")
    assert split_name("example.com") == ("example.com", "")


def test_entropy():
    assert entropy("") == 0.0
    assert entropy("aaaa") == 0.0
    assert abs(entropy("abcd") - 2.0) < 1e-9


def test_tunnel_is_flagged_and_normal_is_not():
    normal = [line(f"www{i % 3}.example.com") for i in range(50)]
    parents, read, queries = read_log(tunnel_lines() + normal)
    assert (read, queries) == (80, 80)
    assert reasons(parents["tunnel.example"], 20, 3.5, 30) == [
        "random-looking", "long names", "mostly TXT/NULL"]
    assert reasons(parents["example.com"], 20, 3.5, 30) == []


def test_few_unique_names_are_never_judged():
    parents, _, _ = read_log(tunnel_lines(n=5))
    assert reasons(parents["tunnel.example"], 20, 3.5, 30) == []


def test_bad_lines_are_skipped():
    bad = [
        "not a log line\n",
        line("evil\x1b[31m.example.com"),          # escape code in the name
        line("www.example.com", client="$(rm -rf)"),  # junk client
        line("a" * 3000 + ".example.com"),          # over-long line
        line("20.50.168.192.in-addr.arpa", "PTR"),  # reverse lookup
        "Nov 29 19:00:01 dnsmasq[812]: forwarded www.example.com to 192.0.2.53\n",
    ]
    parents, read, queries = read_log(bad)
    assert read == 6 and queries == 0 and parents == {}


def test_ignore_covers_subdomains():
    parents, _, _ = read_log(tunnel_lines(), ignore=["tunnel.example"])
    assert parents == {}


def test_main_exit_codes(tmp_path, capsys):
    log = tmp_path / "pihole.log.gz"
    with gzip.open(log, "wt") as fh:
        fh.writelines(tunnel_lines())
    assert main([str(log)]) == 1
    assert "tunnel.example" in capsys.readouterr().out

    assert main([str(log), "--ignore", "tunnel.example"]) == 3  # nothing left to read
    assert main([str(tmp_path / "missing.log")]) == 3

    clean = tmp_path / "clean.log"
    clean.write_text(line("www.example.com"))
    assert main([str(clean)]) == 0


def test_bad_ignore_is_rejected(tmp_path):
    clean = tmp_path / "clean.log"
    clean.write_text(line("www.example.com"))
    try:
        main([str(clean), "--ignore", "../etc"])
    except SystemExit as e:
        assert e.code == 2
    else:
        raise AssertionError("bad --ignore was accepted")


def test_version():
    assert tunnelspot.__version__ == "0.2.0"


TUNNEL = "4k4tuzcddqso4tunitw3n4e35v5nawot7dwcdb62.t.tunnel.example"


def test_real_log_formats_are_read():
    # Formats taken from dnsmasq's log_query() and syslog copies of it.
    forms = [
        f"Dec  1 19:00:01 dnsmasq[812]: query[TXT] {TUNNEL} from 192.168.50.77",
        # Pi-hole misc.extraLogging / log-queries=extra and =proto
        f"Dec 21 19:00:01 dnsmasq[812]: 17 192.168.50.77/53311 query[TXT] {TUNNEL} from 192.168.50.77",
        f"Dec 21 19:00:01 dnsmasq[812]: UDP 17 192.168.50.77/53311 query[TXT] {TUNNEL} from 192.168.50.77",
        f"Dec 21 19:00:01 dnsmasq[812]: query[type=65] {TUNNEL} from 192.168.50.77",
        f"Dec 21 19:00:01 router dnsmasq[812]: query[TXT] {TUNNEL} from 192.168.50.77",
        f"2026-12-21T19:00:01.123456+00:00 router dnsmasq[812]: query[TXT] {TUNNEL} from 192.168.50.77",
        f"Sun Dec 21 19:00:01 2026 daemon.info dnsmasq[812]: query[TXT] {TUNNEL} from fd00::77",
    ]
    for f in forms:
        parents, _, queries = read_log([f])
        assert queries == 1 and "tunnel.example" in parents, f


def test_short_hashed_cdn_names_are_not_flagged():
    # d<15 random chars>.cloudfront.net is random-looking but short and type A.
    r = random.Random(2)
    a = "abcdefghijklmnopqrstuvwxyz0123456789"
    lines = [line("d" + "".join(r.choice(a) for _ in range(15)) + ".cloudfront.net")
             for _ in range(60)]
    parents, _, _ = read_log(lines)
    p = parents["cloudfront.net"]
    assert p.mean_entropy() >= 3.5
    assert reasons(p, 20, 3.5, 30) == []


def test_flagged_output_has_fix_lines_and_no_colour_when_piped(tmp_path, capsys):
    log = tmp_path / "pihole.log"
    log.write_text("".join(tunnel_lines()))
    assert main([str(log)]) == 1
    out = capsys.readouterr().out
    assert "pihole --wild tunnel.example" in out
    assert "local=/tunnel.example/" in out
    assert "\033[" not in out  # capsys is not a terminal


def test_json(tmp_path, capsys):
    log = tmp_path / "pihole.log"
    log.write_text("".join(tunnel_lines()))
    assert main([str(log), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    (row,) = data["results"]
    assert row["parent"] == "tunnel.example" and row["flagged"]
    assert row["fix"][1].endswith("pihole --wild tunnel.example")


def test_no_arguments_reads_default_places(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(tunnelspot, "DEFAULT_LOGS", ("pihole.log",))
    assert main([]) == 3
    assert "no query log found" in capsys.readouterr().err

    (tmp_path / "pihole.log").write_text("".join(tunnel_lines()))
    assert main([]) == 1
    assert "Reading pihole.log" in capsys.readouterr().out
