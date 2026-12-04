# tunnelspot

[![tests](https://github.com/subnetsmith/tunnelspot/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/tunnelspot/actions/workflows/ci.yml)

Reads a Pi-hole or dnsmasq query log and flags domains that get many unique, long, random-looking subdomains, which is what DNS tunnels and many malware beacons look like.

## Install

```
pipx install git+https://github.com/subnetsmith/tunnelspot
```

Python 3.9 or newer. No other dependencies.

## Use

The sample in `sample/pihole.log` is made up: normal browsing, a CDN with hashed names, and one machine sending data out through TXT queries.

```
$ tunnelspot sample/pihole.log
Read 521 lines, 260 queries, 5 parent domains

  PARENT                   QUERIES UNIQUE   LEN  BITS TXT%  TOP CLIENT       WHY
  tunnel.example                51     51  42.0  4.36  100  192.168.50.77    random-looking, long names, mostly TXT/NULL

tunnel.example: Nov 29 19:00:18 to Nov 29 19:45:03, 1 client(s)
  e.g. 4k4tuzcddqso4tunitw3n4e35v5nawot7dwcdb62.t.tunnel.example
```

`UNIQUE` is the number of different subdomains, `LEN` their mean length, `BITS` their mean entropy per character (English words are near 3, random base32 near 5). Exit code 1 means something was flagged.

`--all` also shows domains that had many unique names but were not flagged, so you can see why:

```
$ tunnelspot --all sample/pihole.log
Read 521 lines, 260 queries, 5 parent domains

  PARENT                   QUERIES UNIQUE   LEN  BITS TXT%  TOP CLIENT       WHY
  tunnel.example                51     51  42.0  4.36  100  192.168.50.77    random-looking, long names, mostly TXT/NULL
  example.net                   78     22  10.4  2.97    0  192.168.50.20    -

tunnel.example: Nov 29 19:00:18 to Nov 29 19:45:03, 1 client(s)
  e.g. 4k4tuzcddqso4tunitw3n4e35v5nawot7dwcdb62.t.tunnel.example
```

Read from a pipe with `-`. Without the tunnelling machine the log is clean (exit code 0):

```
$ grep -v 192.168.50.77 sample/pihole.log | tunnelspot -
Read 470 lines, 209 queries, 4 parent domains
Nothing looks like tunnelling.
```

On a Pi-hole: `tunnelspot /var/log/pihole/pihole.log /var/log/pihole/pihole.log.1`. Rotated `.gz` logs work too.

Options: `--min-unique N` (default 20), `--min-entropy BITS` (default 3.5), `--min-length N` (default 30), `--ignore DOMAIN` (repeatable; skips that domain and everything under it, for a CDN you trust), `--all`.

Exit codes: 0 nothing flagged, 1 something flagged, 3 no query lines or a file could not be read. So it fits in a cron job.

## Why it's useful

Pi-hole shows you top domains and top clients, but a tunnel spreads its traffic over thousands of different names, so it never reaches a top list. Counting unique names per domain catches it.
It reads the log you already have, so there is nothing to install on the network.

## Limits

- Reads log files only. It does not block anything or send any packets.
- Needs query logging on (`log-queries` in dnsmasq; on by default in Pi-hole).
- A slow tunnel with fewer than `--min-unique` names in the log is not judged.
- Some CDNs and anti-virus lookups use hashed names and can be flagged. Check them, then pass `--ignore`.
- Knows only a short list of two-part country suffixes (`co.uk`, `com.au` and a few more), not the full Public Suffix List.
- Does not read Pi-hole's FTL database or journald, only the text log.

## Run the tests

```
pip install pytest
pytest
```

Only use on networks you own or have permission to monitor.
