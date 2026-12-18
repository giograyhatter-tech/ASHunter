<p align="center">
  <img src="docs/img/logo.png" alt="ASHunter gopher" width="220">
</p>

<h1 align="center">ASHunter</h1>

<p align="center">
  Map and monitor the Internet-facing infrastructure of an Autonomous System, from the outside.<br>
  Find the machines in your AS that should not be there.
</p>

<p align="center">
  <a href="https://github.com/giograyhatter-tech/ASHunter/actions/workflows/ci.yml"><img src="https://github.com/giograyhatter-tech/ASHunter/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/giograyhatter-tech/ASHunter/releases"><img src="https://img.shields.io/github/v/release/giograyhatter-tech/ASHunter" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT"></a>
</p>

---

ASHunter imports the prefixes of an AS, probes every IP exactly once, discards
replies that come from firewalls instead of real hosts, and keeps a clean list of
alive machines per prefix on disk, with their metadata next to it. It runs as a
service, follows your crontab-style schedules, resumes after crashes and keeps a
history of what appeared and disappeared.

## Features

- **msfconsole-style console**: run `ashunter` and you are in. Tab completion,
  `use AS64500` context, `set`/`setg` options. Every command also works one-shot
  from bash (`ashunter status`).
- **AS cases**: `as add AS64500` creates the case and imports its prefixes from
  RIPEstat and RADB. It never starts a scan on its own. `as del` wipes the case
  completely (database rows, folders, history) in one go.
- **Manual ranges** when sources fail: `prefix add`, or `prefix import file.txt`
  with CIDRs, single IPs or `a-b` ranges, even pasted from a web page.
- **Matryoshka layout**: nested prefixes become nested folders, and every IP is
  probed once and listed once, in the most specific prefix that contains it.
- **Liveness probing** with ICMP echo, SYN to configurable ports and a bare ACK
  (hand-built raw packets, as root), recording TTL, RTT, TCP window and options.
- **Firewall heuristics** before an IP counts as alive: a random canary port and
  saturated /24 blocks answering with identical TCP signatures.
- **Egress auto-detection**: full raw mode on a direct link; automatic reduced
  mode (TCP connect) when traffic leaves through SOCKS5/Tor/proxychains; refuses
  to scan when there is no egress (fail-closed).
- **Resilient**: progress is checkpointed; a crash or reboot resumes the scan
  where it stopped. `scan stop` / `scan resume` at will.
- **Always-on service** (systemd) with crontab scheduling: `schedule add 30 2 * * 1-5`,
  `@daily`, `@every 6h`, or `schedule edit` to edit everything like `crontab -e`.
- **History and diffs** between scans, plus a `changes.log` of every `+IP`/`-IP`.
- **Standard formats**: `alives.txt` (one IP per line), `metadata.json`, and an
  nmap-format `nmap.xml` that Metasploit imports with `db_import`. SQLite database.

## Install

On Kali / Debian / Ubuntu (amd64, arm64, 386, armv7):

```bash
curl -fsSL https://raw.githubusercontent.com/giograyhatter-tech/ASHunter/main/install.sh | sudo bash
```

This installs the release binary to `/usr/local/bin/ashunter`, verifies its
checksum and enables the `ashunter` systemd service. No Docker, no runtime
dependencies.

Other options:

```bash
# a specific version
curl -fsSL https://raw.githubusercontent.com/giograyhatter-tech/ASHunter/main/install.sh | sudo ASHUNTER_VERSION=v1.0.0 bash

# build from source (installs Go if missing)
curl -fsSL https://raw.githubusercontent.com/giograyhatter-tech/ASHunter/main/install.sh | sudo ASHUNTER_FROM_SOURCE=1 bash

# from a clone
git clone https://github.com/giograyhatter-tech/ASHunter && cd ASHunter && sudo make install
```

Uninstall with `sudo ./uninstall.sh` (add `--purge` to also delete results and database).

## Quick start

```text
$ sudo ashunter
ashunter > as add AS64500 "Example network"
AS64500 created. Querying prefix sources...
  ripe  6 prefixes
  radb  4 prefixes
  + 203.0.113.0/24
  + 203.0.113.128/25
Prefixes: +2 -0 · total 2 · 256 IPs
No scan has been started. When ready: scan
ashunter(AS64500) > scan
Scan #1 for AS64500 started · Ctrl+C sends it to the background
[AS64500 #1] pass 1/2 ████████████░░░░░░░░░░░░  52% 133/256 · 1998 pps · alive 41 · fw 0 · ETA 00:01
ashunter(AS64500) > schedule add 30 2 * * 1-5
Schedule #1: AS64500 '30 2 * * 1-5' · next run 2026-12-21 02:30
ashunter(AS64500) > status
```

Type `help` in the console for every command, and `help <command>` for details.

## Results on disk

Each IP appears in exactly one `alives.txt`: the one of the most specific prefix
that contains it. To use the whole AS, glob it:

```bash
cat /usr/share/ASHunter/AS64500/**/alives.txt        # bash: shopt -s globstar
nmap -sV -iL <(find /usr/share/ASHunter/AS64500 -name alives.txt -exec cat {} +)
```

```text
/usr/share/ASHunter/
└── AS64500/
    ├── nmap.xml              # msf> db_import /usr/share/ASHunter/AS64500/nmap.xml
    ├── changes.log           # 2026-12-18T02:30:12Z +203.0.113.7 run=3
    ├── _history/             # per scan: snapshot.txt, diff.txt, stats.json
    └── 203.0.113.0_24/
        ├── alives.txt        # IPs of the /24 that are not in any sub-prefix
        ├── metadata.json     # TTL, RTT, OS guess, open/closed ports, reasons, first seen
        └── 203.0.113.128_25/
            ├── alives.txt
            └── metadata.json
```

Files are written live during a scan (atomically, only when they change), so
they can be read at any time.

The database (`/var/lib/ashunter/ashunter.db`) is plain SQLite:

```bash
sqlite3 /var/lib/ashunter/ashunter.db "SELECT ip, reason FROM results WHERE verdict='alive' LIMIT 10"
```

## How liveness is decided

| Probe | Alive evidence |
|---|---|
| ICMP echo | echo reply (strong, never discarded) |
| SYN to `ports` | SYN-ACK (open) or RST (closed): both mean a host exists |
| ACK to `ackport` | RST: a host exists even with the port closed |
| SYN to canary port | SYN-ACK means *something answers on any port* → TCP evidence discarded |

On top of that, if almost every IP of a /24 answers with the very same TCP
signature (states, TTL, window, options), the block is treated as a firewall
answering for everyone (`fw.ratio`, `fw.minsample`). IPs with TCP-only evidence
in a /24 stay pending until the block has a big enough sample, so the live files
never list firewall ghosts. ICMP vs TCP hop-count mismatches are flagged as a
possible middlebox in the metadata.

## Egress modes

| Mode | When | Probes |
|---|---|---|
| `raw` | ICMP/SYN reach the Internet directly (root) | ICMP, SYN, ACK, canary; TTL and RTT |
| `socks` | a SOCKS5 proxy is configured or detected (`ALL_PROXY`, proxychains, Tor 9050/9150) | TCP connect through the proxy; the proxy reply tells *refused* from *unreachable* |
| `direct` | TCP gets out but raw does not (transparent proxy) | TCP connect |

`egress auto` (default) picks the first mode that works and refuses to scan if
none does. Force one with `setg egress socks5://127.0.0.1:9050`. Run `egress`
in the console to re-detect and check whether you exit through Tor.

## Options

`show options` lists them with their effective value. `set` applies to the
selected AS, `setg` globally.

| Option | Default | Meaning |
|---|---|---|
| `rate` | 2000 | packets/s (raw) or connections/s (connect) |
| `ports` | 80,443,22 | TCP ports probed |
| `ackport` | 80 | ACK probe port (empty disables it) |
| `icmp` | on | ICMP echo |
| `canary` | auto | canary port: auto, a port, or off |
| `retries` | 2 | passes; later passes only re-probe silent IPs |
| `wait` | 2s | wait for late replies (raw) |
| `timeout` | 3s | per connection (connect/socks) |
| `threads` | 200 | concurrent connections (connect/socks) |
| `egress` | auto | auto, raw, direct or socks5://host:port |
| `fw.ratio` | 0.95 | share of a /24 answering identically to call it a firewall |
| `fw.minsample` | 64 | settled IPs of a /24 before deciding |
| `sources` | ripe,radb | prefix sources |

## Scheduling

```text
schedule add 30 2 * * 1-5 AS64500     # weekdays at 02:30
schedule add @every 6h                 # selected AS, every 6 hours
schedule edit                          # edit all schedules like crontab -e
schedule off 2 · schedule on 2 · schedule del 2
auto off                               # pause every automatic scan
```

## Building

Requires Go 1.22+. Pure Go, no cgo.

```bash
make build   # bin/ashunter
make test
```

## Legal

Only scan networks you own or are explicitly authorized to test.

## Credits

The ASHunter mascot is based on the Go gopher, originally designed by
[Renée French](https://reneefrench.blogspot.com/) and licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

## License

[MIT](LICENSE)
