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
- **Fast liveness probe**: ICMP echo, SYN to a few configurable ports and a bare
  ACK, hand-built raw packets (as root). It only answers "does this IP respond?".
- **Firewall heuristics** before an IP counts as alive: a random canary port and
  saturated /24 blocks answering with identical TCP signatures.
- **Egress detection**: tells a direct link from a transparent Tor gateway, a
  SOCKS5 proxy and no connectivity. Behind a proxy it switches to a reduced
  TCP-connect probe; it never falls back to a direct connection on its own, and
  a scan stops if the egress changes or disappears.
- **Resilient**: progress is checkpointed; a crash or reboot resumes the scan
  where it stopped. `scan stop` / `scan resume` at will.
- **Always-on service** (systemd) with crontab scheduling: `schedule add 30 2 * * 1-5`,
  `@daily`, `@every 6h`, or `schedule edit` to edit everything like `crontab -e`.
- **History and diffs** between scans, plus a `changes.log` of every `+IP`/`-IP`.
- **Plain files**: `alives.txt` (one IP per line) with a `metadata.json` next to
  it, plus a SQLite database.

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

```text
/usr/share/ASHunter/
└── AS64500/
    ├── changes.log           # 2026-12-18T02:30:12Z +203.0.113.7 run=3
    ├── _history/             # per scan: snapshot.txt, diff.txt, stats.json
    └── 203.0.113.0_24/
        ├── alives.txt        # IPs of the /24 that are not in any sub-prefix
        ├── metadata.json     # per IP: why it counts as alive, confidence, first seen
        └── 203.0.113.128_25/
            ├── alives.txt
            └── metadata.json
```

Each IP appears in exactly one `alives.txt`: the one of the most specific prefix
that contains it. To get every alive IP of the AS in one list:

```bash
find /usr/share/ASHunter/AS64500 -name alives.txt -exec cat {} +
```

`metadata.json` of a prefix:

```json
{
  "prefix": "203.0.113.0/24",
  "asn": "AS64500",
  "children": ["203.0.113.128/25"],
  "scan": { "run_id": 3, "status": "done", "egress": "direct (raw)", "reduced_mode": false },
  "total_ips": 256,
  "alive": 2,
  "filtered": 1,
  "hosts": {
    "203.0.113.7":  { "confidence": "high",   "reason": "icmp echo; tcp open 443", "first_seen": "2026-12-18T02:30:12Z" },
    "203.0.113.20": { "confidence": "medium", "reason": "RST on 80",               "first_seen": "2026-12-18T02:30:14Z" }
  },
  "filtered_hosts": { "203.0.113.99": "canary port open: something answers on any port" }
}
```

Files are written live during a scan (atomically, only when they change), so
they can be read at any time.

The database (`/var/lib/ashunter/ashunter.db`) is plain SQLite:

```bash
sqlite3 /var/lib/ashunter/ashunter.db "SELECT ip, reason FROM results WHERE verdict='alive' LIMIT 10"
```

## Going further with nmap

ASHunter only tells which IPs respond. For services, `nmap` in the console
prepares an nmap run on the alive IPs of the AS (or of one prefix), with input
and output already in place, and lets the service run it:

```text
ashunter(AS64500) > nmap 203.0.113.0/24
[*] Input   42 IPs of AS64500 203.0.113.0/24 → /usr/share/ASHunter/AS64500/203.0.113.0_24/_nmap/20261218-103000/targets.txt
[*] Output  /usr/share/ASHunter/AS64500/203.0.113.0_24/_nmap/20261218-103000 (part 1)
[*] Egress  direct (raw) · exit 198.51.100.7
[*] Suggested command below: change or add flags and press Enter to run it. An empty line cancels.
nmap> nmap -sV -Pn -n -iL .../targets.txt -oA .../part1█
```

The command is only a suggestion, already typed in: edit it (`-p-`, `-sC`,
`--top-ports 100`...) and press Enter. nmap's output is shown live; Ctrl+C only
detaches, nmap keeps running in the service (`nmap watch`, `nmap stop`,
`nmap list`).

nmap does not save what it gathered when it dies halfway (network loss, kill,
reboot): its XML is left unfinished. ASHunter reads what nmap left after every
attempt:

- the XML has `<finished exit="success">` → the run is complete;
- otherwise the hosts nmap did close are kept, the rest become pending, and
  `nmap resume` runs the same command (with your flags) on the pending IPs
  only, as `part2`, `part3`...;
- if the egress changes or drops during the run (Tor stopped, kill switch),
  ASHunter stops nmap and also drops the hosts finished after the last good
  egress check, since nmap would have seen them all filtered.

Every finished host of every part is merged into one valid `nmap.xml`, and
`_nmap/latest` points to the last run:

```text
msf6 > db_import /usr/share/ASHunter/AS64500/203.0.113.0_24/_nmap/latest/nmap.xml
```

A run folder holds `targets.txt`, `partN.{xml,nmap,gnmap}`, `pending-N.txt`,
`console.log` (everything nmap printed), `state.json` and `nmap.xml`.

When the egress is Tor or a SOCKS5 proxy, the suggested command goes through
`proxychains4` with a config written for that run (the system one is not
touched) and uses `-sT --top-ports 100 --max-hostgroup 1`: proxychains makes
nmap connect one port at a time, so one host per group costs no speed and every
host is saved as soon as it is done. Keep in mind that through proxychains a
port nmap reports as `closed` may only mean the proxy could not reach it: open
ports are reliable, closed ones are not. If the proxy dies, nmap marks every
remaining port closed and ends early; ASHunter checks the egress when nmap ends
and, if it is gone, discards the hosts finished after the last good check. If the edited command drops proxychains, ASHunter asks
before running it.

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
never list firewall ghosts. ICMP vs TCP hop-count mismatches are noted in the
reason as a possible middlebox.

## Egress modes

ASHunter tells apart four situations before every scan:

| Situation | What ASHunter does |
|---|---|
| Direct link | Full probe with raw packets (ICMP, SYN, ACK, canary) |
| Tor or any SOCKS5 proxy | Reduced probe: TCP connect through the proxy; the proxy's reply tells *refused* (host exists) from *unreachable* |
| Transparent interception (a Tor gateway, a transparent proxy) | Raw probes are useless there: the gateway would answer SYN-ACK for every IP. ASHunter detects it (connections to addresses that cannot exist succeed) and switches to the gateway's SOCKS5 port, or refuses to scan |
| No connectivity | Refuses to scan |

A SOCKS5 port is looked for, in this order, in `ASHUNTER_SOCKS`, `ALL_PROXY`,
the proxychains config, the default gateway on port 9050 and 127.0.0.1:9050/9150.
Nothing is assumed to run on localhost and nothing in the system is changed:
interfaces, routes, firewall, DNS and Tor stay as they are.

| `egress` value | Meaning |
|---|---|
| `auto` (default) | Use what is detected. Never falls back to direct when a proxy or interception is seen |
| `direct` | Only a direct link; refuses if traffic is intercepted |
| `tor` | Only through Tor; refuses if the exit is not Tor |
| `socks5://host:port` | Only through that proxy |

During a scan the egress is checked again every `egress.check`. If it changes
or disappears (Tor stopped, kill switch, proxy down), the scan is aborted at
once, observations taken since the last good check are discarded and the scan
is left as failed, ready for `scan resume`. A scan started through one egress
does not resume through another unless forced with `scan resume #id -f`.

`egress` in the console runs the detection and shows the mode, the probe engine,
the proxy, whether the exit is Tor and the public exit IP: exactly what the next
scan will use. Example behind a Tor gateway VM whose default route is the
gateway:

```text
ashunter > setg egress tor
ashunter > egress
Egress   tor-socks via 10.0.0.1:9050 · exit 192.0.2.10
         transparent interception detected; Tor SOCKS5 on the default gateway
Engine   connect (reduced mode: TCP connect to the ports, canary when one answers; no ICMP/ACK)
Tor      yes
```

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
| `egress` | auto | auto, direct, tor or socks5://host:port |
| `egress.check` | 15s | how often the egress is re-checked during a scan |
| `proxy.rate` | 25 | connections/s through a proxy |
| `proxy.threads` | 64 | concurrent connections through a proxy |
| `proxy.timeout` | 10s | per connection through a proxy |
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
