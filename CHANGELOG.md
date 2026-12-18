# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- `nmap [ASN] [prefix]`: nmap on the alive IPs, run by the service. ASHunter
  writes the input list and output folder (`_nmap/<timestamp>/`) and types the
  suggested command in for editing. If nmap dies, the hosts it finished are
  kept and `nmap resume` runs the same command on the pending IPs; all parts
  are merged into one valid `nmap.xml` for `db_import`. Stopped if the egress
  changes. Through a proxy it uses proxychains4 with its own config.
- Egress detection that tells apart a direct link, Tor or any SOCKS5 proxy,
  transparent interception (e.g. a Tor gateway VM) and no connectivity. The
  SOCKS5 port is also looked for on the default gateway. `egress tor` and
  `egress direct` refuse anything else. Never falls back to a direct link.
- The egress is re-checked during a scan (`egress.check`); if it changes or
  disappears the scan is aborted, recent observations are discarded and it can
  be resumed. `scan resume #id -f` accepts a different egress.
- Separate limits for scans through a proxy: `proxy.rate`, `proxy.threads`,
  `proxy.timeout`.

### Removed
- `nmap.xml` and the OS guess, RTT, TTL and TCP fingerprint fields of
  `metadata.json`: ASHunter is a liveness probe. Run nmap through `nmap` for
  service detection.

## [1.0.0]

### Added
- msfconsole-style console with Tab completion, AS context and one-shot mode.
- systemd service with a queue, checkpoints and automatic resume.
- AS cases with prefix import from RIPEstat and RADB, manual and file import,
  re-sync, and full case deletion.
- Raw engine (ICMP echo, SYN, ACK, canary) and connect engine (direct or SOCKS5).
- Egress auto-detection with fail-closed behaviour.
- Firewall heuristics: canary port, saturated /24 detection, TTL mismatch.
- Matryoshka results tree without duplicates, live atomic writes,
  `metadata.json`, `nmap.xml`, history snapshots, diffs and `changes.log`.
- Crontab-style scheduling with `schedule edit`.
