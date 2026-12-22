# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.4.0] - 2026-12-22

### Added
- `scan #id` starts a new scan with the options of scan #id (ports, canary,
  ICMP, speeds, timeouts, retries, egress, firewall heuristic) on the AS
  prefixes of now.
- `alives #id` rewrites the AS folders (`alives.txt`, `metadata.json`) with
  the results of a finished scan, without scanning.

## [1.3.2] - 2026-12-20

### Changed
- TLS ClientHello also on 4433, 5443, 7443, 8006 (Proxmox), 8843 and 10000
  (Webmin): HTTPS ports that may hang up on plain HTTP.

## [1.3.1] - 2026-12-20

### Added
- Through a Tor gateway, `metadata.json` lists per IP the open ports that
  answered HTTP (`http`) or TLS (`tls`), on any port number.

## [1.3.0] - 2026-12-20

### Added
- Through a Tor gateway each port gets the first message of its own protocol
  (RDP, SMB, NetBIOS, RTSP, DNS, LDAP, MSSQL, PostgreSQL, Redis, SIP, MQTT,
  PPTP, memcached, TLS on 20 ports, nothing on speak-first services, PJL on
  printer ports), so services answer with data instead of staying silent or
  hanging up. Any other port gets HTTP.
- Adaptive connections through Tor or a proxy: from 64 up to `proxy.threads`
  (now 512), lowered when answers slow down and raised when they are fast
  and every connection is in use; measured with a few known responsive
  ports. Shown as "conns" in the progress line and `status`.
- Hosts alive in the previous scan that gave no sign are probed once more
  before the scan ends; those that answer are kept. `stats` shows how many.

## [1.2.1] - 2026-12-19

### Fixed
- Through a transparent Tor gateway a close counts as refused up to 9s (was
  5s). Under load real refusals take 3-5s and more; with 512 connections they
  were pushed past 5s and about one host in four was missed. Tor's own closes
  still come after 10s.
- Through Tor or a proxy: 256 connections and a 10s timeout by default (512
  and 8s overloaded the Tor gateway).

## [1.2.0] - 2026-12-19

### Changed
- `alives.txt` is only written in prefixes with alive IPs, and removed when
  the last one leaves: an empty or not yet scanned prefix has none.
- `metadata.json` per host: `ttl`, `rtt_ms` (raw probes on a direct route
  only), `icmp`, `open` and `closed` ports, `first_seen`, `last_seen`. The
  `confidence` and `reason` fields are gone: an IP is alive or it is not.
- One pass by default (`retries 1`); a second pass found almost nothing on a
  real AS and doubled the time. The phase shows "scanning", not "pass 1/1".
- Through Tor or a proxy: 512 connections, 200/s, 8s timeout by default
  (were 64, 25/s, 15s, which took about 10 h per pass for 24,576 IPs).

### Fixed
- The ETA of a later pass counted the time of the earlier ones.
- `status` showed when the egress was first detected, not when the watchdog
  last confirmed it.
- `scan resume #id -f` also takes the `retries` and speed options configured
  now, so a slow scan can continue faster, or end with the results it has.

## [1.1.0] - 2026-12-18

### Added
- `nmap [ASN] [prefix]`: nmap on the alive IPs, run by the service. ASHunter
  writes the input list and output folder (`_nmap/<timestamp>/`) and types the
  suggested command in for editing. If nmap dies, the hosts it finished are
  kept and `nmap resume` runs the same command on the pending IPs; all parts
  are merged into one valid `nmap.xml` for `db_import`. Stopped if the egress
  changes. The suggested command follows the egress mode: plain nmap on a
  direct link and through a transparent Tor gateway; proxychains4 with its
  own config only for an explicit SOCKS5 proxy.
- Five egress modes: `DIRECT`, `TOR_TRANSPARENT` (a gateway intercepts TCP
  and sends it to Tor), `SOCKS5_EXPLICIT` (only when `egress socks5://...` is
  set), `OFFLINE` and `UNKNOWN`. Detection looks at the route as it is and
  never picks up a SOCKS5 port on its own. `egress tor` and `egress direct`
  refuse anything else; `OFFLINE` and `UNKNOWN` refuse to scan. Never falls
  back to a direct link.
- Transparent probe engine for `TOR_TRANSPARENT`: TCP through the gateway, a
  port counts when the far end sends data, or as refused when the stream is
  closed within 5s (later closes are Tor giving up); no ICMP, UDP or raw
  packets.
- The egress is re-checked during a scan (`egress.check`); if it changes or
  disappears the scan is aborted, recent observations are discarded and it can
  be resumed. `scan resume #id -f` accepts a different egress.
- Separate limits for scans through Tor or a SOCKS5 proxy: `proxy.rate`,
  `proxy.threads`, `proxy.timeout`.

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
