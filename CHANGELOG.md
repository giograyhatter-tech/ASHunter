# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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
