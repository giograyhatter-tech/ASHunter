# Contributing

1. Fork and create a branch from `main`.
2. Keep changes focused; run `make fmt vet test` before pushing.
3. Write code, comments, messages and docs in English.
4. Open a pull request describing what changed and why.

## Layout

```
cmd/ashunter        entry point (console, one-shot commands, daemon)
internal/cli        command table shared by console and service
internal/shell      msfconsole-style client
internal/daemon     service: queue, scans, scheduler, command handlers
internal/probe      raw and connect engines, egress detection
internal/analyze    liveness verdicts and firewall heuristics
internal/output     results tree, metadata.json, nmap.xml, history
internal/store      SQLite persistence
internal/sources    RIPEstat, RADB and file prefix sources
internal/sched      crontab-style schedules
internal/cidr       prefixes, matryoshka tree, target space, permutation
internal/netx       SOCKS5 client
```
