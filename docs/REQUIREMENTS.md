# Original requirements

The project maps and monitors the Internet infrastructure of an AS by analysing
the prefixes of each AS.

## Goal

Find machines in my AS that should not be there.

## Constraints

- Simple, functional tool focused on speed.
- The fastest, most efficient language for networking.
- Decide whether to use Docker; it runs on a Kali VM and nothing should be
  installed twice.

## Functions

1. Fast, accessible storage that common tools understand (msf, nmap, ...).
2. Optimized services always running.
3. Separate management per AS.
4. Generator of possible IPs per range for later searches.
5. Manual loading of ranges when importing them by AS does not work.
6. Deterministic host detection through ping and/or TCP 80/443 or any other
   legal, effective and fast method.
7. A folder split into sub-folders per range, each with the list of IPs of that
   range that met the alive condition, e.g. `/ASXXXX/203.0.113.0_24/alives.txt`.
8. Shell execution with progress on the TTY.
9. Resilience: recover from crashes, timeouts, etc. and resume the work.
10. A friendly console like msfconsole.
11. Probes can be automated.
12. Keep diffs to know what answered and what did not, and when.
13. Keep useful metadata (ms, TTL, ...). No traceroute for now, it is slow.

## Later decisions

- Detection is always from the outside; a heuristic firewall check runs before
  an IP is marked alive.
- Nested prefixes are nested folders (matryoshka) and every IP is listed once.
- IPv6 is out of scope.
- The tool detects SOCKS5/Tor egress and switches to a reduced TCP-connect mode.
- Scheduling is crontab-style and fully manual; creating a case never starts a scan.
- Deleting a case removes all of its data at once.
- Everything (code, CLI, docs) is in English.
