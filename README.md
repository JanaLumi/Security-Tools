# Security
Checking ports and other web security tools

---
## [Check My Ports](./Security-Tools/tree/main/Check_My_Ports)

A local-only Python utility (`clean_netstat.py`) for turning Windows `netstat` and `tasklist` exports into a readable, privacy-minded `.psv` snapshot. It redacts IP addresses into coarse labels (`loopback`, `lan`, `remote-v4`, `remote-v6`), joins process names, and can replace raw PIDs with per-run `ProcRef` aliases backed by a local JSON sidecar so you can triage connections without exposing session identifiers.
