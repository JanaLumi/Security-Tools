# 🔍 Clean Netstat

A small, local-only Python script that cleans Windows `netstat` output, redacts IP addresses, and joins process names from `tasklist` so you can inspect connections without leaking raw network logs.

## 🛡️ Privacy & Ports Note

Seeing open ports or active sockets can look alarming, especially when you're tired. Most entries are routine background traffic (browsers, OS services, updaters, or local loopback). Redaction happens locally on your machine before anything is shared, replacing IPs with labels like `loopback`, `lan`, `remote-v4`, or `remote-v6`.

## 🧭 Compatibility

* **Python script:** Runs on Windows, macOS, and Linux (Python 3.10+ / 3.14).
* **Input exports:** The two-step export commands below are written for Windows (`netstat -ano` and `tasklist /FO CSV`). On macOS or Linux, you can still run the script on compatible snapshots or adapt your own parser.

## 📋 Copy and Run

### 1. Export snapshots (Command Prompt)

```bat
netstat -ano > "%USERPROFILE%\Downloads\netstat_raw.txt" && tasklist /FO CSV > "%USERPROFILE%\Downloads\processes.csv"

```

### 2. Clean and join process names

```bat
"%LocalAppData%\Programs\Python\Launcher\py.exe" -3.14 "%USERPROFILE%\Downloads\clean_netstat.py" "%USERPROFILE%\Downloads\netstat_raw.txt" "%USERPROFILE%\Downloads\netstat_clean.psv" --processes "%USERPROFILE%\Downloads\processes.csv"

```

*(If your local copy is named `clean_netstat_2.py`, point the command to that filename or rename it to `clean_netstat.py` in the repo.)*

## ✅ Done and Check

* Line 1 of `netstat_clean.psv` shows `Proto|Local Address|Foreign Address|State|PID|Process` (or without `PID` if `--drop-pid` is used).
* 🔄 **Blank `Process` cell:** Usually means the process exited between `netstat` and `tasklist`, or the PID isn't present in the CSV. Re-run both exports back-to-back if you want fewer blanks.

### LLM Prompt
```
Triage a short, IP-redacted netstat snapshot in pipe-delimited format (Proto|Local Address|Foreign Address|State|ProcRef|Process) alongside local process names I provide.

Schema notes:
- ProcRef (e.g., P-001) is a pseudonymized alias for the real PID; do not invent real PIDs.
- Address tokens: loopback = localhost, lan = local interface/RFC1918, remote-v4 / remote-v6 = external/non-local.

Rules:
- Classify each unique row ONLY as:
  - Routine (browser, OS, known updater, loopback/LAN noise)
  - Worth checking (unsigned/unfamiliar binary, unexpected wildcard listener, non-standard port, user-writable path)
- Deduplicate exact repeats; keep replies concise.
- For every "Worth checking" row, list the exact local verification checks (path/service, signature, firewall rule) using <PID_for_ProcRef> where needed.
- Wait for my rows before analysing.
```

## 🚩 Optional Flags

* 🚩 `--processes <path>`: Joins `Image Name` from a `tasklist` CSV onto each row.
* 🚩 `--keep-ips`: Keeps original IP addresses instead of redacting them.
* 🚩 `--drop-pid`: Removes the `PID` column after joining `Process` (useful before pasting a short excerpt into a separate triage chat).

## 📄 License

Add your preferred licence file (for example, MIT) before publishing.
