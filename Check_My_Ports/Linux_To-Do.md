# Check My Ports — Linux Edition (Planned)

> **Status:** Planned / Not yet implemented.  
> This document outlines what is needed to bring **Check My Ports** to Linux so users can safely inspect and sanitize their local network state before sharing it with an LLM.

## Why Linux Needs a Different Approach

On Windows, the tool relies on `netstat`. On modern Linux distributions (Ubuntu, Debian, Fedora, Arch), `netstat` (from the legacy `net-tools` package) is deprecated and no longer installed by default.

The modern replacement is **`ss`** (Socket Statistics), part of the `iproute2` package, which ships by default on almost every current Linux distribution and reads socket data directly from the kernel via Netlink.

## Core Requirements for the Linux Version

### 1. Command Swap (`ss` instead of `netstat`)
Instead of shelling out to `netstat`, the Linux collector should run `ss`:
* **Listening & active TCP/UDP sockets (numeric, no DNS lag):** `ss -tulpan`
* **Established connections only:** `ss -tnp state ESTABLISHED`
* **Script-friendly flags:** `-H` (suppress header line) and `-O` (one socket per line) to keep parsing predictable across terminal widths.

### 2. Parsing Differences
* **Process format:** `ss -p` formats owning processes as `users:(("nginx",pid=5678,fd=6))` rather than `5678/nginx`. The parser needs a regex or helper tailored to this format (or a fallback that reads `/proc/net/tcp` and `/proc/net/udp` directly).
* **Permissions (`sudo`):** Without root privileges, `ss -p` only shows process names and PIDs for sockets owned by the current user—system/root services show a blank Process column. The tool should handle missing process names gracefully and clearly explain when `sudo` is needed (without forcing non-technical users into blind root commands).

### 3. Data Sanitization Before Sharing with an LLM
Because the goal of **Check My Ports** is to let users share snapshots safely (including with closed/cloud models), the Linux version should scrub or mask the same sensitive fields before export:
* **Local usernames & hostnames** (e.g., if paths or shell headers are captured)
* **Private LAN IPs** (mask `192.168.x.x`, `10.x.x.x`, `172.16–31.x.x`, and IPv6 link-local addresses)
* **Public IP addresses** (especially in peer/remote columns)
* **Non-essential PIDs or file descriptors (`fd=`)** unless needed for local correlation

### 4. UX for Non-Technical Linux Users
Not everyone on Linux is a sysadmin—some users were handed a Linux laptop by friends or family and treat it like Windows. The Linux version should:
* Detect whether `ss` is available (and give a plain-English install hint if missing, e.g., `sudo apt install iproute2` on Debian/Ubuntu or `sudo dnf install iproute` on Fedora).
* Avoid dumping raw terminal walls—output the same clean, redacted summary format as the Windows version.
* Clearly separate *"read-only snapshot"* from *"needs `sudo` for full process names"*.

## Future / Nice-to-Have
* Direct `/proc/net/*` parsing in Python to eliminate external CLI dependencies altogether.
* Optional `ip route` / `ip -s link` summary for routing and interface context (replacing `netstat -r` and `netstat -i`).
* Simple distro check for firewall status (`ufw status` / `firewall-cmd --state`) with the same redaction rules.
