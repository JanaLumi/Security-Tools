import csv
import ipaddress
import re
import sys
from pathlib import Path


def redact_host_port(token: str, redact_ips: bool) -> str:
    if not redact_ips:
        return token
    if token in {"*:*", "0.0.0.0:0", "[::]:0"}:
        return token

    # IPv6 bracketed form: [2001:db8::1]:443
    m6 = re.match(r"^\[([^\]]+)\]:(\d+|\*)$", token)
    if m6:
        addr, port = m6.group(1), m6.group(2)
        try:
            ip = ipaddress.ip_address(addr)
            label = "loopback" if ip.is_loopback else "remote-v6"
            return f"[{label}]:{port}"
        except ValueError:
            return token

    # IPv4 form: 192.168.1.10:51234
    if ":" in token:
        addr, port = token.rsplit(":", 1)
        try:
            ip = ipaddress.ip_address(addr)
            if ip.is_loopback:
                label = "loopback"
            elif ip.is_private:
                label = "lan"
            else:
                label = "remote-v4"
            return f"{label}:{port}"
        except ValueError:
            return token

    return token


def load_process_map(processes_csv: Path | None) -> dict[str, str]:
    if not processes_csv or not processes_csv.exists():
        if processes_csv:
            print(f"Warning: process CSV not found: {processes_csv}", file=sys.stderr)
        return {}
    pid_map: dict[str, str] = {}
    with processes_csv.open("r", encoding="utf-8-sig", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            pid = (row.get("PID") or "").strip()
            name = (row.get("Image Name") or "").strip()
            if pid and name and pid not in pid_map:
                pid_map[pid] = name
    print(f"Loaded {len(pid_map)} PID mappings from {processes_csv}", file=sys.stderr)
    return pid_map


def clean_netstat(
    input_path: Path,
    output_path: Path,
    redact_ips: bool = True,
    processes_csv: Path | None = None,
    drop_pid: bool = False,
) -> None:
    pid_map = load_process_map(processes_csv)
    rows = []

    for raw_line in input_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(("Active Connections", "Proto")):
            continue

        # Collapse runs of 2+ spaces into a single separator (keeps single spaces if any)
        parts = re.split(r"\s{2,}", line)
        # TCP rows have 5 columns; UDP rows have 4 (no State column)
        if len(parts) == 4:
            proto, local_addr, foreign_addr, pid = parts
            state = ""
        elif len(parts) >= 5:
            proto, local_addr, foreign_addr, state, pid = parts[:5]
        else:
            parts = line.split()
            if len(parts) == 4:
                proto, local_addr, foreign_addr, pid = parts
                state = ""
            elif len(parts) >= 5:
                proto, local_addr, foreign_addr, state, pid = parts[:5]
            else:
                continue

        pid_clean = pid.strip()
        proc_name = pid_map.get(pid_clean, "") if pid_map else ""

        local_clean = redact_host_port(local_addr, redact_ips)
        foreign_clean = redact_host_port(foreign_addr, redact_ips)

        if pid_map:
            if drop_pid:
                fields = [proto, local_clean, foreign_clean, state, proc_name]
            else:
                fields = [proto, local_clean, foreign_clean, state, pid_clean, proc_name]
        else:
            fields = [proto, local_clean, foreign_clean, state, pid_clean]

        # Quote any field containing a pipe just in case
        encoded = "|".join(f'"{f}"' if "|" in f else f for f in fields)
        rows.append(encoded)

    if pid_map:
        header = (
            "Proto|Local Address|Foreign Address|State|Process"
            if drop_pid
            else "Proto|Local Address|Foreign Address|State|PID|Process"
        )
    else:
        header = "Proto|Local Address|Foreign Address|State|PID"

    output_path.write_text("\n".join([header, *rows]) + "\n", encoding="utf-8")


def parse_args(argv: list[str]) -> tuple[Path, Path, bool, Path | None, bool]:
    if len(argv) < 2:
        print(
            "Usage: python clean_netstat.py netstat_raw.txt netstat_clean.psv "
            "[--processes processes.csv] [--keep-ips] [--drop-pid]"
        )
        sys.exit(1)

    src = Path(argv[0])
    dst = Path(argv[1])
    redact_ips = True
    processes_csv: Path | None = None
    drop_pid = False

    i = 2
    while i < len(argv):
        arg = argv[i]
        if arg == "--keep-ips":
            redact_ips = False
        elif arg == "--drop-pid":
            drop_pid = True
        elif arg == "--processes" and i + 1 < len(argv):
            processes_csv = Path(argv[i + 1])
            i += 1
        i += 1

    return src, dst, redact_ips, processes_csv, drop_pid


if __name__ == "__main__":
    src, dst, redact_ips, processes_csv, drop_pid = parse_args(sys.argv[1:])
    clean_netstat(
        src,
        dst,
        redact_ips=redact_ips,
        processes_csv=processes_csv,
        drop_pid=drop_pid,
    )