import csv
import ipaddress
import json
import re
import secrets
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


def build_pid_aliases(
    pids: list[str], pid_map: dict[str, str], alias_out: Path | None
) -> dict[str, str]:
    # Shuffle order per run so low numbers don't hint at early/system PIDs
    unique_pids = list(dict.fromkeys(p for p in pids if p))
    rng_keys = sorted(unique_pids, key=lambda p: secrets.token_hex(8))
    aliases: dict[str, str] = {}
    sidecar: dict[str, dict[str, str]] = {}

    for idx, pid in enumerate(rng_keys, start=1):
        tag = f"P-{idx:03d}"
        aliases[pid] = tag
        sidecar[tag] = {"pid": pid, "process": pid_map.get(pid, "")}

    if alias_out:
        alias_out.write_text(json.dumps(sidecar, indent=2) + "\n", encoding="utf-8")
    return aliases


def format_row_id(n: int, width: int) -> str:
    return f"R-{n:0{width}d}"


def verify_row_alignment(raw_id_path: Path, clean_path: Path) -> None:
    raw_lines = raw_id_path.read_text(encoding="utf-8").splitlines()
    clean_lines = clean_path.read_text(encoding="utf-8").splitlines()

    if not raw_lines or not clean_lines:
        raise ValueError("Alignment check failed: one of the files is empty.")

    raw_body = raw_lines[1:]
    clean_body = clean_lines[1:]

    if len(raw_body) != len(clean_body):
        raise ValueError(
            f"Alignment check failed: row count mismatch "
            f"(raw={len(raw_body)}, clean={len(clean_body)})."
        )

    raw_ids = [line.split("|", 1)[0] for line in raw_body]
    clean_ids = [line.split("|", 1)[0] for line in clean_body]

    if raw_ids != clean_ids:
        for i, (r_id, c_id) in enumerate(zip(raw_ids, clean_ids), start=2):
            if r_id != c_id:
                raise ValueError(
                    f"Alignment check failed at line {i}: "
                    f"raw={r_id!r}, clean={c_id!r}."
                )

    first_id = raw_ids[0] if raw_ids else "<none>"
    print(
        f"Alignment OK: {len(raw_body)} rows below header, starting at {first_id}.",
        file=sys.stderr,
    )


def clean_netstat(
    input_path: Path,
    output_path: Path,
    redact_ips: bool = True,
    processes_csv: Path | None = None,
    drop_pid: bool = False,
    alias_out: Path | None = None,
    raw_out: Path | None = None,
    write_raw_id: bool = True,
) -> None:
    pid_map = load_process_map(processes_csv)
    parsed_rows = []

    for raw_line in input_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(("Active Connections", "Proto")):
            continue

        parts = re.split(r"\s{2,}", line)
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
        parsed_rows.append(
            (line, proto, local_clean, foreign_clean, state, pid_clean, proc_name)
        )

    id_width = max(4, len(str(len(parsed_rows))))

    aliases = (
        build_pid_aliases([r[5] for r in parsed_rows], pid_map, alias_out)
        if alias_out
        else {}
    )

    rows = []
    raw_rows = []
    for row_num, (raw_line, proto, local_clean, foreign_clean, state, pid_clean, proc_name) in enumerate(
        parsed_rows, start=1
    ):
        row_id = format_row_id(row_num, id_width)
        pid_col = aliases.get(pid_clean, "") if alias_out else pid_clean

        if pid_map:
            if drop_pid:
                fields = [row_id, proto, local_clean, foreign_clean, state, proc_name]
            else:
                fields = [row_id, proto, local_clean, foreign_clean, state, pid_col, proc_name]
        else:
            fields = [row_id, proto, local_clean, foreign_clean, state, pid_col]

        encoded = "|".join(f'"{f}"' if "|" in f else f for f in fields)
        rows.append(encoded)
        raw_rows.append(f"{row_id}|{raw_line}")

    pid_header = "ProcRef" if alias_out else "PID"
    if pid_map:
        base_header = (
            "Proto|Local Address|Foreign Address|State|Process"
            if drop_pid
            else f"Proto|Local Address|Foreign Address|State|{pid_header}|Process"
        )
    else:
        base_header = f"Proto|Local Address|Foreign Address|State|{pid_header}"

    header = f"RowID|{base_header}"
    output_path.write_text("\n".join([header, *rows]) + "\n", encoding="utf-8")

    if write_raw_id:
        target_raw = raw_out or input_path.with_name(f"{input_path.stem}_id.psv")
        raw_header = "RowID|RawLine"
        target_raw.write_text("\n".join([raw_header, *raw_rows]) + "\n", encoding="utf-8")
        verify_row_alignment(target_raw, output_path)


def parse_args(
    argv: list[str],
) -> tuple[Path, Path, bool, Path | None, bool, Path | None, Path | None, bool]:
    if len(argv) < 2:
        print(
            "Usage: python clean_netstat.py netstat_raw.txt netstat_clean.psv "
            "[--processes processes.csv] [--keep-ips] [--drop-pid] "
            "[--alias-pids sidecar.json] [--raw-out netstat_raw_id.psv] [--no-raw-id]"
        )
        sys.exit(1)

    src = Path(argv[0])
    dst = Path(argv[1])
    redact_ips = True
    processes_csv: Path | None = None
    drop_pid = False
    alias_out: Path | None = None
    raw_out: Path | None = None
    write_raw_id = True

    i = 2
    while i < len(argv):
        arg = argv[i]
        if arg == "--keep-ips":
            redact_ips = False
        elif arg == "--drop-pid":
            drop_pid = True
        elif arg == "--no-raw-id":
            write_raw_id = False
        elif arg == "--processes" and i + 1 < len(argv):
            processes_csv = Path(argv[i + 1])
            i += 1
        elif arg == "--alias-pids" and i + 1 < len(argv):
            alias_out = Path(argv[i + 1])
            i += 1
        elif arg == "--raw-out" and i + 1 < len(argv):
            raw_out = Path(argv[i + 1])
            i += 1
        i += 1

    return src, dst, redact_ips, processes_csv, drop_pid, alias_out, raw_out, write_raw_id


if __name__ == "__main__":
    src, dst, redact_ips, processes_csv, drop_pid, alias_out, raw_out, write_raw_id = parse_args(
        sys.argv[1:]
    )
    clean_netstat(
        src,
        dst,
        redact_ips=redact_ips,
        processes_csv=processes_csv,
        drop_pid=drop_pid,
        alias_out=alias_out,
        raw_out=raw_out,
        write_raw_id=write_raw_id,
    )
