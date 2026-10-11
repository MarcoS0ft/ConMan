#!/usr/bin/env python3
"""Read-only bounded RSS sampler for an owned gateway/browser process tree."""

from __future__ import annotations

import argparse
import csv
import json
import os
from pathlib import Path
import re
import sys
import time
from datetime import datetime, timezone


CHECKOUT = Path(__file__).resolve().parents[2]
MAX_DURATION_SECONDS = 3600
MAX_INTERVAL_SECONDS = 60


class SamplingError(RuntimeError):
    pass


def parse_stat(text: str) -> tuple[str, int, int]:
    """Return (comm, ppid, starttime ticks), accounting for ')' inside comm."""
    left = text.find(" (")
    right = text.rfind(")")
    if left <= 0 or right <= left + 1:
        raise SamplingError("malformed process stat")
    pid_text = text[:left].strip()
    if not pid_text.isdecimal():
        raise SamplingError("malformed process stat pid")
    fields = text[right + 1 :].split()  # starts at field 3 (state)
    if len(fields) <= 19:
        raise SamplingError("truncated process stat")
    try:
        ppid = int(fields[1])  # field 4
        starttime = int(fields[19])  # field 22
    except ValueError as exc:
        raise SamplingError("malformed process stat fields") from exc
    return text[left + 2 : right], ppid, starttime


def read_stat(proc: Path, pid: int) -> tuple[str, int, int]:
    try:
        return parse_stat((proc / str(pid) / "stat").read_text())
    except (OSError, SamplingError) as exc:
        raise SamplingError(f"cannot read process identity for pid {pid}") from exc


def read_rss(proc: Path, pid: int) -> tuple[int, int]:
    try:
        lines = (proc / str(pid) / "status").read_text().splitlines()
    except OSError as exc:
        raise SamplingError(f"cannot read RSS for pid {pid}") from exc
    values: dict[str, int] = {}
    for line in lines:
        key, sep, value = line.partition(":")
        if sep and key in {"VmRSS", "VmHWM"}:
            match = re.fullmatch(r"\s*(\d+)\s+kB\s*", value)
            if not match:
                raise SamplingError(f"malformed RSS for pid {pid}")
            values[key] = int(match.group(1)) * 1024
    if "VmRSS" not in values or "VmHWM" not in values:
        raise SamplingError(f"missing RSS fields for pid {pid}")
    return values["VmRSS"], values["VmHWM"]


def read_exe(proc: Path, pid: int) -> str:
    try:
        return os.path.basename(os.readlink(proc / str(pid) / "exe")).lower()
    except OSError as exc:
        raise SamplingError(f"cannot verify executable for pid {pid}") from exc


def root_identity(proc: Path, pid: int, role: str) -> tuple[int, str]:
    _comm, _ppid, starttime = read_stat(proc, pid)
    exe = read_exe(proc, pid)
    if read_stat(proc, pid)[2] != starttime:
        raise SamplingError(f"{role} PID identity changed")
    if role == "browser driver" and not (exe.startswith("node") or exe in {"bun", "deno"}):
        raise SamplingError("browser-driver PID is not a verified Node/Bun/Deno executable")
    return starttime, exe


def descendants(proc: Path, root_pid: int, root_start: int) -> dict[int, tuple[int, str]]:
    """Find live descendants; fail closed on unreadable process metadata."""
    parents: dict[int, tuple[int, int]] = {}
    for entry in proc.iterdir():
        if not entry.name.isdecimal():
            continue
        pid = int(entry.name)
        try:
            stat_text = (entry / "stat").read_text()
        except FileNotFoundError:
            # Short-lived unrelated processes may exit during /proc enumeration.
            continue
        except OSError as exc:
            raise SamplingError("cannot enumerate process tree safely") from exc
        try:
            _comm, ppid, starttime = parse_stat(stat_text)
        except SamplingError as exc:
            raise SamplingError("cannot enumerate process tree safely") from exc
        parents[pid] = (ppid, starttime)

    if root_pid not in parents:
        raise SamplingError("browser-driver process exited")
    _comm, _ppid, observed_start = read_stat(proc, root_pid)
    if observed_start != root_start:
        raise SamplingError("browser-driver PID identity changed")

    found: dict[int, tuple[int, str]] = {}
    frontier = {root_pid}
    visited = {root_pid}
    while frontier:
        children = {pid for pid, (ppid, _start) in parents.items()
                    if ppid in frontier and pid not in visited}
        for pid in sorted(children):
            visited.add(pid)
            expected_start = parents[pid][1]
            try:
                comm, _ppid, current_start = read_stat(proc, pid)
            except SamplingError as exc:
                if not (proc / str(pid)).exists():
                    continue
                raise exc
            if current_start != expected_start:
                raise SamplingError("browser descendant PID identity changed")
            exe = read_exe(proc, pid)
            if read_stat(proc, pid)[2] != expected_start:
                raise SamplingError("browser descendant PID identity changed")
            if not ("chrom" in exe or "chrom" in comm.lower()):
                raise SamplingError("unexpected descendant in browser-driver tree")
            found[pid] = (expected_start, exe)
        frontier = children
    return found


def verified_rss(proc: Path, pid: int, expected_start: int) -> tuple[int, int]:
    if read_stat(proc, pid)[2] != expected_start:
        raise SamplingError(f"process PID identity changed for pid {pid}")
    rss = read_rss(proc, pid)
    if read_stat(proc, pid)[2] != expected_start:
        raise SamplingError(f"process PID identity changed for pid {pid}")
    return rss


def verified_executable(proc: Path, pid: int, expected_start: int, expected_exe: str) -> None:
    if read_stat(proc, pid)[2] != expected_start:
        raise SamplingError(f"process PID identity changed for pid {pid}")
    if read_exe(proc, pid) != expected_exe:
        raise SamplingError(f"process executable changed for pid {pid}")
    if read_stat(proc, pid)[2] != expected_start:
        raise SamplingError(f"process PID identity changed for pid {pid}")


def process_sample(proc: Path, gateway_pid: int, gateway_start: int,
                   driver_pid: int, driver_start: int, driver_exe: str) -> dict[str, int]:
    for pid, expected, name in ((gateway_pid, gateway_start, "gateway"),
                                 (driver_pid, driver_start, "browser-driver")):
        _comm, _ppid, current = read_stat(proc, pid)
        if current != expected:
            raise SamplingError(f"{name} PID identity changed")
    verified_executable(proc, driver_pid, driver_start, driver_exe)
    gateway_rss, gateway_hwm = verified_rss(proc, gateway_pid, gateway_start)
    if read_stat(proc, gateway_pid)[2] != gateway_start:
        raise SamplingError("gateway PID identity changed")
    driver_rss, _driver_hwm = verified_rss(proc, driver_pid, driver_start)
    verified_executable(proc, driver_pid, driver_start, driver_exe)
    chrome = descendants(proc, driver_pid, driver_start)
    chrome_rss = 0
    chrome_count = 0
    for pid, (starttime, _exe) in chrome.items():
        try:
            rss, _hwm = verified_rss(proc, pid, starttime)
        except SamplingError:
            if not (proc / str(pid)).exists():
                continue
            raise
        chrome_rss += rss
        chrome_count += 1
    return {
        "gateway_rss_bytes": gateway_rss,
        "gateway_hwm_bytes": gateway_hwm,
        "browser_driver_rss_bytes": driver_rss,
        "chromium_tree_rss_bytes": chrome_rss,
        "browser_tree_rss_bytes": driver_rss + chrome_rss,
        "chromium_process_count": chrome_count,
        "browser_tree_process_count": chrome_count + 1,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway-pid", type=int, required=True)
    parser.add_argument("--browser-driver-pid", type=int, required=True)
    parser.add_argument("--duration-seconds", type=int, required=True)
    parser.add_argument("--interval-seconds", type=int, default=5)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.gateway_pid <= 0 or args.browser_driver_pid <= 0 or args.gateway_pid == args.browser_driver_pid:
        parser.error("PIDs must be distinct positive integers")
    if not 1 <= args.duration_seconds <= MAX_DURATION_SECONDS:
        parser.error(f"duration must be between 1 and {MAX_DURATION_SECONDS} seconds")
    if not 1 <= args.interval_seconds <= MAX_INTERVAL_SECONDS:
        parser.error(f"interval must be between 1 and {MAX_INTERVAL_SECONDS} seconds")
    out = args.out.expanduser().resolve()
    if out == CHECKOUT or CHECKOUT in out.parents:
        parser.error("--out must be outside the checkout")
    if out.exists():
        parser.error("--out must name a new directory")
    args.out = out
    return args


def run(args: argparse.Namespace, proc: Path = Path("/proc")) -> int:
    gateway_start, _ = root_identity(proc, args.gateway_pid, "gateway")
    driver_start, driver_exe = root_identity(proc, args.browser_driver_pid, "browser driver")
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    csv_path = args.out / "samples.csv"
    started = time.monotonic()
    deadline = started + args.duration_seconds
    rows: list[dict[str, int | str]] = []
    fields = ["elapsed_seconds", "utc_timestamp", "gateway_rss_bytes", "gateway_hwm_bytes",
              "browser_driver_rss_bytes", "chromium_tree_rss_bytes", "browser_tree_rss_bytes",
              "chromium_process_count", "browser_tree_process_count"]
    try:
        csv_fd = os.open(csv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(csv_fd, "w", newline="") as output:
            writer = csv.DictWriter(output, fieldnames=fields)
            writer.writeheader()
            while True:
                now = time.monotonic()
                values = process_sample(proc, args.gateway_pid, gateway_start,
                                        args.browser_driver_pid, driver_start, driver_exe)
                row: dict[str, int | str] = {
                    "elapsed_seconds": int(now - started),
                    "utc_timestamp": datetime.now(timezone.utc).isoformat(),
                    **values,
                }
                writer.writerow(row)
                output.flush()
                rows.append(row)
                if now >= deadline:
                    break
                time.sleep(min(args.interval_seconds, max(0.0, deadline - now)))
    except SamplingError:
        raise

    summary = {
        "evidence_type": "read_only_process_rss_samples",
        "pass_claim": False,
        "scope": "gateway root and browser-driver current descendants; reparented descendants excluded",
        "rss_aggregation": "sum of process VmRSS values; shared pages may be counted more than once",
        "gateway_pid": args.gateway_pid,
        "browser_driver_pid": args.browser_driver_pid,
        "duration_seconds_requested": args.duration_seconds,
        "interval_seconds": args.interval_seconds,
        "sample_count": len(rows),
        "gateway_rss_peak_bytes": max(int(row["gateway_rss_bytes"]) for row in rows),
        "gateway_vmhwm_peak_bytes": max(int(row["gateway_hwm_bytes"]) for row in rows),
        "browser_tree_rss_peak_bytes": max(int(row["browser_tree_rss_bytes"]) for row in rows),
        "chromium_process_count_peak": max(int(row["chromium_process_count"]) for row in rows),
        "samples_csv": csv_path.name,
    }
    summary_fd = os.open(args.out / "summary.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(summary_fd, "w") as output:
        json.dump(summary, output, indent=2)
        output.write("\n")
    print(json.dumps(summary, separators=(",", ":")))
    return 0


def main() -> int:
    try:
        return run(parse_args(sys.argv[1:]))
    except SamplingError as exc:
        print(f"sampling failed: {exc}", file=sys.stderr)
        return 2
    except OSError:
        print("sampling failed: filesystem error", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
