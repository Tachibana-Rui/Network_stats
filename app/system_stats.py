from __future__ import annotations

import os
import platform
from pathlib import Path


TCP_STATES = {
    "01": "established",
    "02": "syn_sent",
    "03": "syn_recv",
    "04": "fin_wait1",
    "05": "fin_wait2",
    "06": "time_wait",
    "07": "close",
    "08": "close_wait",
    "09": "last_ack",
    "0A": "listen",
    "0B": "closing",
}


def current_connections() -> dict:
    if platform.system().lower() != "linux":
        return {
            "supported": False,
            "active": 0,
            "established": 0,
            "listen": 0,
            "time_wait": 0,
            "tcp4": 0,
            "tcp6": 0,
        }

    counts = {
        "supported": True,
        "active": 0,
        "established": 0,
        "listen": 0,
        "time_wait": 0,
        "tcp4": 0,
        "tcp6": 0,
    }
    _merge_tcp_file(Path("/proc/net/tcp"), counts, "tcp4")
    _merge_tcp_file(Path("/proc/net/tcp6"), counts, "tcp6")
    return counts


def log_file_info(path: Path) -> dict:
    try:
        stat = path.stat()
        size = int(stat.st_size)
        exists = True
    except FileNotFoundError:
        size = 0
        exists = False
    return {
        "path": str(path),
        "exists": exists,
        "bytes": size,
        "human": human_size(size),
    }


def file_size_info(path: Path) -> dict:
    try:
        size = int(path.stat().st_size)
    except FileNotFoundError:
        size = 0
    return {
        "path": str(path),
        "bytes": size,
        "human": human_size(size),
    }


def human_size(value: int) -> str:
    units = ["B", "KiB", "MiB", "GiB", "TiB"]
    number = float(value)
    for unit in units:
        if number < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(number)} {unit}"
            return f"{number:.2f} {unit}"
        number /= 1024
    return f"{value} B"


def _merge_tcp_file(path: Path, counts: dict, family_key: str) -> None:
    if not path.exists():
        return

    try:
        lines = path.read_text(encoding="utf-8").splitlines()[1:]
    except OSError:
        return

    for line in lines:
        parts = line.split()
        if len(parts) < 4:
            continue
        state = parts[3].upper()
        name = TCP_STATES.get(state)
        if not name:
            continue

        counts[family_key] += 1
        if name == "listen":
            counts["listen"] += 1
        elif name == "time_wait":
            counts["time_wait"] += 1
            counts["active"] += 1
        else:
            counts["active"] += 1
            if name == "established":
                counts["established"] += 1
