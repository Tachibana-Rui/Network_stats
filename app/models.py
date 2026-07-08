from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class TrafficCounter:
    direction: str
    ip: str
    ip_version: int
    bytes: int
    packets: int
