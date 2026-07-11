from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class TrafficCounter:
    direction: str
    ip: str
    ip_version: int
    bytes: int
    packets: int


@dataclass(frozen=True)
class PortCounter:
    direction: str
    protocol: str
    port: int
    bytes: int
    packets: int


@dataclass(frozen=True)
class PortPeerCounter:
    direction: str
    protocol: str
    port: int
    peer_ip: str
    ip_version: int
    bytes: int
    packets: int

