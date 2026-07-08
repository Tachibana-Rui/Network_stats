from __future__ import annotations

import ipaddress
import json
import logging
import platform
import shutil
import subprocess
from dataclasses import dataclass
from typing import Iterable

from app.config import NftablesConfig
from app.models import TrafficCounter


logger = logging.getLogger(__name__)


SET_DIRECTION = {
    "in4": ("in", 4),
    "in6": ("in", 6),
    "out4": ("out", 4),
    "out6": ("out", 6),
}


@dataclass(frozen=True)
class NftResult:
    ok: bool
    message: str = ""


class NftablesManager:
    def __init__(self, config: NftablesConfig) -> None:
        self.config = config

    @property
    def enabled(self) -> bool:
        return self.config.enabled

    def available(self) -> bool:
        return (
            self.config.enabled
            and platform.system().lower() == "linux"
            and shutil.which(self.config.nft_bin) is not None
        )

    def ensure_ruleset(self) -> NftResult:
        if not self.config.enabled:
            return NftResult(True, "nftables disabled")
        if platform.system().lower() != "linux":
            return NftResult(False, "nftables is only available on Linux")
        if shutil.which(self.config.nft_bin) is None:
            return NftResult(False, f"{self.config.nft_bin!r} was not found")
        if not self.config.initialize_ruleset:
            return NftResult(True, "ruleset initialization disabled")

        self._delete_table_if_exists()
        script = self._ruleset_script()
        proc = subprocess.run(
            [self.config.nft_bin, "-f", "-"],
            input=script,
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            message = (proc.stderr or proc.stdout or "nft failed").strip()
            logger.warning("Failed to initialize nftables ruleset: %s", message)
            return NftResult(False, message)

        logger.info("Initialized nftables table inet %s", self.config.table)
        return NftResult(True, "ruleset initialized")

    def read_counters(self, *, max_items: int) -> list[TrafficCounter]:
        if not self.available():
            return []

        counters: list[TrafficCounter] = []
        for set_name, (direction, ip_version) in SET_DIRECTION.items():
            counters.extend(self._read_set(set_name, direction, ip_version))

        counters.sort(key=lambda item: item.bytes, reverse=True)
        return counters[:max_items]

    def block_ips(self, ips: Iterable[str]) -> list[NftResult]:
        return [self._set_block(ip, add=True) for ip in ips]

    def unblock_ips(self, ips: Iterable[str]) -> list[NftResult]:
        return [self._set_block(ip, add=False) for ip in ips]

    def sync_blocks(self, ips: Iterable[str]) -> None:
        if not self.available():
            return
        for ip in ips:
            result = self._set_block(ip, add=True)
            if not result.ok:
                logger.warning("Failed to sync block for %s: %s", ip, result.message)

    def _read_set(self, set_name: str, direction: str, ip_version: int) -> list[TrafficCounter]:
        proc = subprocess.run(
            [
                self.config.nft_bin,
                "-j",
                "list",
                "set",
                "inet",
                self.config.table,
                set_name,
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            logger.debug("Unable to read nftables set %s: %s", set_name, proc.stderr.strip())
            return []

        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError:
            logger.debug("Invalid nftables JSON for set %s", set_name)
            return []

        nft_set = _find_set(payload, set_name)
        if not nft_set:
            return []

        rows: list[TrafficCounter] = []
        for raw_elem in nft_set.get("elem", []):
            ip, packets, byte_count = _parse_set_element(raw_elem)
            if not ip:
                continue
            rows.append(
                TrafficCounter(
                    direction=direction,
                    ip=ip,
                    ip_version=ip_version,
                    bytes=byte_count,
                    packets=packets,
                )
            )
        return rows

    def _set_block(self, ip: str, *, add: bool) -> NftResult:
        if not self.available():
            return NftResult(False, "nftables is not available")

        try:
            address = ipaddress.ip_address(ip)
        except ValueError as exc:
            return NftResult(False, str(exc))

        set_name = "ban4" if address.version == 4 else "ban6"
        command = "add" if add else "delete"
        proc = subprocess.run(
            [
                self.config.nft_bin,
                command,
                "element",
                "inet",
                self.config.table,
                set_name,
                "{",
                str(address),
                "}",
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            return NftResult(True, "ok")

        message = (proc.stderr or proc.stdout or "nft failed").strip()
        if add and ("exists" in message.lower() or "file exists" in message.lower()):
            return NftResult(True, "already blocked")
        if not add and ("no such" in message.lower() or "does not exist" in message.lower()):
            return NftResult(True, "already unblocked")
        return NftResult(False, message)

    def _delete_table_if_exists(self) -> None:
        exists = subprocess.run(
            [self.config.nft_bin, "list", "table", "inet", self.config.table],
            text=True,
            capture_output=True,
            check=False,
        )
        if exists.returncode != 0:
            return

        deleted = subprocess.run(
            [self.config.nft_bin, "delete", "table", "inet", self.config.table],
            text=True,
            capture_output=True,
            check=False,
        )
        if deleted.returncode != 0:
            message = (deleted.stderr or deleted.stdout or "nft delete table failed").strip()
            logger.warning("Failed to delete existing nftables table: %s", message)

    def _ruleset_script(self) -> str:
        trusted4, trusted6 = self._trusted_cidrs()
        timeout = f"{self.config.set_timeout_seconds}s"
        outbound_block4 = "        ip daddr @ban4 drop\n" if self.config.block.outbound else ""
        outbound_block6 = "        ip6 daddr @ban6 drop\n" if self.config.block.outbound else ""
        inbound_block4 = "        ip saddr @ban4 drop\n" if self.config.block.inbound else ""
        inbound_block6 = "        ip6 saddr @ban6 drop\n" if self.config.block.inbound else ""

        return f"""
table inet {self.config.table} {{
    set trusted4 {{
        type ipv4_addr
        flags interval
        elements = {{ {", ".join(trusted4)} }}
    }}

    set trusted6 {{
        type ipv6_addr
        flags interval
        elements = {{ {", ".join(trusted6)} }}
    }}

    set ban4 {{
        type ipv4_addr
        flags interval
    }}

    set ban6 {{
        type ipv6_addr
        flags interval
    }}

    set in4 {{
        type ipv4_addr
        flags dynamic,timeout
        timeout {timeout}
        counter
    }}

    set in6 {{
        type ipv6_addr
        flags dynamic,timeout
        timeout {timeout}
        counter
    }}

    set out4 {{
        type ipv4_addr
        flags dynamic,timeout
        timeout {timeout}
        counter
    }}

    set out6 {{
        type ipv6_addr
        flags dynamic,timeout
        timeout {timeout}
        counter
    }}

    chain input_count {{
        type filter hook input priority filter; policy accept;
{inbound_block4}{inbound_block6}        ip saddr != @trusted4 update @in4 {{ ip saddr timeout {timeout} counter }}
        ip6 saddr != @trusted6 update @in6 {{ ip6 saddr timeout {timeout} counter }}
    }}

    chain output_count {{
        type filter hook output priority filter; policy accept;
{outbound_block4}{outbound_block6}        ip daddr != @trusted4 update @out4 {{ ip daddr timeout {timeout} counter }}
        ip6 daddr != @trusted6 update @out6 {{ ip6 daddr timeout {timeout} counter }}
    }}
}}
""".lstrip()

    def _trusted_cidrs(self) -> tuple[list[str], list[str]]:
        cidrs = list(self.config.trusted_cidrs)
        if self.config.ignore_private_cidrs:
            cidrs.extend(
                [
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "169.254.0.0/16",
                    "224.0.0.0/4",
                    "fc00::/7",
                    "fe80::/10",
                    "ff00::/8",
                ]
            )

        ipv4: list[str] = []
        ipv6: list[str] = []
        for raw in cidrs:
            try:
                network = ipaddress.ip_network(raw, strict=False)
            except ValueError:
                logger.warning("Ignoring invalid trusted CIDR: %s", raw)
                continue
            if network.version == 4:
                ipv4.append(str(network))
            else:
                ipv6.append(str(network))

        if not ipv4:
            ipv4.append("127.0.0.0/8")
        if not ipv6:
            ipv6.append("::1/128")
        return ipv4, ipv6


def _find_set(payload: dict, set_name: str) -> dict | None:
    for item in payload.get("nftables", []):
        nft_set = item.get("set")
        if nft_set and nft_set.get("name") == set_name:
            return nft_set
    return None


def _parse_set_element(raw_elem: object) -> tuple[str | None, int, int]:
    if isinstance(raw_elem, dict):
        elem = raw_elem.get("elem", raw_elem)
    else:
        return None, 0, 0

    if not isinstance(elem, dict):
        return None, 0, 0

    value = elem.get("val") or elem.get("key")
    ip = _string_value(value)
    counter = elem.get("counter") or raw_elem.get("counter") or {}
    if not isinstance(counter, dict):
        counter = {}

    packets = int(counter.get("packets", 0) or 0)
    byte_count = int(counter.get("bytes", 0) or 0)
    return ip, packets, byte_count


def _string_value(value: object) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, list) and value:
        return _string_value(value[0])
    if isinstance(value, dict):
        for key in ("prefix", "addr", "val"):
            result = _string_value(value.get(key))
            if result:
                return result
    return None
