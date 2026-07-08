from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class ServerConfig:
    host: str = "0.0.0.0"
    port: int = 8080


@dataclass(frozen=True)
class DatabaseConfig:
    path: Path


@dataclass(frozen=True)
class LoggingConfig:
    file: Path
    level: str = "INFO"
    max_bytes: int = 10 * 1024 * 1024
    backup_count: int = 3


@dataclass(frozen=True)
class AuthConfig:
    enabled: bool = True
    admin_token: str = ""
    session_cookie_name: str = "netstats_session"
    session_max_age_seconds: int = 86400
    secure_cookie: bool = False


@dataclass(frozen=True)
class CollectorConfig:
    enabled: bool = True
    poll_interval_seconds: int = 30
    bucket_seconds: int = 60
    max_tracked_ips: int = 20000
    retention_days: int = 7


@dataclass(frozen=True)
class BlockConfig:
    inbound: bool = True
    outbound: bool = False


@dataclass(frozen=True)
class NftablesConfig:
    enabled: bool = True
    nft_bin: str = "nft"
    table: str = "netstats"
    set_timeout_seconds: int = 1800
    initialize_ruleset: bool = True
    trusted_cidrs: list[str] = field(default_factory=lambda: ["127.0.0.0/8", "::1/128"])
    ignore_private_cidrs: bool = False
    block: BlockConfig = field(default_factory=BlockConfig)


@dataclass(frozen=True)
class WebConfig:
    default_top_k: int = 20
    default_minutes: int = 60
    refresh_seconds: int = 5


@dataclass(frozen=True)
class AppConfig:
    config_path: Path
    server: ServerConfig
    database: DatabaseConfig
    logging: LoggingConfig
    auth: AuthConfig
    collector: CollectorConfig
    nftables: NftablesConfig
    web: WebConfig


def load_config(path: str | Path = "config.yaml") -> AppConfig:
    config_path = Path(path).resolve()
    base_dir = config_path.parent
    if config_path.exists():
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    else:
        raw = {}

    server_raw = _section(raw, "server")
    database_raw = _section(raw, "database")
    logging_raw = _section(raw, "logging")
    auth_raw = _section(raw, "auth")
    collector_raw = _section(raw, "collector")
    nft_raw = _section(raw, "nftables")
    nft_block_raw = _section(nft_raw, "block")
    web_raw = _section(raw, "web")

    return AppConfig(
        config_path=config_path,
        server=ServerConfig(
            host=str(server_raw.get("host", "0.0.0.0")),
            port=int(server_raw.get("port", 8080)),
        ),
        database=DatabaseConfig(
            path=_resolve_path(database_raw.get("path", "data/netstats.db"), base_dir),
        ),
        logging=LoggingConfig(
            file=_resolve_path(logging_raw.get("file", "logs/netstats.log"), base_dir),
            level=str(logging_raw.get("level", "INFO")).upper(),
            max_bytes=int(logging_raw.get("max_bytes", 10 * 1024 * 1024)),
            backup_count=int(logging_raw.get("backup_count", 3)),
        ),
        auth=AuthConfig(
            enabled=bool(auth_raw.get("enabled", True)),
            admin_token=str(auth_raw.get("admin_token", "")),
            session_cookie_name=str(auth_raw.get("session_cookie_name", "netstats_session")),
            session_max_age_seconds=max(
                60,
                int(auth_raw.get("session_max_age_seconds", 86400)),
            ),
            secure_cookie=bool(auth_raw.get("secure_cookie", False)),
        ),
        collector=CollectorConfig(
            enabled=bool(collector_raw.get("enabled", True)),
            poll_interval_seconds=max(1, int(collector_raw.get("poll_interval_seconds", 30))),
            bucket_seconds=max(1, int(collector_raw.get("bucket_seconds", 60))),
            max_tracked_ips=max(1, int(collector_raw.get("max_tracked_ips", 20000))),
            retention_days=max(1, int(collector_raw.get("retention_days", 7))),
        ),
        nftables=NftablesConfig(
            enabled=bool(nft_raw.get("enabled", True)),
            nft_bin=str(nft_raw.get("nft_bin", "nft")),
            table=str(nft_raw.get("table", "netstats")),
            set_timeout_seconds=max(10, int(nft_raw.get("set_timeout_seconds", 1800))),
            initialize_ruleset=bool(nft_raw.get("initialize_ruleset", True)),
            trusted_cidrs=list(nft_raw.get("trusted_cidrs", ["127.0.0.0/8", "::1/128"])),
            ignore_private_cidrs=bool(nft_raw.get("ignore_private_cidrs", False)),
            block=BlockConfig(
                inbound=bool(nft_block_raw.get("inbound", True)),
                outbound=bool(nft_block_raw.get("outbound", False)),
            ),
        ),
        web=WebConfig(
            default_top_k=max(1, int(web_raw.get("default_top_k", 20))),
            default_minutes=max(1, int(web_raw.get("default_minutes", 60))),
            refresh_seconds=max(1, int(web_raw.get("refresh_seconds", 5))),
        ),
    )


def _section(raw: dict[str, Any], key: str) -> dict[str, Any]:
    value = raw.get(key, {})
    if isinstance(value, dict):
        return value
    return {}


def _resolve_path(value: Any, base_dir: Path) -> Path:
    path = Path(str(value))
    if path.is_absolute():
        return path
    return (base_dir / path).resolve()
