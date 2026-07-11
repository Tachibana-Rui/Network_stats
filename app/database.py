from __future__ import annotations

import json
import re
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable

from app.models import PortCounter, PortPeerCounter, TrafficCounter


_FILTER_TEXT_FIELDS = {
    "ip": "a.ip",
    "host": "m.hostname",
    "hostname": "m.hostname",
    "主机": "m.hostname",
    "主机名": "m.hostname",
    "isp": "m.isp",
    "org": "m.org",
    "asn": "m.asn",
    "location": "m.location",
    "loc": "m.location",
    "country": "m.country",
    "region": "m.region",
    "city": "m.city",
    "归属": "m.location",
    "地区": "m.location",
}

_FILTER_NUMBER_FIELDS = {
    "in": "a.in_bytes",
    "inbound": "a.in_bytes",
    "in_bytes": "a.in_bytes",
    "入站": "a.in_bytes",
    "out": "a.out_bytes",
    "outbound": "a.out_bytes",
    "out_bytes": "a.out_bytes",
    "出站": "a.out_bytes",
    "total": "a.total_bytes",
    "total_bytes": "a.total_bytes",
    "总量": "a.total_bytes",
    "in_packets": "a.in_packets",
    "out_packets": "a.out_packets",
    "packets": "(a.in_packets + a.out_packets)",
}

_BYTE_UNITS = {
    "": 1,
    "b": 1,
    "byte": 1,
    "bytes": 1,
    "k": 1024,
    "kb": 1000,
    "kib": 1024,
    "m": 1024**2,
    "mb": 1000**2,
    "mib": 1024**2,
    "g": 1024**3,
    "gb": 1000**3,
    "gib": 1024**3,
    "t": 1024**4,
    "tb": 1000**4,
    "tib": 1024**4,
}


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS traffic_bucket (
                    bucket_start INTEGER NOT NULL,
                    bucket_seconds INTEGER NOT NULL,
                    ip TEXT NOT NULL,
                    ip_version INTEGER NOT NULL,
                    in_bytes INTEGER NOT NULL DEFAULT 0,
                    out_bytes INTEGER NOT NULL DEFAULT 0,
                    in_packets INTEGER NOT NULL DEFAULT 0,
                    out_packets INTEGER NOT NULL DEFAULT 0,
                    first_seen INTEGER,
                    last_seen INTEGER,
                    PRIMARY KEY (bucket_start, bucket_seconds, ip)
                );

                CREATE INDEX IF NOT EXISTS idx_traffic_bucket_time
                    ON traffic_bucket (bucket_start);

                CREATE INDEX IF NOT EXISTS idx_traffic_bucket_ip_time
                    ON traffic_bucket (ip, bucket_start);

                CREATE TABLE IF NOT EXISTS counter_state (
                    direction TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    ip_version INTEGER NOT NULL,
                    bytes INTEGER NOT NULL,
                    packets INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY (direction, ip)
                );

                CREATE TABLE IF NOT EXISTS traffic_port_bucket (
                    bucket_start INTEGER NOT NULL,
                    bucket_seconds INTEGER NOT NULL,
                    direction TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    bytes INTEGER NOT NULL DEFAULT 0,
                    packets INTEGER NOT NULL DEFAULT 0,
                    first_seen INTEGER,
                    last_seen INTEGER,
                    PRIMARY KEY (bucket_start, bucket_seconds, direction, protocol, port)
                );

                CREATE INDEX IF NOT EXISTS idx_traffic_port_bucket_time
                    ON traffic_port_bucket (bucket_start);

                CREATE INDEX IF NOT EXISTS idx_traffic_port_bucket_port_time
                    ON traffic_port_bucket (protocol, port, bucket_start);

                CREATE TABLE IF NOT EXISTS port_counter_state (
                    direction TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    bytes INTEGER NOT NULL,
                    packets INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY (direction, protocol, port)
                );

                CREATE TABLE IF NOT EXISTS traffic_port_peer_bucket (
                    bucket_start INTEGER NOT NULL,
                    bucket_seconds INTEGER NOT NULL,
                    direction TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    peer_ip TEXT NOT NULL,
                    ip_version INTEGER NOT NULL,
                    bytes INTEGER NOT NULL DEFAULT 0,
                    packets INTEGER NOT NULL DEFAULT 0,
                    first_seen INTEGER,
                    last_seen INTEGER,
                    PRIMARY KEY (
                        bucket_start,
                        bucket_seconds,
                        direction,
                        protocol,
                        port,
                        peer_ip
                    )
                );

                CREATE INDEX IF NOT EXISTS idx_traffic_port_peer_bucket_time
                    ON traffic_port_peer_bucket (bucket_start);

                CREATE INDEX IF NOT EXISTS idx_traffic_port_peer_bucket_peer_time
                    ON traffic_port_peer_bucket (peer_ip, bucket_start);

                CREATE INDEX IF NOT EXISTS idx_traffic_port_peer_bucket_port_time
                    ON traffic_port_peer_bucket (protocol, port, bucket_start);

                CREATE TABLE IF NOT EXISTS port_peer_counter_state (
                    direction TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    peer_ip TEXT NOT NULL,
                    ip_version INTEGER NOT NULL,
                    bytes INTEGER NOT NULL,
                    packets INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY (direction, protocol, port, peer_ip)
                );

                CREATE TABLE IF NOT EXISTS monthly_usage (
                    month TEXT PRIMARY KEY,
                    in_bytes INTEGER NOT NULL DEFAULT 0,
                    out_bytes INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS app_setting (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ip_blocklist (
                    ip TEXT PRIMARY KEY,
                    ip_version INTEGER NOT NULL,
                    reason TEXT,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER,
                    created_by TEXT
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action TEXT NOT NULL,
                    ip TEXT,
                    detail TEXT,
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ip_metadata_cache (
                    ip TEXT PRIMARY KEY,
                    hostname TEXT,
                    location TEXT,
                    country TEXT,
                    region TEXT,
                    city TEXT,
                    isp TEXT,
                    org TEXT,
                    asn TEXT,
                    scope TEXT,
                    source TEXT,
                    error TEXT,
                    updated_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_ip_metadata_cache_expires
                    ON ip_metadata_cache (expires_at);

                CREATE TABLE IF NOT EXISTS suspicious_event (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT NOT NULL,
                    ip_version INTEGER NOT NULL,
                    kind TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    detail TEXT,
                    status TEXT NOT NULL DEFAULT 'open',
                    first_seen INTEGER NOT NULL,
                    last_seen INTEGER NOT NULL,
                    count INTEGER NOT NULL DEFAULT 1,
                    UNIQUE (ip, kind, status)
                );

                CREATE INDEX IF NOT EXISTS idx_suspicious_event_status_last_seen
                    ON suspicious_event (status, last_seen);
                """
            )
            self._backfill_current_month_usage(conn)

    def record_counters(
        self,
        counters: Iterable[TrafficCounter],
        *,
        bucket_seconds: int,
        now: int | None = None,
    ) -> int:
        timestamp = int(now or time.time())
        bucket_start = timestamp - (timestamp % bucket_seconds)
        month = time.strftime("%Y-%m", time.localtime(timestamp))
        changed_rows = 0

        with self.connect() as conn:
            for counter in counters:
                if counter.direction not in {"in", "out"}:
                    continue

                previous = conn.execute(
                    """
                    SELECT bytes, packets
                    FROM counter_state
                    WHERE direction = ? AND ip = ?
                    """,
                    (counter.direction, counter.ip),
                ).fetchone()

                if previous is None:
                    delta_bytes = counter.bytes
                    delta_packets = counter.packets
                else:
                    old_bytes = int(previous["bytes"])
                    old_packets = int(previous["packets"])
                    delta_bytes = counter.bytes - old_bytes
                    delta_packets = counter.packets - old_packets
                    if delta_bytes < 0:
                        delta_bytes = counter.bytes
                    if delta_packets < 0:
                        delta_packets = counter.packets

                conn.execute(
                    """
                    INSERT INTO counter_state
                        (direction, ip, ip_version, bytes, packets, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(direction, ip) DO UPDATE SET
                        ip_version = excluded.ip_version,
                        bytes = excluded.bytes,
                        packets = excluded.packets,
                        updated_at = excluded.updated_at
                    """,
                    (
                        counter.direction,
                        counter.ip,
                        counter.ip_version,
                        counter.bytes,
                        counter.packets,
                        timestamp,
                    ),
                )

                if delta_bytes <= 0 and delta_packets <= 0:
                    continue

                in_bytes = delta_bytes if counter.direction == "in" else 0
                out_bytes = delta_bytes if counter.direction == "out" else 0
                in_packets = delta_packets if counter.direction == "in" else 0
                out_packets = delta_packets if counter.direction == "out" else 0

                conn.execute(
                    """
                    INSERT INTO monthly_usage (month, in_bytes, out_bytes, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(month) DO UPDATE SET
                        in_bytes = monthly_usage.in_bytes + excluded.in_bytes,
                        out_bytes = monthly_usage.out_bytes + excluded.out_bytes,
                        updated_at = excluded.updated_at
                    """,
                    (month, in_bytes, out_bytes, timestamp),
                )

                conn.execute(
                    """
                    INSERT INTO traffic_bucket
                        (
                            bucket_start,
                            bucket_seconds,
                            ip,
                            ip_version,
                            in_bytes,
                            out_bytes,
                            in_packets,
                            out_packets,
                            first_seen,
                            last_seen
                        )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(bucket_start, bucket_seconds, ip) DO UPDATE SET
                        ip_version = excluded.ip_version,
                        in_bytes = traffic_bucket.in_bytes + excluded.in_bytes,
                        out_bytes = traffic_bucket.out_bytes + excluded.out_bytes,
                        in_packets = traffic_bucket.in_packets + excluded.in_packets,
                        out_packets = traffic_bucket.out_packets + excluded.out_packets,
                        last_seen = excluded.last_seen
                    """,
                    (
                        bucket_start,
                        bucket_seconds,
                        counter.ip,
                        counter.ip_version,
                        in_bytes,
                        out_bytes,
                        in_packets,
                        out_packets,
                        timestamp,
                        timestamp,
                    ),
                )
                changed_rows += 1

        return changed_rows

    def record_port_counters(
        self,
        counters: Iterable[PortCounter],
        *,
        bucket_seconds: int,
        now: int | None = None,
    ) -> int:
        timestamp = int(now or time.time())
        bucket_start = timestamp - (timestamp % bucket_seconds)
        changed_rows = 0

        with self.connect() as conn:
            for counter in counters:
                if counter.direction not in {"in", "out"} or counter.protocol not in {"tcp", "udp"}:
                    continue
                if counter.port < 1 or counter.port > 65535:
                    continue

                previous = conn.execute(
                    """
                    SELECT bytes, packets
                    FROM port_counter_state
                    WHERE direction = ? AND protocol = ? AND port = ?
                    """,
                    (counter.direction, counter.protocol, counter.port),
                ).fetchone()

                if previous is None:
                    delta_bytes = counter.bytes
                    delta_packets = counter.packets
                else:
                    old_bytes = int(previous["bytes"])
                    old_packets = int(previous["packets"])
                    delta_bytes = counter.bytes - old_bytes
                    delta_packets = counter.packets - old_packets
                    if delta_bytes < 0:
                        delta_bytes = counter.bytes
                    if delta_packets < 0:
                        delta_packets = counter.packets

                conn.execute(
                    """
                    INSERT INTO port_counter_state
                        (direction, protocol, port, bytes, packets, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(direction, protocol, port) DO UPDATE SET
                        bytes = excluded.bytes,
                        packets = excluded.packets,
                        updated_at = excluded.updated_at
                    """,
                    (
                        counter.direction,
                        counter.protocol,
                        counter.port,
                        counter.bytes,
                        counter.packets,
                        timestamp,
                    ),
                )

                if delta_bytes <= 0 and delta_packets <= 0:
                    continue

                conn.execute(
                    """
                    INSERT INTO traffic_port_bucket
                        (
                            bucket_start,
                            bucket_seconds,
                            direction,
                            protocol,
                            port,
                            bytes,
                            packets,
                            first_seen,
                            last_seen
                        )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(bucket_start, bucket_seconds, direction, protocol, port)
                    DO UPDATE SET
                        bytes = traffic_port_bucket.bytes + excluded.bytes,
                        packets = traffic_port_bucket.packets + excluded.packets,
                        last_seen = excluded.last_seen
                    """,
                    (
                        bucket_start,
                        bucket_seconds,
                        counter.direction,
                        counter.protocol,
                        counter.port,
                        delta_bytes,
                        delta_packets,
                        timestamp,
                        timestamp,
                    ),
                )
                changed_rows += 1

        return changed_rows

    def record_port_peer_counters(
        self,
        counters: Iterable[PortPeerCounter],
        *,
        bucket_seconds: int,
        now: int | None = None,
    ) -> int:
        timestamp = int(now or time.time())
        bucket_start = timestamp - (timestamp % bucket_seconds)
        changed_rows = 0

        with self.connect() as conn:
            for counter in counters:
                if counter.direction not in {"in", "out"} or counter.protocol not in {"tcp", "udp"}:
                    continue
                if counter.port < 1 or counter.port > 65535:
                    continue

                previous = conn.execute(
                    """
                    SELECT bytes, packets
                    FROM port_peer_counter_state
                    WHERE direction = ? AND protocol = ? AND port = ? AND peer_ip = ?
                    """,
                    (
                        counter.direction,
                        counter.protocol,
                        counter.port,
                        counter.peer_ip,
                    ),
                ).fetchone()

                if previous is None:
                    delta_bytes = counter.bytes
                    delta_packets = counter.packets
                else:
                    old_bytes = int(previous["bytes"])
                    old_packets = int(previous["packets"])
                    delta_bytes = counter.bytes - old_bytes
                    delta_packets = counter.packets - old_packets
                    if delta_bytes < 0:
                        delta_bytes = counter.bytes
                    if delta_packets < 0:
                        delta_packets = counter.packets

                conn.execute(
                    """
                    INSERT INTO port_peer_counter_state
                        (
                            direction,
                            protocol,
                            port,
                            peer_ip,
                            ip_version,
                            bytes,
                            packets,
                            updated_at
                        )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(direction, protocol, port, peer_ip) DO UPDATE SET
                        ip_version = excluded.ip_version,
                        bytes = excluded.bytes,
                        packets = excluded.packets,
                        updated_at = excluded.updated_at
                    """,
                    (
                        counter.direction,
                        counter.protocol,
                        counter.port,
                        counter.peer_ip,
                        counter.ip_version,
                        counter.bytes,
                        counter.packets,
                        timestamp,
                    ),
                )

                if delta_bytes <= 0 and delta_packets <= 0:
                    continue

                conn.execute(
                    """
                    INSERT INTO traffic_port_peer_bucket
                        (
                            bucket_start,
                            bucket_seconds,
                            direction,
                            protocol,
                            port,
                            peer_ip,
                            ip_version,
                            bytes,
                            packets,
                            first_seen,
                            last_seen
                        )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(
                        bucket_start,
                        bucket_seconds,
                        direction,
                        protocol,
                        port,
                        peer_ip
                    )
                    DO UPDATE SET
                        ip_version = excluded.ip_version,
                        bytes = traffic_port_peer_bucket.bytes + excluded.bytes,
                        packets = traffic_port_peer_bucket.packets + excluded.packets,
                        last_seen = excluded.last_seen
                    """,
                    (
                        bucket_start,
                        bucket_seconds,
                        counter.direction,
                        counter.protocol,
                        counter.port,
                        counter.peer_ip,
                        counter.ip_version,
                        delta_bytes,
                        delta_packets,
                        timestamp,
                        timestamp,
                    ),
                )
                changed_rows += 1

        return changed_rows

    def top_ports(
        self,
        *,
        from_ts: int,
        to_ts: int,
        limit: int,
        direction: str = "all",
        protocol: str = "all",
    ) -> list[dict]:
        where = ["bucket_start >= ?", "bucket_start < ?"]
        params: list[object] = [from_ts, to_ts]
        if direction in {"in", "out"}:
            where.append("direction = ?")
            params.append(direction)
        if protocol in {"tcp", "udp"}:
            where.append("protocol = ?")
            params.append(protocol)
        params.append(limit)

        with self.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT
                    protocol,
                    port,
                    SUM(CASE WHEN direction = 'in' THEN bytes ELSE 0 END) AS in_bytes,
                    SUM(CASE WHEN direction = 'out' THEN bytes ELSE 0 END) AS out_bytes,
                    SUM(bytes) AS total_bytes,
                    SUM(CASE WHEN direction = 'in' THEN packets ELSE 0 END) AS in_packets,
                    SUM(CASE WHEN direction = 'out' THEN packets ELSE 0 END) AS out_packets,
                    MIN(first_seen) AS first_seen,
                    MAX(last_seen) AS last_seen
                FROM traffic_port_bucket
                WHERE {" AND ".join(where)}
                GROUP BY protocol, port
                ORDER BY total_bytes DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        return [dict(row) for row in rows]

    def top_port_peers(
        self,
        *,
        from_ts: int,
        to_ts: int,
        limit: int,
        direction: str = "all",
        protocol: str = "all",
    ) -> list[dict]:
        where = ["bucket_start >= ?", "bucket_start < ?"]
        params: list[object] = [from_ts, to_ts]
        if direction in {"in", "out"}:
            where.append("direction = ?")
            params.append(direction)
        if protocol in {"tcp", "udp"}:
            where.append("protocol = ?")
            params.append(protocol)
        params.append(limit)

        with self.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT
                    protocol,
                    port,
                    peer_ip,
                    MAX(ip_version) AS ip_version,
                    SUM(CASE WHEN direction = 'in' THEN bytes ELSE 0 END) AS in_bytes,
                    SUM(CASE WHEN direction = 'out' THEN bytes ELSE 0 END) AS out_bytes,
                    SUM(bytes) AS total_bytes,
                    SUM(CASE WHEN direction = 'in' THEN packets ELSE 0 END) AS in_packets,
                    SUM(CASE WHEN direction = 'out' THEN packets ELSE 0 END) AS out_packets,
                    MIN(first_seen) AS first_seen,
                    MAX(last_seen) AS last_seen
                FROM traffic_port_peer_bucket
                WHERE {" AND ".join(where)}
                GROUP BY protocol, port, peer_ip
                ORDER BY total_bytes DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        return [dict(row) for row in rows]

    def monthly_usage(self, month: str | None = None) -> dict:
        selected_month = month or time.strftime("%Y-%m", time.localtime())
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT month, in_bytes, out_bytes, updated_at
                FROM monthly_usage
                WHERE month = ?
                """,
                (selected_month,),
            ).fetchone()
        if row is None:
            return {
                "month": selected_month,
                "in_bytes": 0,
                "out_bytes": 0,
                "total_bytes": 0,
                "updated_at": None,
            }
        result = dict(row)
        result["total_bytes"] = int(result["in_bytes"]) + int(result["out_bytes"])
        return result

    def get_setting(self, key: str) -> str | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT value FROM app_setting WHERE key = ?",
                (key,),
            ).fetchone()
        if row is None:
            return None
        return str(row["value"])

    def set_setting(self, key: str, value: str) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO app_setting (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    updated_at = excluded.updated_at
                """,
                (key, value, int(time.time())),
            )

    def top_ips(
        self,
        *,
        from_ts: int,
        to_ts: int,
        limit: int,
        direction: str = "all",
        ip_version: int | None = None,
        filter_expr: str = "",
    ) -> list[dict]:
        order_expr = {
            "in": "in_bytes",
            "out": "out_bytes",
            "all": "total_bytes",
        }.get(direction, "total_bytes")

        aggregate_where = ["t.bucket_start >= ?", "t.bucket_start < ?"]
        params: list[object] = [from_ts, to_ts]
        if ip_version in {4, 6}:
            aggregate_where.append("t.ip_version = ?")
            params.append(ip_version)

        filter_sql, filter_params = _compile_filter(filter_expr)
        outer_where = f"WHERE {filter_sql}" if filter_sql else ""
        params.extend(filter_params)
        params.append(limit)

        query = f"""
            WITH aggregated AS (
                SELECT
                    t.ip,
                    MAX(t.ip_version) AS ip_version,
                    SUM(t.in_bytes) AS in_bytes,
                    SUM(t.out_bytes) AS out_bytes,
                    SUM(t.in_packets) AS in_packets,
                    SUM(t.out_packets) AS out_packets,
                    SUM(t.in_bytes + t.out_bytes) AS total_bytes,
                    MIN(t.first_seen) AS first_seen,
                    MAX(t.last_seen) AS last_seen
                FROM traffic_bucket t
                WHERE {" AND ".join(aggregate_where)}
                GROUP BY t.ip
            )
            SELECT
                a.ip,
                a.ip_version,
                a.in_bytes,
                a.out_bytes,
                a.in_packets,
                a.out_packets,
                a.total_bytes,
                a.first_seen,
                a.last_seen,
                COALESCE(MAX(b.enabled), 0) AS blocked
            FROM aggregated a
            LEFT JOIN ip_blocklist b ON b.ip = a.ip AND b.enabled = 1
            LEFT JOIN ip_metadata_cache m ON m.ip = a.ip
            {outer_where}
            GROUP BY a.ip
            ORDER BY {order_expr} DESC
            LIMIT ?
        """
        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def ip_metadata(self, ips: Iterable[str]) -> dict[str, dict]:
        ip_list = list(dict.fromkeys(ips))
        if not ip_list:
            return {}

        placeholders = ",".join("?" for _ in ip_list)
        with self.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT
                    ip,
                    hostname,
                    location,
                    country,
                    region,
                    city,
                    isp,
                    org,
                    asn,
                    scope,
                    source,
                    error,
                    updated_at,
                    expires_at
                FROM ip_metadata_cache
                WHERE ip IN ({placeholders})
                """,
                ip_list,
            ).fetchall()
        return {str(row["ip"]): dict(row) for row in rows}

    def upsert_ip_metadata(self, records: Iterable[dict]) -> None:
        rows = list(records)
        if not rows:
            return

        with self.connect() as conn:
            conn.executemany(
                """
                INSERT INTO ip_metadata_cache
                    (
                        ip,
                        hostname,
                        location,
                        country,
                        region,
                        city,
                        isp,
                        org,
                        asn,
                        scope,
                        source,
                        error,
                        updated_at,
                        expires_at
                    )
                VALUES (
                    :ip,
                    :hostname,
                    :location,
                    :country,
                    :region,
                    :city,
                    :isp,
                    :org,
                    :asn,
                    :scope,
                    :source,
                    :error,
                    :updated_at,
                    :expires_at
                )
                ON CONFLICT(ip) DO UPDATE SET
                    hostname = excluded.hostname,
                    location = excluded.location,
                    country = excluded.country,
                    region = excluded.region,
                    city = excluded.city,
                    isp = excluded.isp,
                    org = excluded.org,
                    asn = excluded.asn,
                    scope = excluded.scope,
                    source = excluded.source,
                    error = excluded.error,
                    updated_at = excluded.updated_at,
                    expires_at = excluded.expires_at
                """,
                rows,
            )

    def record_suspicious_events(self, events: Iterable[dict]) -> int:
        rows = list(events)
        if not rows:
            return 0

        with self.connect() as conn:
            for event in rows:
                conn.execute(
                    """
                    INSERT INTO suspicious_event
                        (
                            ip,
                            ip_version,
                            kind,
                            severity,
                            summary,
                            detail,
                            status,
                            first_seen,
                            last_seen,
                            count
                        )
                    VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, 1)
                    ON CONFLICT(ip, kind, status) DO UPDATE SET
                        ip_version = excluded.ip_version,
                        severity = excluded.severity,
                        summary = excluded.summary,
                        detail = excluded.detail,
                        last_seen = excluded.last_seen,
                        count = suspicious_event.count + 1
                    """,
                    (
                        event["ip"],
                        int(event["ip_version"]),
                        event["kind"],
                        event["severity"],
                        event["summary"],
                        json.dumps(event.get("detail", {}), ensure_ascii=True),
                        int(event["first_seen"]),
                        int(event["last_seen"]),
                    ),
                )
        return len(rows)

    def suspicious_events(self, *, limit: int = 50, status: str = "open") -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    id,
                    ip,
                    ip_version,
                    kind,
                    severity,
                    summary,
                    detail,
                    status,
                    first_seen,
                    last_seen,
                    count
                FROM suspicious_event
                WHERE status = ?
                ORDER BY last_seen DESC
                LIMIT ?
                """,
                (status, limit),
            ).fetchall()

        result: list[dict] = []
        for row in rows:
            item = dict(row)
            try:
                item["detail"] = json.loads(item.get("detail") or "{}")
            except json.JSONDecodeError:
                item["detail"] = {}
            result.append(item)
        return result

    def dismiss_suspicious_event(self, event_id: int) -> bool:
        with self.connect() as conn:
            cursor = conn.execute(
                "UPDATE suspicious_event SET status = 'dismissed' WHERE id = ?",
                (event_id,),
            )
            return cursor.rowcount > 0

    def totals(self) -> dict:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS buckets,
                    COALESCE(SUM(in_bytes), 0) AS in_bytes,
                    COALESCE(SUM(out_bytes), 0) AS out_bytes
                FROM traffic_bucket
                """
            ).fetchone()
            blocks = conn.execute(
                "SELECT COUNT(*) AS count FROM ip_blocklist WHERE enabled = 1"
            ).fetchone()
            port_rows = conn.execute(
                "SELECT COUNT(*) AS count FROM traffic_port_bucket"
            ).fetchone()
            port_peer_rows = conn.execute(
                "SELECT COUNT(*) AS count FROM traffic_port_peer_bucket"
            ).fetchone()
        return {
            "bucket_rows": int(row["buckets"]),
            "port_bucket_rows": int(port_rows["count"]),
            "port_peer_bucket_rows": int(port_peer_rows["count"]),
            "in_bytes": int(row["in_bytes"]),
            "out_bytes": int(row["out_bytes"]),
            "blocked_ips": int(blocks["count"]),
        }

    def upsert_block(
        self,
        *,
        ip: str,
        ip_version: int,
        reason: str | None,
        expires_at: int | None,
        created_by: str | None,
    ) -> None:
        now = int(time.time())
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO ip_blocklist
                    (ip, ip_version, reason, enabled, created_at, expires_at, created_by)
                VALUES (?, ?, ?, 1, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    ip_version = excluded.ip_version,
                    reason = excluded.reason,
                    enabled = 1,
                    expires_at = excluded.expires_at,
                    created_by = excluded.created_by
                """,
                (ip, ip_version, reason, now, expires_at, created_by),
            )
            self._audit(conn, "block", ip, {"reason": reason, "expires_at": expires_at})

    def disable_block(self, ip: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE ip_blocklist SET enabled = 0 WHERE ip = ?",
                (ip,),
            )
            self._audit(conn, "unblock", ip, {})

    def active_blocks(self) -> list[dict]:
        now = int(time.time())
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT ip, ip_version, reason, enabled, created_at, expires_at, created_by
                FROM ip_blocklist
                WHERE enabled = 1 AND (expires_at IS NULL OR expires_at > ?)
                ORDER BY created_at DESC
                """,
                (now,),
            ).fetchall()
        return [dict(row) for row in rows]

    def expire_blocks(self) -> list[str]:
        now = int(time.time())
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT ip FROM ip_blocklist
                WHERE enabled = 1 AND expires_at IS NOT NULL AND expires_at <= ?
                """,
                (now,),
            ).fetchall()
            expired = [str(row["ip"]) for row in rows]
            if expired:
                conn.executemany(
                    "UPDATE ip_blocklist SET enabled = 0 WHERE ip = ?",
                    [(ip,) for ip in expired],
                )
                for ip in expired:
                    self._audit(conn, "expire_block", ip, {})
        return expired

    def prune_traffic(self, retention_days: int) -> int:
        cutoff = int(time.time()) - retention_days * 86400
        with self.connect() as conn:
            cursor = conn.execute(
                "DELETE FROM traffic_bucket WHERE bucket_start < ?",
                (cutoff,),
            )
            rows = int(cursor.rowcount)
            port_cursor = conn.execute(
                "DELETE FROM traffic_port_bucket WHERE bucket_start < ?",
                (cutoff,),
            )
            port_peer_cursor = conn.execute(
                "DELETE FROM traffic_port_peer_bucket WHERE bucket_start < ?",
                (cutoff,),
            )
            return (
                rows
                + int(port_cursor.rowcount)
                + int(port_peer_cursor.rowcount)
            )

    def _audit(
        self,
        conn: sqlite3.Connection,
        action: str,
        ip: str | None,
        detail: dict,
    ) -> None:
        conn.execute(
            """
            INSERT INTO audit_log (action, ip, detail, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (action, ip, json.dumps(detail, ensure_ascii=True), int(time.time())),
        )

    def _backfill_current_month_usage(self, conn: sqlite3.Connection) -> None:
        now = time.localtime()
        month = f"{now.tm_year:04d}-{now.tm_mon:02d}"
        existing = conn.execute(
            "SELECT 1 FROM monthly_usage WHERE month = ?",
            (month,),
        ).fetchone()
        if existing is not None:
            return

        month_start = int(time.mktime((now.tm_year, now.tm_mon, 1, 0, 0, 0, -1, -1, -1)))
        if now.tm_mon == 12:
            next_month = (now.tm_year + 1, 1)
        else:
            next_month = (now.tm_year, now.tm_mon + 1)
        month_end = int(time.mktime((next_month[0], next_month[1], 1, 0, 0, 0, -1, -1, -1)))
        row = conn.execute(
            """
            SELECT
                COALESCE(SUM(in_bytes), 0) AS in_bytes,
                COALESCE(SUM(out_bytes), 0) AS out_bytes
            FROM traffic_bucket
            WHERE bucket_start >= ? AND bucket_start < ?
            """,
            (month_start, month_end),
        ).fetchone()
        conn.execute(
            """
            INSERT INTO monthly_usage (month, in_bytes, out_bytes, updated_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                month,
                int(row["in_bytes"] if row else 0),
                int(row["out_bytes"] if row else 0),
                int(time.time()),
            ),
        )


def _compile_filter(filter_expr: str) -> tuple[str, list[object]]:
    clauses: list[str] = []
    params: list[object] = []
    parts = [
        part.strip()
        for part in re.split(r"(?:\r?\n|;|,|&&)", filter_expr or "")
        if part.strip()
    ]

    for part in parts:
        lowered = part.casefold()
        if lowered in {"ipv4", "ip_version=4", "version=4"}:
            clauses.append("a.ip_version = ?")
            params.append(4)
            continue
        if lowered in {"ipv6", "ip_version=6", "version=6"}:
            clauses.append("a.ip_version = ?")
            params.append(6)
            continue

        text_match = re.match(r"^([\w\u4e00-\u9fff]+)\s*[:~]\s*(.+)$", part)
        if text_match:
            key = text_match.group(1).casefold()
            value = text_match.group(2).strip()
            column = _FILTER_TEXT_FIELDS.get(key)
            if not column or not value:
                continue
            clauses.append(f"LOWER(COALESCE({column}, '')) LIKE ?")
            params.append(f"%{value.casefold()}%")
            continue

        number_match = re.match(
            r"^([\w\u4e00-\u9fff]+)\s*(>=|<=|==|=|>|<)\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]*)$",
            part,
        )
        if number_match:
            key = number_match.group(1).casefold()
            operator = number_match.group(2)
            raw_value = number_match.group(3)
            unit = number_match.group(4).casefold()
            column = _FILTER_NUMBER_FIELDS.get(key)
            if not column:
                continue
            clauses.append(f"{column} {_normalize_operator(operator)} ?")
            params.append(_parse_number(raw_value, unit))

    return " AND ".join(clauses), params


def _normalize_operator(operator: str) -> str:
    if operator in {"=", "=="}:
        return "="
    return operator


def _parse_number(raw_value: str, unit: str) -> int:
    multiplier = _BYTE_UNITS.get(unit, 1)
    return int(float(raw_value) * multiplier)
