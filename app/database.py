from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable

from app.models import TrafficCounter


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
                """
            )

    def record_counters(
        self,
        counters: Iterable[TrafficCounter],
        *,
        bucket_seconds: int,
        now: int | None = None,
    ) -> int:
        timestamp = int(now or time.time())
        bucket_start = timestamp - (timestamp % bucket_seconds)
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

    def top_ips(
        self,
        *,
        from_ts: int,
        to_ts: int,
        limit: int,
        direction: str = "all",
    ) -> list[dict]:
        order_expr = {
            "in": "in_bytes",
            "out": "out_bytes",
            "all": "total_bytes",
        }.get(direction, "total_bytes")

        query = f"""
            SELECT
                t.ip,
                MAX(t.ip_version) AS ip_version,
                SUM(t.in_bytes) AS in_bytes,
                SUM(t.out_bytes) AS out_bytes,
                SUM(t.in_packets) AS in_packets,
                SUM(t.out_packets) AS out_packets,
                SUM(t.in_bytes + t.out_bytes) AS total_bytes,
                MIN(t.first_seen) AS first_seen,
                MAX(t.last_seen) AS last_seen,
                COALESCE(MAX(b.enabled), 0) AS blocked
            FROM traffic_bucket t
            LEFT JOIN ip_blocklist b ON b.ip = t.ip AND b.enabled = 1
            WHERE t.bucket_start >= ? AND t.bucket_start < ?
            GROUP BY t.ip
            ORDER BY {order_expr} DESC
            LIMIT ?
        """
        with self.connect() as conn:
            rows = conn.execute(query, (from_ts, to_ts, limit)).fetchall()
        return [dict(row) for row in rows]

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
        return {
            "bucket_rows": int(row["buckets"]),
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
            return int(cursor.rowcount)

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
