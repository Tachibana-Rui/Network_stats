from __future__ import annotations

import asyncio
import logging
import time

from app.config import AppConfig
from app.database import Database
from app.nftables import NftablesManager


logger = logging.getLogger(__name__)


class TrafficCollector:
    def __init__(self, config: AppConfig, db: Database, nft: NftablesManager) -> None:
        self.config = config
        self.db = db
        self.nft = nft
        self._stop = asyncio.Event()
        self._last_run_at: int | None = None
        self._last_error: str | None = None
        self._last_rows: int = 0

    @property
    def status(self) -> dict:
        return {
            "enabled": self.config.collector.enabled,
            "last_run_at": self._last_run_at,
            "last_error": self._last_error,
            "last_rows": self._last_rows,
            "poll_interval_seconds": self.config.collector.poll_interval_seconds,
        }

    async def run(self) -> None:
        if not self.config.collector.enabled:
            logger.info("Traffic collector disabled")
            return

        init_result = self.nft.ensure_ruleset()
        if init_result.ok:
            logger.info("nftables status: %s", init_result.message)
        else:
            logger.warning("nftables status: %s", init_result.message)

        self.nft.sync_blocks(block["ip"] for block in self.db.active_blocks())

        while not self._stop.is_set():
            try:
                await asyncio.to_thread(self.run_once)
            except Exception as exc:  # noqa: BLE001
                self._last_error = str(exc)
                logger.exception("Collector run failed")

            try:
                await asyncio.wait_for(
                    self._stop.wait(),
                    timeout=self.config.collector.poll_interval_seconds,
                )
            except asyncio.TimeoutError:
                continue

    def run_once(self) -> int:
        expired = self.db.expire_blocks()
        if expired:
            self.nft.unblock_ips(expired)

        counters = self.nft.read_counters(max_items=self.config.collector.max_tracked_ips)
        rows = self.db.record_counters(
            counters,
            bucket_seconds=self.config.collector.bucket_seconds,
        )
        self._last_run_at = int(time.time())
        self._last_rows = rows
        self._last_error = None

        if self._last_run_at % 3600 < self.config.collector.poll_interval_seconds:
            pruned = self.db.prune_traffic(self.config.collector.retention_days)
            if pruned:
                logger.info("Pruned %s old traffic rows", pruned)

        logger.debug("Collector recorded %s changed traffic rows", rows)
        return rows

    def stop(self) -> None:
        self._stop.set()
