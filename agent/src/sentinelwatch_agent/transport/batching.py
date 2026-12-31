"""Telemetry batching for the SentinelWatch agent.

The agent must survive a backend outage without unbounded memory growth while
still preserving as much security telemetry as the configured budget allows.

Design
------
* Every telemetry type owns a bounded buffer with **two** limits: a record
  count (``max_pending_records``) and an approximate byte budget
  (``max_pending_bytes``). A count-only limit is unsafe because process and
  event-log records differ in size by orders of magnitude.
* ``add()`` always enforces both limits. Historically only ``requeue()`` did,
  so records accumulated for as long as a send was in flight.
* ``flush()`` never creates one giant batch. It splits the buffer into chunks of
  at most ``max_batch_size`` records, which caps the JSON working
  set per HTTP request.
* Overflow uses an explicit, logged *drop-oldest* policy: for periodic
  process/service/startup snapshots the newest observation is the valuable one;
  for event logs the newest events are retained as well. Every evicted record is
  counted and reported through health metrics - telemetry is never discarded
  silently.
* ``saturation()``/``is_saturated()`` let the agent apply upstream backpressure
  (slowing collectors) before the buffer is actually full.
"""

import asyncio
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, TypeVar

from ..config import AgentConfig
from ..logging import get_logger
from ..models import TelemetryBatch, TelemetryBase


#: Minimum budget for a single record's estimated size. Keeps accounting sane
#: for records whose serialisation cannot be measured.
_MIN_RECORD_BYTES = 32


def estimate_record_bytes(record: Any) -> int:
    """Best-effort serialized size of one telemetry record.

    Pydantic models expose ``model_dump_json``; other objects (test doubles,
    future record types) fall back to a stable textual representation.
    """

    try:
        dump = getattr(record, "model_dump_json", None)
        if callable(dump):
            size = len(dump().encode("utf-8"))
        else:
            size = len(
                json.dumps(record, default=str, separators=(",", ":")).encode("utf-8")
            )
    except (TypeError, ValueError, AttributeError):
        size = len(str(record).encode("utf-8", "ignore"))
    return max(_MIN_RECORD_BYTES, int(size))


@dataclass
class BatcherConfig:
    """Configuration for a telemetry batcher."""

    max_batch_size: int = 100
    max_batch_interval: float = 5.0  # seconds
    max_pending_records: int = 10000
    max_pending_bytes: int = 32 * 1024 * 1024
    backpressure_threshold: float = 0.8
    # WP-08: the batcher never compresses anything, so it carries no
    # compression setting that could imply otherwise.

    @classmethod
    def from_agent_config(cls, config: AgentConfig) -> "BatcherConfig":
        """Create config from agent configuration."""

        return cls(
            max_batch_size=config.batching.max_size,
            max_batch_interval=config.batching.max_interval,
            max_pending_records=config.batching.max_pending_records,
            max_pending_bytes=config.batching.max_pending_bytes,
            backpressure_threshold=config.batching.backpressure_threshold,
        )


@dataclass
class BatcherStats:
    """Statistics for one batcher."""

    batches_created: int = 0
    records_batched: int = 0
    batches_sent: int = 0
    records_sent: int = 0
    batches_failed: int = 0
    records_failed: int = 0
    records_dropped: int = 0
    buffered_bytes: int = 0
    total_compression_ratio: float = 0.0
    avg_batch_size: float = 0.0
    avg_batch_interval_ms: float = 0.0


class TelemetryBatcher:
    """Bounded telemetry buffer for one telemetry type."""

    def __init__(
        self,
        telemetry_type: str,
        agent_id: str,
        config: Optional[BatcherConfig] = None,
        agent_config: Optional[AgentConfig] = None,
        auto_flush: bool = True,
    ):
        self.telemetry_type = telemetry_type
        self.agent_id = agent_id
        self.config = config or (
            BatcherConfig.from_agent_config(agent_config)
            if agent_config
            else BatcherConfig()
        )
        self.logger = get_logger(
            f"sentinelwatch_agent.transport.batcher.{telemetry_type}"
        )

        self._buffer: List[TelemetryBase] = []
        # ``id(record) -> approximate serialized bytes``. Keyed by identity so
        # the list stays a plain, cheap deque of records.
        self._sizes: Dict[int, int] = {}
        self._buffer_bytes = 0
        self._sequence = 0
        self._last_flush = time.monotonic()
        self._flush_task: Optional[asyncio.Task] = None
        self._running = False
        self._auto_flush = auto_flush
        self._lock = asyncio.Lock()
        self.stats = BatcherStats()

    # ------------------------------------------------------------- lifecycle
    async def start(self) -> None:
        """Start the batcher's flush timer."""

        if self._running:
            return

        self._running = True
        if self._auto_flush:
            self._flush_task = asyncio.create_task(self._flush_loop())
        self.logger.info(
            "batcher_started",
            telemetry_type=self.telemetry_type,
            max_batch_size=self.config.max_batch_size,
            max_batch_interval=self.config.max_batch_interval,
            max_pending_records=self.config.max_pending_records,
            max_pending_bytes=self.config.max_pending_bytes,
        )

    async def stop(self) -> None:
        """Stop the batcher and flush remaining records."""

        self._running = False

        if self._flush_task:
            self._flush_task.cancel()
            try:
                await self._flush_task
            except asyncio.CancelledError:
                pass

        # Only standalone batchers own their flush destination. The multi-batcher
        # uses the agent's HTTP flush loop to drain externally managed buffers.
        if self._auto_flush:
            await self.flush()

        self.logger.info("batcher_stopped", telemetry_type=self.telemetry_type)

    # ---------------------------------------------------------- accounting
    def _size_of(self, record: Any) -> int:
        marker = id(record)
        size = self._sizes.get(marker)
        if size is None:
            size = estimate_record_bytes(record)
            self._sizes[marker] = size
        return size

    def _resync_accounting(self) -> None:
        """Recompute byte totals when callers/tests replace ``_buffer``.

        The hot path keeps totals incrementally; this guard costs O(n) only when
        the size map no longer matches the buffer (direct assignment in tests or
        a future code path that rebuilds the list).
        """

        if len(self._sizes) == len(self._buffer) and all(
            id(record) in self._sizes for record in self._buffer
        ):
            return
        self._sizes = {id(record): estimate_record_bytes(record) for record in self._buffer}
        self._buffer_bytes = sum(self._sizes.values())

    def _evict_until_within_bounds(self) -> int:
        """Drop oldest records until both limits hold. Returns the drop count."""

        dropped = 0
        while self._buffer and (
            len(self._buffer) > self.config.max_pending_records
            or self._buffer_bytes > self.config.max_pending_bytes
        ):
            evicted = self._buffer.pop(0)
            self._buffer_bytes -= self._sizes.pop(id(evicted), _MIN_RECORD_BYTES)
            self._buffer_bytes = max(0, self._buffer_bytes)
            dropped += 1
        return dropped

    def _record_drop(self, dropped: int, reason: str) -> None:
        if dropped <= 0:
            return
        self.stats.records_dropped += dropped
        self.logger.error(
            "telemetry_buffer_overflow",
            telemetry_type=self.telemetry_type,
            dropped_records=dropped,
            buffered_records=len(self._buffer),
            buffered_bytes=self._buffer_bytes,
            max_pending_records=self.config.max_pending_records,
            max_pending_bytes=self.config.max_pending_bytes,
            overflow_policy="drop_oldest",
            reason=reason,
            message=(
                "Bounded telemetry buffer is full; the oldest records were "
                "evicted and counted in records_dropped."
            ),
        )

    # ------------------------------------------------------------------ add
    async def add(self, record) -> int:
        """Buffer one record and return the number of records evicted.

        Returns ``0`` in the normal case. A non-zero return means this add (or
        an earlier queued record) caused an overflow eviction; the caller is
        expected to surface it through health counters.
        """

        async with self._lock:
            # Assign sequence number
            self._sequence += 1
            record.sequence = self._sequence
            record.agent_id = self.agent_id

            size = estimate_record_bytes(record)
            self._buffer.append(record)
            self._sizes[id(record)] = size
            self._buffer_bytes += size

            dropped = self._evict_until_within_bounds()
            self.stats.buffered_bytes = self._buffer_bytes
            self._record_drop(dropped, reason="buffer_capacity")

            if self._auto_flush and len(self._buffer) >= self.config.max_batch_size:
                self._flush_locked(max_batches=1)
            return dropped

    # ---------------------------------------------------------------- flush
    async def flush(self, max_batches: int = 1) -> List[TelemetryBatch]:
        """Flush up to ``max_batches`` chunks of the buffer."""

        async with self._lock:
            return self._flush_locked(max_batches=max_batches)

    def _flush_locked(self, max_batches: int = 1) -> List[TelemetryBatch]:
        """Split the buffer into chunks (must hold the lock)."""

        self._resync_accounting()
        batches: List[TelemetryBatch] = []
        for _ in range(max(1, int(max_batches))):
            if not self._buffer:
                break
            chunk = self._buffer[: self.config.max_batch_size]
            del self._buffer[: len(chunk)]
            for record in chunk:
                self._buffer_bytes -= self._sizes.pop(id(record), _MIN_RECORD_BYTES)
            self._buffer_bytes = max(0, self._buffer_bytes)

            batch = TelemetryBatch(
                agent_id=self.agent_id,
                telemetry_type=self.telemetry_type,
                records=chunk,
                collected_at=datetime.now(timezone.utc),
                compressed=False,  # The transport never compresses (WP-08).
            )

            now = time.monotonic()
            interval_ms = (now - self._last_flush) * 1000
            self.stats.batches_created += 1
            self.stats.records_batched += len(chunk)
            self.stats.avg_batch_size = (
                self.stats.avg_batch_size * (self.stats.batches_created - 1)
                + len(chunk)
            ) / self.stats.batches_created
            self.stats.avg_batch_interval_ms = (
                self.stats.avg_batch_interval_ms * (self.stats.batches_created - 1)
                + interval_ms
            ) / self.stats.batches_created
            self.stats.buffered_bytes = self._buffer_bytes
            self._last_flush = now

            self.logger.debug(
                "batch_created",
                telemetry_type=self.telemetry_type,
                record_count=len(batch.records),
                buffered_bytes=self._buffer_bytes,
                sequence_start=batch.records[0].sequence if batch.records else 0,
                sequence_end=batch.records[-1].sequence if batch.records else 0,
            )
            batches.append(batch)

            if len(chunk) < self.config.max_batch_size:
                break

        return batches

    async def requeue(self, records: list[TelemetryBase]) -> int:
        """Put a failed batch ahead of newer records.

        The queue remains bounded; the oldest records are dropped first and the
        number is returned so the agent can expose the loss in logs/health.
        """

        if not records:
            return 0
        async with self._lock:
            self._resync_accounting()
            incoming = list(records)
            for record in incoming:
                self._sizes.setdefault(id(record), estimate_record_bytes(record))
            combined = sorted(
                [*incoming, *self._buffer], key=lambda item: item.sequence
            )
            self._buffer = combined
            self._buffer_bytes = sum(
                self._sizes.get(id(item), _MIN_RECORD_BYTES) for item in combined
            )
            self._sequence = max(
                [self._sequence, *(item.sequence for item in combined)]
            )
            overflow = self._evict_until_within_bounds()
            self.stats.buffered_bytes = self._buffer_bytes
            self._record_drop(overflow, reason="requeue_capacity")
            return overflow

    # ------------------------------------------------------------ telemetry
    def buffer_size(self) -> int:
        """Current buffered record count."""

        return len(self._buffer)

    def buffer_bytes(self) -> int:
        """Approximate buffered payload size."""

        return self._buffer_bytes

    def saturation(self) -> float:
        """Highest fraction of either capacity currently in use (0.0-1.0+)."""

        record_ratio = (
            len(self._buffer) / self.config.max_pending_records
            if self.config.max_pending_records > 0
            else 0.0
        )
        byte_ratio = (
            self._buffer_bytes / self.config.max_pending_bytes
            if self.config.max_pending_bytes > 0
            else 0.0
        )
        return max(record_ratio, byte_ratio)

    def is_saturated(self, threshold: Optional[float] = None) -> bool:
        limit = self.config.backpressure_threshold if threshold is None else threshold
        return self.saturation() >= limit

    async def _flush_loop(self) -> None:
        """Background task that flushes on interval."""

        while self._running:
            try:
                await asyncio.sleep(self.config.max_batch_interval)
                if self._buffer:
                    await self.flush()
            except asyncio.CancelledError:
                break
            except Exception as e:
                self.logger.error(
                    "flush_loop_error",
                    telemetry_type=self.telemetry_type,
                    error=str(e),
                    exc_info=True,
                )
                await asyncio.sleep(1)  # Brief pause before retry

    def get_stats(self) -> BatcherStats:
        """Get batcher statistics."""

        return self.stats

    def is_empty(self) -> bool:
        """Check if buffer is empty."""

        return len(self._buffer) == 0


T = TypeVar("T", bound=TelemetryBase)


class MultiTelemetryBatcher:
    """Manages bounded batchers for multiple telemetry types."""

    def __init__(
        self,
        agent_id: str,
        config: Optional[AgentConfig] = None,
    ):
        self.agent_id = agent_id
        self.config = config
        self.logger = get_logger("sentinelwatch_agent.transport.multi_batcher")

        self._batchers: Dict[str, TelemetryBatcher] = {}
        self._running = False

        # Service/startup inventory snapshots are small and time-sensitive for
        # the dashboard, so they flush ahead of high-volume process/event data.
        self._flush_order = ["service", "startup", "process", "eventlog"]
        for t in self._flush_order:
            self._batchers[t] = TelemetryBatcher(
                telemetry_type=t,
                agent_id=agent_id,
                agent_config=config,
                auto_flush=False,
            )

    async def start(self) -> None:
        """Start all batchers."""

        if self._running:
            return

        self._running = True
        for batcher in self._batchers.values():
            await batcher.start()

        self.logger.info(
            "multi_batcher_started", telemetry_types=list(self._batchers.keys())
        )

    async def stop(self) -> None:
        """Stop all batchers."""

        self._running = False

        for batcher in self._batchers.values():
            await batcher.stop()

        self.logger.info("multi_batcher_stopped")

    def get_batcher(self, telemetry_type: str) -> Optional[TelemetryBatcher]:
        """Get batcher for specific telemetry type."""

        return self._batchers.get(telemetry_type)

    async def add_record(self, telemetry_type: str, record: T) -> int:
        """Add a record to the appropriate batcher; returns evicted count."""

        batcher = self._batchers.get(telemetry_type)
        if batcher:
            return await batcher.add(record)
        self.logger.warning("unknown_telemetry_type", telemetry_type=telemetry_type)
        return 0

    async def flush_all(
        self, max_batches_per_type: int = 2
    ) -> Dict[str, List[TelemetryBatch]]:
        """Flush every batcher, returning bounded chunks per telemetry type."""

        results: Dict[str, List[TelemetryBatch]] = {}
        ordered_types = [t for t in self._flush_order if t in self._batchers]
        ordered_types.extend(t for t in self._batchers if t not in ordered_types)
        for telemetry_type in ordered_types:
            batcher = self._batchers[telemetry_type]
            batches = await batcher.flush(max_batches=max_batches_per_type)
            if batches:
                results[telemetry_type] = batches
        return results

    async def drain_all(self) -> Dict[str, List[TelemetryBatch]]:
        """Remove every buffered record as bounded batches for shutdown spooling.

        Used only after producers are stopped so the durable disk spool can
        receive leftovers without building one oversized payload.
        """

        results: Dict[str, List[TelemetryBatch]] = {}
        ordered_types = [t for t in self._flush_order if t in self._batchers]
        ordered_types.extend(t for t in self._batchers if t not in ordered_types)
        for telemetry_type in ordered_types:
            batcher = self._batchers[telemetry_type]
            batches: List[TelemetryBatch] = []
            while batcher.buffer_size() > 0:
                chunk = await batcher.flush(max_batches=10)
                if not chunk:
                    break
                batches.extend(chunk)
            if batches:
                results[telemetry_type] = batches
        return results

    async def requeue(self, telemetry_type: str, batch: TelemetryBatch) -> int:
        """Requeue one unsuccessful upload for retry after connectivity returns."""

        batcher = self._batchers.get(telemetry_type)
        if batcher is None:
            self.logger.error(
                "cannot_requeue_unknown_telemetry_type", telemetry_type=telemetry_type
            )
            return len(batch.records)
        return await batcher.requeue(batch.records)

    async def restore_records(self, telemetry_type: str, records: list) -> int:
        """Restore previously spooled records, preserving their sequences.

        Sequence numbers are not reassigned: the backend uses them (together
        with ``collected_at``) for ingestion idempotency, so a spooled retry
        after a restart must carry the same identity as the original batch.
        """

        batcher = self._batchers.get(telemetry_type)
        if batcher is None:
            self.logger.error(
                "cannot_restore_unknown_telemetry_type", telemetry_type=telemetry_type
            )
            return len(records)
        return await batcher.requeue(records)

    def get_all_stats(self) -> Dict[str, BatcherStats]:
        """Get statistics for all batchers."""

        return {t: b.get_stats() for t, b in self._batchers.items()}

    def total_buffered_records(self) -> int:
        """Get total number of records across all buffers."""

        return sum(b.buffer_size() for b in self._batchers.values())

    def total_buffered_bytes(self) -> int:
        """Get approximate buffered bytes across all buffers."""

        return sum(b.buffer_bytes() for b in self._batchers.values())

    def total_dropped_records(self) -> int:
        """Records evicted by bounded buffers since this process started."""

        return sum(b.get_stats().records_dropped for b in self._batchers.values())

    def saturation(self) -> float:
        """Maximum saturation across telemetry types (0.0-1.0+)."""

        if not self._batchers:
            return 0.0
        return max(b.saturation() for b in self._batchers.values())

    def is_saturated(self, threshold: Optional[float] = None) -> bool:
        """Whether any buffer has reached the backpressure threshold."""

        if not self._batchers:
            return False
        return any(b.is_saturated(threshold) for b in self._batchers.values())
