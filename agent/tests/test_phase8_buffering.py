"""Phase 8: bounded agent buffering, chunking and backpressure."""

import json

import pytest

from sentinelwatch_agent.collectors.eventlog import EventLogCollector
from sentinelwatch_agent.config import AgentConfig
from sentinelwatch_agent.transport.batching import (
    BatcherConfig,
    MultiTelemetryBatcher,
    TelemetryBatcher,
    estimate_record_bytes,
)


class Record:
    """Minimal telemetry record with a predictable serialized size."""

    def __init__(self, payload: str = "x" * 100):
        self.sequence = 0
        self.agent_id = ""
        self._payload = payload

    def model_dump_json(self) -> str:
        return json.dumps({"payload": self._payload})


def _batcher(**overrides):
    options = {
        "max_batch_size": 10,
        "max_pending_records": 1000,
        "max_pending_bytes": 10 * 1024 * 1024,
    }
    options.update(overrides)
    return TelemetryBatcher(
        "process",
        "agent-a",
        config=BatcherConfig(**options),
        auto_flush=False,
    )


@pytest.mark.asyncio
async def test_record_bound_is_enforced_on_every_add():
    batcher = _batcher(max_pending_records=5)

    dropped = 0
    for _ in range(10):
        dropped += await batcher.add(Record())

    assert dropped == 5
    assert batcher.buffer_size() == 5
    # Oldest records are evicted; the newest five survive.
    assert [record.sequence for record in batcher._buffer] == [6, 7, 8, 9, 10]
    assert batcher.get_stats().records_dropped == 5


@pytest.mark.asyncio
async def test_byte_bound_is_enforced_independently_of_record_count():
    sample = Record("y" * 400)
    one_record = estimate_record_bytes(sample)
    batcher = _batcher(
        max_pending_records=1000,
        max_pending_bytes=one_record * 4 + 16,
    )

    for _ in range(10):
        await batcher.add(Record("y" * 400))

    assert batcher.buffer_size() <= 4
    assert batcher.buffer_bytes() <= batcher.config.max_pending_bytes
    assert batcher.get_stats().records_dropped >= 6


@pytest.mark.asyncio
async def test_flush_splits_a_backlog_into_bounded_chunks():
    batcher = _batcher(max_batch_size=10, max_pending_records=1000)
    for _ in range(25):
        await batcher.add(Record())

    batches = await batcher.flush(max_batches=10)

    assert [len(batch.records) for batch in batches] == [10, 10, 5]
    assert batcher.buffer_size() == 0
    assert batcher.buffer_bytes() == 0
    assert batcher.get_stats().batches_created == 3


@pytest.mark.asyncio
async def test_flush_max_batches_limits_work_per_cycle():
    batcher = _batcher(max_batch_size=10, max_pending_records=1000)
    for _ in range(25):
        await batcher.add(Record())

    batches = await batcher.flush(max_batches=1)

    assert len(batches) == 1
    assert len(batches[0].records) == 10
    assert batcher.buffer_size() == 15


@pytest.mark.asyncio
async def test_requeue_respects_both_bounds_and_keeps_oldest_sequences():
    batcher = _batcher(max_pending_records=4, max_pending_bytes=10 * 1024 * 1024)
    batcher._buffer = []
    for _ in range(2):
        await batcher.add(Record())

    failed = []
    for _ in range(3):
        record = Record()
        record.sequence = 0
        failed.append(record)

    dropped = await batcher.requeue(failed)

    assert dropped == 1
    assert batcher.buffer_size() == 4


@pytest.mark.asyncio
async def test_saturation_reports_the_fullest_dimension():
    batcher = _batcher(max_pending_records=10, max_pending_bytes=10 * 1024 * 1024)

    for _ in range(7):
        await batcher.add(Record())
    assert batcher.is_saturated(threshold=0.8) is False

    await batcher.add(Record())
    assert batcher.is_saturated(threshold=0.8) is True
    assert batcher.saturation() == pytest.approx(0.8)


@pytest.mark.asyncio
async def test_multi_batcher_exposes_totals_and_chunk_lists():
    multi = MultiTelemetryBatcher("agent-a", AgentConfig())
    try:
        for _ in range(3):
            await multi.add_record("process", Record())
            await multi.add_record("eventlog", Record())

        assert multi.total_buffered_records() == 6
        assert multi.total_buffered_bytes() > 0

        batches = await multi.flush_all(max_batches_per_type=1)
        assert isinstance(batches["process"], list)
        assert sum(len(batch.records) for batch in batches["process"]) == 3
        assert multi.total_buffered_records() == 0
    finally:
        await multi.stop()


def test_estimate_record_bytes_has_a_floor():
    class Tiny:
        def model_dump_json(self):
            return "{}"

    assert estimate_record_bytes(Tiny()) >= 32


def test_event_seen_cache_is_bounded():
    collector = EventLogCollector(AgentConfig())
    for record_id in range(60_000):
        collector._remember_event(("Security", record_id))

    assert len(collector._seen_records) == collector._max_seen_records
    # A very old record has been evicted, a recent one is still known.
    assert collector._remember_event(("Security", 0)) is True
    assert collector._remember_event(("Security", 59_999)) is False
