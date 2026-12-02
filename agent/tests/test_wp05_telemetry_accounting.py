"""WP-05: telemetry counter semantics and accurate delivery accounting.

Every scenario reconciles the counters against the record outcomes:

``records_generated == records_acknowledged + records_rejected_validation
+ records_dropped + pending``

once no upload is in flight. ``records_attempt_failed`` is attempt-level (a
record can be counted once per failed retry) and is deliberately excluded from
the partition. ``events_rejected`` remains a deprecated aggregate.

The fake batcher models outcomes, not buffer contents: it records requeues but
does not restore them to a buffer. Real eviction behaviour is exercised against
a real ``TelemetryBatcher`` in ``test_local_buffer_eviction_is_a_local_drop``.
"""

import json
from types import SimpleNamespace

import pytest

from sentinelwatch_agent.config import AgentConfig
from sentinelwatch_agent.health import HealthMonitor
from sentinelwatch_agent.main import SentinelWatchAgent
from sentinelwatch_agent.metrics_store import MetricsStore
from sentinelwatch_agent.models.health import CollectionError
from sentinelwatch_agent.models.process import ProcessTelemetry
from sentinelwatch_agent.transport.batching import (
    BatcherConfig,
    BatcherStats,
    TelemetryBatcher,
)


def _record(sequence=1):
    return ProcessTelemetry(
        agent_id="agent-a",
        sequence=sequence,
        pid=100,
        ppid=1,
        name="process.exe",
    )


def _batch(count=1, start=1):
    return SimpleNamespace(records=[_record(start + index) for index in range(count)])


class FakeBatcher:
    """Outcome recorder: requeues are observed, buffers are not modelled."""

    def __init__(self, requeue_dropped=0):
        self.requeued = []
        self.requeue_dropped = requeue_dropped
        self.buffered = 0
        self.created = 0

    async def requeue(self, telemetry_type, batch):
        self.requeued.append((telemetry_type, len(batch.records)))
        return self.requeue_dropped

    async def add_record(self, telemetry_type, record):
        self.buffered += 1
        return 0

    def total_buffered_records(self):
        return self.buffered

    def total_buffered_bytes(self):
        return 0

    def get_all_stats(self):
        return {"process": BatcherStats(batches_created=self.created)}


class FakeHTTP:
    """Yields one outcome per call: a dict for 2xx, a CollectionError for failure."""

    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = 0

    async def send_telemetry_batch(self, batch, compress=True):
        self.calls += 1
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, CollectionError):
            return None, outcome
        return outcome, None


def _ack(accepted=0, rejected=0, duplicates=0):
    return {"accepted": accepted, "rejected": rejected, "duplicates": duplicates}


def _transport_error(error_type="HTTP500"):
    return CollectionError(
        collector_name="http_client",
        error_type=error_type,
        error_message="backend unavailable",
    )


def _agent(tmp_path):
    return SentinelWatchAgent(AgentConfig(data_dir=str(tmp_path)))


def _reconcile(monitor, generated, pending=0):
    counters = monitor.get_transport_counters()
    assert counters["records_generated"] == generated, counters
    accounted = (
        counters["records_acknowledged"]
        + counters["records_rejected_validation"]
        + counters["records_dropped"]
        + pending
    )
    assert accounted == generated, counters
    summary = monitor.get_accounting_summary()
    assert summary["reconciles"] is True, summary
    assert summary["generated"] == generated
    assert summary["pending"] == pending
    return counters


# 1. Successful first-attempt delivery.
@pytest.mark.asyncio
async def test_successful_first_attempt_delivery(tmp_path):
    agent = _agent(tmp_path)
    agent.health_monitor.record_records_generated(10)
    agent._http_client = FakeHTTP([_ack(accepted=10)])
    agent._multi_batcher = FakeBatcher()

    assert await agent._send_batch("process", _batch(10)) is True

    counters = _reconcile(agent.health_monitor, 10)
    assert counters["batches_attempted"] == 1
    assert counters["batches_sent"] == 1
    assert counters["records_acknowledged"] == 10
    assert counters["events_sent"] == 10
    assert counters["records_attempt_failed"] == 0
    assert counters["records_rejected_validation"] == 0
    assert counters["events_rejected"] == 0
    assert agent._multi_batcher.requeued == []


# 2. Temporary HTTP 500 followed by a successful retry.
@pytest.mark.asyncio
async def test_http_500_then_successful_retry_is_not_a_rejection(tmp_path):
    agent = _agent(tmp_path)
    agent.health_monitor.record_records_generated(8)
    agent._http_client = FakeHTTP([_transport_error("HTTP500"), _ack(accepted=8)])
    agent._multi_batcher = FakeBatcher()
    batch = _batch(8)

    assert await agent._send_batch("process", batch) is False
    assert await agent._send_batch("process", batch) is True

    counters = _reconcile(agent.health_monitor, 8)
    assert counters["records_attempt_failed"] == 8
    assert counters["records_acknowledged"] == 8
    assert counters["records_rejected_validation"] == 0
    # The deprecated aggregate keeps the old arithmetic; the new counters do not
    # present the retried records as permanently rejected data.
    assert counters["events_rejected"] == 8
    assert counters["batches_failed"] == 1
    assert counters["batches_retried"] == 1
    assert agent._multi_batcher.requeued == [("process", 8)]


# 3. Network failure followed by a successful retry.
@pytest.mark.asyncio
async def test_network_failure_then_successful_retry(tmp_path):
    agent = _agent(tmp_path)
    agent.health_monitor.record_records_generated(5)
    agent._http_client = FakeHTTP(
        [_transport_error("ClientConnectorError"), _ack(accepted=5)]
    )
    agent._multi_batcher = FakeBatcher()
    batch = _batch(5)

    assert await agent._send_batch("process", batch) is False
    assert await agent._send_batch("process", batch) is True

    counters = _reconcile(agent.health_monitor, 5)
    assert counters["records_attempt_failed"] == 5
    assert counters["records_acknowledged"] == 5
    assert counters["records_rejected_validation"] == 0


# 4. Multiple retry failures followed by successful delivery.
@pytest.mark.asyncio
async def test_multiple_retry_failures_then_delivery(tmp_path):
    agent = _agent(tmp_path)
    agent.health_monitor.record_records_generated(4)
    agent._http_client = FakeHTTP(
        [
            _transport_error("HTTP500"),
            _transport_error("HTTP503"),
            _transport_error("TimeoutError"),
            _ack(accepted=4),
        ]
    )
    agent._multi_batcher = FakeBatcher()
    batch = _batch(4)

    results = [await agent._send_batch("process", batch) for _ in range(4)]

    assert results == [False, False, False, True]
    counters = _reconcile(agent.health_monitor, 4)
    assert counters["batches_attempted"] == 4
    assert counters["batches_failed"] == 3
    assert counters["batches_retried"] == 3
    assert counters["records_attempt_failed"] == 12  # attempt-level, 3 x 4
    assert counters["records_acknowledged"] == 4  # unique records, counted once
    assert counters["records_rejected_validation"] == 0


# 5. Permanent rejection by backend validation.
@pytest.mark.asyncio
async def test_permanent_validation_rejection_is_terminal(tmp_path):
    agent = _agent(tmp_path)
    agent.health_monitor.record_records_generated(4)
    agent._http_client = FakeHTTP([_ack(accepted=0, rejected=4)])
    agent._multi_batcher = FakeBatcher()

    assert await agent._send_batch("process", _batch(4)) is True

    counters = _reconcile(agent.health_monitor, 4)
    assert counters["records_rejected_validation"] == 4
    assert counters["records_acknowledged"] == 0
    assert counters["events_sent"] == 0
    assert counters["records_attempt_failed"] == 0
    assert counters["records_dropped"] == 0
    assert agent._multi_batcher.requeued == []


# 6. Local buffer eviction is a local drop, not a backend rejection.
@pytest.mark.asyncio
async def test_local_buffer_eviction_is_a_local_drop():
    batcher = TelemetryBatcher(
        telemetry_type="process",
        agent_id="agent-a",
        config=BatcherConfig(
            max_pending_records=2,
            max_pending_bytes=1024 * 1024,
            max_batch_size=100,
        ),
        auto_flush=False,
    )
    monitor = HealthMonitor(AgentConfig())
    monitor.record_records_generated(5)

    dropped = 0
    for index in range(5):
        dropped += await batcher.add(_record(index + 1))

    assert dropped == 3
    assert batcher.get_stats().records_dropped == 3
    monitor.record_queue_overflow(dropped)
    monitor.update_queue(batcher.buffer_size(), batcher.buffer_bytes())

    counters = _reconcile(monitor, 5, pending=2)
    assert counters["records_dropped"] == 3
    assert counters["records_rejected_validation"] == 0
    assert counters["records_acknowledged"] == 0


# 7. Duplicate acknowledgement (and a second distinct batch) must not inflate.
def test_duplicate_acknowledgement_does_not_inflate_delivery():
    monitor = HealthMonitor(AgentConfig())
    monitor.record_records_generated(150)

    monitor.record_batch_sent(0, duplicate_count=100, ack_key="process:1-100")
    monitor.record_batch_sent(0, duplicate_count=100, ack_key="process:1-100")
    monitor.record_batch_sent(0, duplicate_count=50, ack_key="process:101-150")

    counters = _reconcile(monitor, 150)
    assert counters["batches_sent"] == 2  # the repeated ack was ignored
    assert counters["records_acknowledged"] == 150
    assert counters["events_sent"] == 0  # nothing was newly persisted
    assert counters["records_rejected_validation"] == 0
    assert counters["events_rejected"] == 0


# 8. Backend acknowledgement lost after successful ingestion.
@pytest.mark.asyncio
async def test_lost_acknowledgement_is_recovered_by_the_duplicate_count(tmp_path):
    agent = _agent(tmp_path)
    agent.health_monitor.record_records_generated(100)
    agent._multi_batcher = FakeBatcher()
    batch = _batch(100)

    agent._http_client = FakeHTTP([_transport_error("TimeoutError")])
    assert await agent._send_batch("process", batch) is False
    # The backend stored the batch; the response never reached the agent, so the
    # retry is answered with duplicates only.
    agent._http_client = FakeHTTP([_ack(accepted=0, duplicates=100)])
    assert await agent._send_batch("process", batch) is True

    counters = _reconcile(agent.health_monitor, 100)
    assert counters["records_acknowledged"] == 100
    assert counters["records_attempt_failed"] == 100
    assert counters["events_sent"] == 0
    assert counters["records_rejected_validation"] == 0
    assert counters["batches_sent"] == 1


# 9. Process restart and counter restoration.
def test_restart_restores_lifetime_counters_and_resets_session(tmp_path):
    path = tmp_path / "health_metrics.json"
    first_store = MetricsStore(path)
    first = HealthMonitor(AgentConfig(), metrics_store=first_store)
    first.record_records_generated(9)
    first.record_batch_sent(6, rejected_count=1)
    first.record_queue_overflow(2)
    _reconcile(first, 9)
    assert first_store.flush(force=True) is True

    second = HealthMonitor(AgentConfig(), metrics_store=MetricsStore(path))

    session = second.get_transport_counters()
    assert session["records_generated"] == 0
    assert session["records_acknowledged"] == 0
    assert session["records_rejected_validation"] == 0
    assert session["records_dropped"] == 0

    lifetime = second.get_lifetime_counters()
    assert lifetime["records_generated"] == 9
    assert lifetime["records_acknowledged"] == 6
    assert lifetime["records_rejected_validation"] == 1
    assert lifetime["records_dropped"] == 2
    assert (
        lifetime["records_acknowledged"]
        + lifetime["records_rejected_validation"]
        + lifetime["records_dropped"]
        == lifetime["records_generated"]
    )
    assert second.get_health_metrics_payload()["restart_count"] == 2


# 10. Counter persistence failure keeps in-memory counts correct and honest.
def test_persistence_failure_is_surfaced_and_does_not_fake_durability(tmp_path):
    # A file where the parent directory should be: mkdir() and the atomic
    # replace both fail, which is a durable write failure (not quarantine).
    blocked = tmp_path / "blocked"
    blocked.write_text("not a directory", encoding="utf-8")
    path = blocked / "health_metrics.json"
    store = MetricsStore(path)
    monitor = HealthMonitor(AgentConfig(), metrics_store=store)

    monitor.record_records_generated(3)
    monitor.record_batch_sent(3)

    assert store.flush(force=True) is False
    assert store.status()["last_flush_ok"] is False
    assert store.status()["last_error"]

    counters = _reconcile(monitor, 3)
    assert counters["records_acknowledged"] == 3
    assert monitor.get_lifetime_counters()["records_acknowledged"] == 3

    # No durability is claimed: nothing was written, so a fresh read is empty.
    recovered = MetricsStore(path)
    assert recovered.counters()["records_acknowledged"] == 0


# 11. Batch containing both successful and rejected records.
@pytest.mark.asyncio
async def test_mixed_batch_splits_accepted_and_rejected(tmp_path):
    agent = _agent(tmp_path)
    agent.health_monitor.record_records_generated(100)
    agent._http_client = FakeHTTP([_ack(accepted=60, rejected=40)])
    agent._multi_batcher = FakeBatcher()

    assert await agent._send_batch("process", _batch(100)) is True

    counters = _reconcile(agent.health_monitor, 100)
    assert counters["records_acknowledged"] == 60
    assert counters["records_rejected_validation"] == 40
    assert counters["events_sent"] == 60
    assert counters["records_attempt_failed"] == 0


# 12. Existing consumers: legacy keys, arithmetic and heartbeat shape.
def test_legacy_metrics_contract_remains_compatible(tmp_path):
    agent = _agent(tmp_path)
    monitor = agent.health_monitor
    monitor.record_records_generated(9)
    monitor.record_batch_created(1)
    monitor.record_batch_attempt()
    monitor.record_batch_sent(5, rejected_count=1)
    monitor.record_batch_attempt()
    monitor.record_batch_failed(2, retry=True)
    monitor.record_queue_overflow(1)
    monitor.update_queue(2)  # the failed batch was requeued

    counters = _reconcile(monitor, 9, pending=2)
    assert counters["events_rejected"] == 1 + 2 + 1
    assert counters["events_sent"] == 5
    assert counters["records_acknowledged"] == 5
    assert counters["batches_sent"] == 1
    assert counters["batches_failed"] == 1
    assert counters["batches_retried"] == 1

    payload = agent._heartbeat_payload()
    for legacy in (
        "batches_created",
        "batches_attempted",
        "batches_sent",
        "batches_failed",
        "batches_retried",
        "events_sent",
        "events_rejected",
        "records_acknowledged",
        "records_dropped",
    ):
        assert legacy in payload
        assert legacy in payload["health_metrics"]["session"]
        assert legacy in payload["health_metrics"]["lifetime"]

    block = payload["health_metrics"]
    assert block["counter_contract_version"] == 2
    assert block["accounting"]["reconciles"] is True
    assert block["accounting"]["attempt_failed"] == 2
    assert block["accounting"]["unaccounted"] == 0
    json.dumps(payload)


# Wiring: records handed to a bounded buffer are counted as generated.
@pytest.mark.asyncio
async def test_collector_records_are_counted_as_generated(tmp_path):
    agent = _agent(tmp_path)
    agent._multi_batcher = FakeBatcher()
    result = SimpleNamespace(
        records=[_record(1), _record(2), _record(3)],
        record_count=3,
        errors=[],
        duration_ms=1.0,
    )

    await agent._on_collector_result("process", result)
    agent._sync_transport_counters()

    assert agent.health_monitor.get_transport_counters()["records_generated"] == 3
    counters = _reconcile(agent.health_monitor, 3, pending=3)
    assert counters["records_acknowledged"] == 0
