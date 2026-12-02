"""Phase 7: agent transport counters and timestamp serialization."""

import json
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from sentinelwatch_agent.config import AgentConfig
from sentinelwatch_agent.health import HealthMonitor
from sentinelwatch_agent.main import SentinelWatchAgent
from sentinelwatch_agent.models.health import CollectionError
from sentinelwatch_agent.models.process import ProcessTelemetry
from sentinelwatch_agent.transport.batching import BatcherStats


class FakeHTTPClient:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.calls = 0

    async def send_telemetry_batch(self, batch, compress=True):
        self.calls += 1
        return self.response, self.error


class FakeMultiBatcher:
    def __init__(self, requeue_dropped=0):
        self.requeued = []
        self.requeue_dropped = requeue_dropped

    async def requeue(self, telemetry_type, batch):
        self.requeued.append((telemetry_type, len(batch.records)))
        return self.requeue_dropped

    def total_buffered_records(self):
        return 0

    def get_all_stats(self):
        return {"process": BatcherStats(batches_created=4)}


def _batch(count=3):
    return SimpleNamespace(records=[SimpleNamespace(sequence=i) for i in range(count)])


def _agent(tmp_path):
    config = AgentConfig(data_dir=str(tmp_path))
    config.agent.id = "agent-test"
    return SentinelWatchAgent(config)


class TestHealthMonitorCounters:
    def test_counters_distinguish_attempt_success_failure_retry(self):
        monitor = HealthMonitor(AgentConfig())
        monitor.record_batch_created(2)
        monitor.record_batch_attempt()
        monitor.record_batch_sent(10, rejected_count=1)
        monitor.record_batch_attempt()
        monitor.record_batch_failed(5, retry=True)
        monitor.record_queue_overflow(2)

        counters = monitor.get_transport_counters()
        assert monitor._batches_created == 2
        assert counters == {
            "batches_created": 2,
            "batches_attempted": 2,
            "batches_sent": 1,
            "batches_failed": 1,
            "batches_retried": 1,
            "events_sent": 10,
            "events_rejected": 8,  # deprecated aggregate: 1 + 5 + 2
            "records_acknowledged": 10,
            "records_generated": 0,
            "records_attempt_failed": 5,
            "records_rejected_validation": 1,
            "records_dropped": 2,
        }

    def test_failed_batch_is_not_counted_as_sent(self):
        monitor = HealthMonitor(AgentConfig())
        monitor.record_batch_attempt()
        monitor.record_batch_failed(4, retry=False)
        counters = monitor.get_transport_counters()
        assert counters["batches_sent"] == 0
        assert counters["batches_failed"] == 1
        assert counters["batches_retried"] == 0


class TestSendBatchCounters:
    @pytest.mark.asyncio
    async def test_success_increments_sent_only_after_acknowledgement(self, tmp_path):
        agent = _agent(tmp_path)
        # 1 newly stored + 1 already stored (lost ack retry) + 1 invalid == 3.
        agent._http_client = FakeHTTPClient(
            response={"accepted": 1, "rejected": 1, "duplicates": 1}
        )
        agent._multi_batcher = FakeMultiBatcher()

        await agent._send_batch("process", _batch(3))

        assert agent._http_client.calls == 1
        assert agent.agent_health.batches_attempted == 1
        assert agent.agent_health.batches_sent == 1
        assert agent.agent_health.batches_failed == 0
        assert agent.agent_health.events_sent == 1
        assert agent.agent_health.records_acknowledged == 2  # accepted + duplicates
        assert agent.agent_health.events_rejected == 1

    @pytest.mark.asyncio
    async def test_failure_requeues_and_never_counts_success(self, tmp_path):
        agent = _agent(tmp_path)
        error = CollectionError(
            collector_name="http_client",
            error_type="HTTP500",
            error_message="backend unavailable",
        )
        agent._http_client = FakeHTTPClient(error=error)
        agent._multi_batcher = FakeMultiBatcher()

        await agent._send_batch("process", _batch(5))

        assert agent.agent_health.batches_attempted == 1
        assert agent.agent_health.batches_sent == 0
        assert agent.agent_health.batches_failed == 1
        assert agent.agent_health.batches_retried == 1
        assert agent.agent_health.records_attempt_failed == 5
        assert agent.agent_health.records_acknowledged == 0
        assert agent._multi_batcher.requeued == [("process", 5)]

    @pytest.mark.asyncio
    async def test_queue_overflow_is_visible_in_counters(self, tmp_path):
        agent = _agent(tmp_path)
        error = CollectionError(
            collector_name="http_client",
            error_type="HTTP500",
            error_message="backend unavailable",
        )
        agent._http_client = FakeHTTPClient(error=error)
        agent._multi_batcher = FakeMultiBatcher(requeue_dropped=2)

        await agent._send_batch("process", _batch(5))

        assert agent.agent_health.records_dropped == 2
        assert agent.agent_health.events_rejected == 7  # deprecated aggregate: 5 + 2


class TestHeartbeatPayload:
    def test_heartbeat_carries_real_batch_counters(self, tmp_path):
        agent = _agent(tmp_path)
        agent._multi_batcher = FakeMultiBatcher()
        agent.health_monitor.record_batch_attempt()
        agent.health_monitor.record_batch_sent(7, rejected_count=0)

        payload = agent._heartbeat_payload()

        assert payload["batches_attempted"] == 1
        assert payload["batches_sent"] == 1
        assert payload["records_acknowledged"] == 7
        assert payload["batches_created"] == 4
        assert payload["events_sent"] == 7
        # Must be JSON-serialisable for the HTTP heartbeat body.
        json.dumps(payload)


class TestAgentTimestampSerialization:
    def test_process_timestamp_serializes_with_explicit_utc_offset(self):
        moment = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
        record = ProcessTelemetry(
            agent_id="agent-1",
            sequence=1,
            pid=10,
            ppid=1,
            name="notepad.exe",
            collected_at=moment,
            observed_at=moment,
        )
        payload = record.model_dump(mode="json")
        assert payload["collected_at"].endswith("+00:00") or payload["collected_at"].endswith("Z")
        parsed = datetime.fromisoformat(payload["collected_at"].replace("Z", "+00:00"))
        assert parsed.tzinfo is not None
        assert parsed == moment

    def test_serialized_timestamp_round_trips_through_json(self):
        moment = datetime(2026, 11, 28, 23, 30, tzinfo=timezone.utc)
        record = ProcessTelemetry(
            agent_id="agent-1", sequence=1, pid=10, ppid=1,
            name="x.exe", collected_at=moment,
        )
        text = record.model_dump_json()
        restored = json.loads(text)
        parsed = datetime.fromisoformat(restored["collected_at"].replace("Z", "+00:00"))
        assert parsed == moment
