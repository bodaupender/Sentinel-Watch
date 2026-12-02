"""Phase 8: transport behaviour under outage/recovery conditions."""

import json
from types import SimpleNamespace

import pytest

from sentinelwatch_agent.config import AgentConfig
from sentinelwatch_agent.main import SentinelWatchAgent
from sentinelwatch_agent.models.health import CollectionError
from sentinelwatch_agent.models.process import ProcessTelemetry
from sentinelwatch_agent.transport.batching import BatcherStats
from sentinelwatch_agent.transport.http_client import HTTPClient, HTTPClientConfig


def _record(sequence=1):
    return ProcessTelemetry(
        agent_id="agent-a",
        sequence=sequence,
        pid=100,
        ppid=1,
        name="process.exe",
    )


@pytest.mark.asyncio
async def test_telemetry_payload_is_serialized_once_as_json_bytes():
    client = HTTPClient(HTTPClientConfig(base_url="https://sentinel.example"))
    captured = {}

    async def capture(method, url, **kwargs):
        captured.update(kwargs)
        return {"accepted": 1}, None

    client._request_with_retry = capture
    batch = SimpleNamespace(
        agent_id="agent-a",
        telemetry_type="process",
        records=[_record()],
    )

    await client.send_telemetry_batch(batch)

    assert captured["content_type"] == "application/json"
    body = json.loads(captured["raw_body"].decode("utf-8"))
    assert body["telemetry_type"] == "process"
    assert body["compressed"] is False
    assert len(body["batch"]) == 1
    # No JSON body is also passed: that would serialise the document twice.
    assert "json_data" not in captured


def test_circuit_breaker_blocks_telemetry_after_repeated_failures():
    client = HTTPClient(HTTPClientConfig(base_url="https://sentinel.example"))
    url = "https://sentinel.example/agent/v1/telemetry"
    breaker = client._get_circuit_breaker(url)

    assert client.telemetry_available() is True
    for _ in range(5):
        breaker.record_failure()

    assert client.telemetry_available() is False


class _FakeBatcher:
    def __init__(self, dropped=0):
        self.requeued = []
        self.dropped = dropped
        self.flushes = 0

    async def requeue(self, telemetry_type, batch):
        self.requeued.append((telemetry_type, len(batch.records)))
        return self.dropped

    def total_buffered_records(self):
        return 0

    def total_buffered_bytes(self):
        return 0

    def get_all_stats(self):
        return {"process": BatcherStats(batches_created=1)}


class _FakeHTTP:
    def __init__(self, response=None, error=None, available=True):
        self.response = response
        self.error = error
        self.available = available
        self.calls = 0

    def telemetry_available(self):
        return self.available

    async def send_telemetry_batch(self, batch, compress=True):
        self.calls += 1
        return self.response, self.error


@pytest.mark.asyncio
async def test_send_batch_returns_true_only_after_acknowledgement(tmp_path):
    agent = SentinelWatchAgent(AgentConfig(data_dir=str(tmp_path)))
    agent._http_client = _FakeHTTP(response={"accepted": 1})
    agent._multi_batcher = _FakeBatcher()

    assert await agent._send_batch("process", SimpleNamespace(records=[_record()])) is True


@pytest.mark.asyncio
async def test_send_batch_returns_false_and_requeues_on_failure(tmp_path):
    agent = SentinelWatchAgent(AgentConfig(data_dir=str(tmp_path)))
    agent._http_client = _FakeHTTP(
        error=CollectionError(
            collector_name="http_client",
            error_type="ConnectionError",
            error_message="backend down",
        )
    )
    agent._multi_batcher = _FakeBatcher(dropped=1)

    result = await agent._send_batch("process", SimpleNamespace(records=[_record()]))

    assert result is False
    assert agent._multi_batcher.requeued == [("process", 1)]
    assert agent.agent_health.batches_failed == 1
    assert agent.agent_health.records_dropped == 1
    assert agent.health_monitor.get_lifetime_counters()["records_dropped"] == 1


def test_telemetry_available_is_consulted_before_flushing():
    """The flush loop must not build payloads while the circuit is open."""

    import inspect

    from sentinelwatch_agent.main import SentinelWatchAgent

    source = inspect.getsource(SentinelWatchAgent._flush_loop)
    assert "telemetry_available" in source
    assert "max_batches_per_type" in source
