"""P8-06: circuit-breaker probe scheduling and flush-loop recovery.

The reported symptom was a multi-minute gap between the backend becoming
healthy again and the agent resuming telemetry delivery. These tests pin the
recovery policy: a bounded probe interval, bounded flush backoff, prompt
resumption after the circuit closes, preserved buffered records and no
duplicate delivery or request storm.
"""

import asyncio
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import pytest
from aiohttp import web
from pydantic import ValidationError

from sentinelwatch_agent.config import AgentConfig, BackendConfig
from sentinelwatch_agent.main import SentinelWatchAgent
from sentinelwatch_agent.models.process import ProcessTelemetry
from sentinelwatch_agent.transport.batching import MultiTelemetryBatcher
from sentinelwatch_agent.transport.http_client import HTTPClient, HTTPClientConfig


def _record(sequence: int = 1) -> ProcessTelemetry:
    return ProcessTelemetry(
        agent_id="agent-a",
        sequence=sequence,
        pid=100,
        ppid=1,
        name="process.exe",
    )


def _open_circuit(client: HTTPClient, *, seconds_ago: float = 0.0) -> None:
    url = f"{client.config.base_url}{client.config.api_prefix}/telemetry"
    breaker = client._get_circuit_breaker(url)
    for _ in range(5):
        breaker.record_failure()
    if seconds_ago:
        breaker.opened_at = datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)


class _StubBackend:
    """Local backend whose availability can be flipped during a test."""

    def __init__(self) -> None:
        self.up = False
        self.hits = 0
        self.accepted = 0
        self.seen: set[tuple] = set()
        self.duplicates = 0
        self.urls: list[str] = []

    async def handle_telemetry(self, request: web.Request) -> web.Response:
        body = await request.json()
        self.hits += 1
        if not self.up:
            return web.Response(status=503, text="down")
        batch = body.get("batch", [])
        for record in batch:
            key = (record.get("agent_id"), record.get("sequence"))
            if key in self.seen:
                self.duplicates += 1
            else:
                self.seen.add(key)
        self.accepted += len(batch)
        return web.json_response(
            {"accepted": len(batch), "rejected": 0, "duplicates": 0}
        )


@asynccontextmanager
async def _running_stub():
    stub = _StubBackend()
    app = web.Application()
    app.router.add_post("/agent/v1/telemetry", stub.handle_telemetry)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    stub.urls.append(f"http://127.0.0.1:{port}")
    try:
        yield stub
    finally:
        await runner.cleanup()


def _build_agent(tmp_path, base_url: str, *, reset: float) -> SentinelWatchAgent:
    config = AgentConfig(
        data_dir=str(tmp_path),
        backend={"url": base_url, "max_retries": 0},
    )
    # Test-only overrides: production bounds are validated in BackendConfig,
    # but the policy must be observable without multi-second test waits.
    config.backend.circuit_reset_seconds = reset
    config.backend.flush_interval_seconds = max(0.05, reset / 3)
    config.backend.flush_backoff_base_seconds = 0.05
    config.backend.flush_backoff_max_seconds = max(0.1, reset)

    agent = SentinelWatchAgent(config)
    agent._http_client = HTTPClient(
        HTTPClientConfig(
            base_url=base_url,
            max_retries=0,
            retry_base_delay=0.01,
            retry_max_delay=0.02,
            circuit_reset_seconds=reset,
            timeout=5,
        )
    )
    agent._multi_batcher = MultiTelemetryBatcher(
        agent_id="agent-a", config=config
    )
    return agent


async def _seed(agent: SentinelWatchAgent, count: int) -> None:
    for index in range(count):
        await agent._multi_batcher.add_record("process", _record(index + 1))


async def _wait_for(predicate, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.02)
    return predicate()


# --------------------------------------------------------------- circuit state
def test_circuit_opens_after_threshold_failures():
    client = HTTPClient(HTTPClientConfig(base_url="https://sentinel.example"))
    assert client.telemetry_available() is True
    _open_circuit(client)
    assert client.telemetry_available() is False


def test_probe_only_after_configured_interval():
    client = HTTPClient(
        HTTPClientConfig(base_url="https://sentinel.example", circuit_reset_seconds=10)
    )
    _open_circuit(client, seconds_ago=9.5)
    assert client.telemetry_available() is False

    url = f"{client.config.base_url}{client.config.api_prefix}/telemetry"
    client._get_circuit_breaker(url).opened_at = (
        datetime.now(timezone.utc) - timedelta(seconds=10.01)
    )
    assert client.telemetry_available() is True


def test_successful_probe_closes_circuit_immediately():
    client = HTTPClient(HTTPClientConfig(base_url="https://sentinel.example"))
    _open_circuit(client)
    url = f"{client.config.base_url}{client.config.api_prefix}/telemetry"
    breaker = client._get_circuit_breaker(url)

    breaker.record_success()

    assert breaker.is_open is False
    assert breaker.opened_at is None
    assert client.telemetry_available() is True


def test_failed_probe_restarts_window_instead_of_hot_looping():
    client = HTTPClient(
        HTTPClientConfig(base_url="https://sentinel.example", circuit_reset_seconds=10)
    )
    _open_circuit(client, seconds_ago=11)
    assert client.telemetry_available() is True  # half-open probe allowed

    url = f"{client.config.base_url}{client.config.api_prefix}/telemetry"
    client._get_circuit_breaker(url).record_failure()

    # A failed probe must re-arm the deadline; otherwise every loop iteration
    # would hit the dead backend forever.
    assert client.telemetry_available() is False


def test_probe_delay_is_bounded_by_reset_interval():
    for reset in (5.0, 15.0, 300.0):
        client = HTTPClient(
            HTTPClientConfig(
                base_url="https://sentinel.example", circuit_reset_seconds=reset
            )
        )
        delay = client.recovery_probe_delay()
        assert reset <= delay <= reset * 1.1


def test_new_client_starts_with_closed_circuit():
    """Circuit state is process-local; a restart must not inherit an open one."""
    first = HTTPClient(HTTPClientConfig(base_url="https://sentinel.example"))
    _open_circuit(first)
    assert first.telemetry_available() is False

    restarted = HTTPClient(HTTPClientConfig(base_url="https://sentinel.example"))
    assert restarted.telemetry_available() is True


# ------------------------------------------------------------- configuration
def test_defaults_are_bounded_and_consistent():
    backend = BackendConfig()
    assert backend.circuit_reset_seconds == 15.0
    assert 5.0 <= backend.circuit_reset_seconds <= 300.0
    assert backend.flush_backoff_max_seconds >= backend.flush_backoff_base_seconds
    assert backend.flush_backoff_max_seconds <= backend.circuit_reset_seconds * 4


@pytest.mark.parametrize(
    "overrides",
    [
        {"circuit_reset_seconds": 1.0},
        {"circuit_reset_seconds": 1000.0},
        {"flush_backoff_base_seconds": 30.0, "flush_backoff_max_seconds": 10.0},
        {"retry_base_delay": 30.0, "retry_max_delay": 10.0},
        {"circuit_reset_seconds": 5.0, "flush_backoff_max_seconds": 60.0},
    ],
)
def test_invalid_delay_configuration_is_rejected(overrides):
    with pytest.raises(ValidationError):
        BackendConfig(**overrides)


def test_missing_configuration_falls_back_to_safe_defaults():
    config = AgentConfig(backend={})
    assert config.backend.circuit_reset_seconds == 15.0
    assert config.backend.flush_backoff_max_seconds == 15.0


# ------------------------------------------------------- flush loop behaviour
@pytest.mark.asyncio
async def test_flush_resumes_promptly_after_backend_recovers(tmp_path):
    async with _running_stub() as stub:
        base_url = stub.urls[0]
        agent = _build_agent(tmp_path, base_url, reset=0.3)
        await _seed(agent, 5)
        agent._running = True
        task = asyncio.create_task(agent._flush_loop())

        try:
            assert await _wait_for(
                lambda: agent._http_client.telemetry_available() is False, 5.0
            ), "circuit never opened"
            assert agent._multi_batcher.total_buffered_records() == 5

            stub.up = True
            recovered_at = time.monotonic()
            # Wait for both the stub acknowledgement and the agent's post-response
            # accounting; checking them separately races under host load.
            assert await _wait_for(
                lambda: (
                    stub.accepted >= 5
                    and agent.health_monitor.get_transport_counters()["batches_sent"] >= 1
                ),
                5.0,
            ), "telemetry not delivered and accounted"
            elapsed = time.monotonic() - recovered_at

            # Probe interval is 0.3 s and the flush loop drains immediately.
            assert elapsed < 1.2
            assert stub.duplicates == 0
            assert agent.health_monitor.get_transport_counters()["batches_sent"] >= 1
        finally:
            agent.stop()
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_short_outage_replays_buffered_records_without_duplicates(tmp_path):
    async with _running_stub() as stub:
        base_url = stub.urls[0]
        agent = _build_agent(tmp_path, base_url, reset=0.2)
        await _seed(agent, 6)
        agent._running = True
        task = asyncio.create_task(agent._flush_loop())

        try:
            # Wait until the second failed probe has returned its batch to the
            # buffer; stub.hits alone can be observed while the batch is in flight.
            assert await _wait_for(
                lambda: (
                    stub.hits >= 2
                    and agent._multi_batcher.total_buffered_records() == 6
                ),
                5.0,
            )
            assert agent._multi_batcher.total_buffered_records() == 6
            stub.up = True
            assert await _wait_for(lambda: stub.accepted >= 6, 5.0)
            assert stub.duplicates == 0
            assert len(stub.seen) == 6
        finally:
            agent.stop()
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_repeated_failures_do_not_create_a_request_storm(tmp_path):
    async with _running_stub() as stub:
        base_url = stub.urls[0]
        agent = _build_agent(tmp_path, base_url, reset=0.4)
        await _seed(agent, 1)
        agent._running = True
        task = asyncio.create_task(agent._flush_loop())

        try:
            assert await _wait_for(
                lambda: agent._http_client.telemetry_available() is False, 5.0
            )
            hits = stub.hits
            await asyncio.sleep(1.0)
            # One probe per 0.4 s window; nothing like a hot retry loop.
            assert stub.hits - hits <= 4
            assert agent._flush_delay(6, False) >= 0.4
        finally:
            agent.stop()
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_shutdown_stops_flush_loop_without_pending_tasks(tmp_path):
    async with _running_stub() as stub:
        agent = _build_agent(tmp_path, stub.urls[0], reset=30.0)
        agent._running = True
        task = asyncio.create_task(agent._flush_loop())
        await asyncio.sleep(0.05)

        agent.stop()
        await asyncio.wait_for(task, timeout=1.0)

        assert task.done() and not task.cancelled()
        assert agent._stop_event.is_set()


@pytest.mark.asyncio
async def test_recovery_signal_wakes_probe_wait_early():
    client = HTTPClient(
        HTTPClientConfig(base_url="https://sentinel.example", circuit_reset_seconds=30)
    )
    _open_circuit(client)

    async def signal() -> None:
        await asyncio.sleep(0.05)
        client._recovery_event.set()

    signaller = asyncio.create_task(signal())
    started = time.monotonic()
    recovered = await client.wait_for_recovery(10.0)
    await signaller

    assert recovered is True
    assert time.monotonic() - started < 1.0


@pytest.mark.asyncio
async def test_replay_keeps_original_sequence_numbers():
    """Requeued batches must retry the same records, not re-stamp them."""
    config = AgentConfig(data_dir=".")
    batcher = MultiTelemetryBatcher(agent_id="agent-a", config=config)
    for index in range(3):
        await batcher.add_record("process", _record(index + 1))

    batches = await batcher.flush_all()
    original = [record.sequence for record in batches["process"][0].records]
    for batch in batches["process"]:
        await batcher.requeue("process", batch)

    replayed = await batcher.flush_all()
    sequences = [record.sequence for record in replayed["process"][0].records]
    assert sequences == original
    assert len(set(sequences)) == len(sequences)
