"""P8-06: measure and compare agent recovery latency after a backend outage.

Two scenarios run against the same local HTTP stub and the same bounded
batcher, with the backend brought back at a known instant:

* ``legacy`` - the pre-P8-06 policy recovered from ``agent/src/.../main.py`` at
  git HEAD: a fixed 5 s flush loop that never checked the breaker itself, and
  the HTTP client's implicit 60 s circuit reset timeout.
* ``current`` - the shipped ``SentinelWatchAgent._flush_loop`` with the
  documented defaults (15 s probe interval, 5 s flush interval, bounded
  backoff).

Reported values are wall-clock, measured from the moment ``stub.up`` becomes
True to the first accepted batch and to the last accepted record.
"""

import asyncio
import json
import sys
import tempfile
import time
from pathlib import Path

from aiohttp import web

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "agent" / "src"))

from sentinelwatch_agent.config import AgentConfig  # noqa: E402
from sentinelwatch_agent.main import SentinelWatchAgent  # noqa: E402
from sentinelwatch_agent.models.process import ProcessTelemetry  # noqa: E402
from sentinelwatch_agent.transport.batching import MultiTelemetryBatcher  # noqa: E402
from sentinelwatch_agent.transport.http_client import (  # noqa: E402
    HTTPClient,
    HTTPClientConfig,
)

RECORD_COUNT = 40
OUTAGE_TIMEOUT = 240.0
RECOVERY_TIMEOUT = 240.0


class StubBackend:
    def __init__(self) -> None:
        self.up = False
        self.hits = 0
        self.accepted = 0
        self.duplicates = 0
        self.seen: set[tuple] = set()
        self.hit_times: list[float] = []
        self.first_accept: float | None = None
        self.last_accept: float | None = None

    async def handle_telemetry(self, request: web.Request) -> web.Response:
        body = await request.json()
        self.hits += 1
        self.hit_times.append(time.monotonic())
        if not self.up:
            return web.Response(status=503, text="backend down")
        batch = body.get("batch", [])
        for record in batch:
            key = (record.get("agent_id"), record.get("sequence"))
            if key in self.seen:
                self.duplicates += 1
            else:
                self.seen.add(key)
        self.accepted += len(batch)
        now = time.monotonic()
        if self.first_accept is None:
            self.first_accept = now
        self.last_accept = now
        return web.json_response(
            {"accepted": len(batch), "rejected": 0, "duplicates": 0}
        )


class CountingClient(HTTPClient):
    """HTTP client that records every telemetry send attempt."""

    def __init__(self, config: HTTPClientConfig) -> None:
        super().__init__(config)
        self.attempt_times: list[float] = []

    async def send_telemetry_batch(self, batch, compress: bool = True):
        self.attempt_times.append(time.monotonic())
        return await super().send_telemetry_batch(batch, compress=compress)


def build_agent(data_dir: Path, base_url: str, reset: float) -> SentinelWatchAgent:
    config = AgentConfig(
        data_dir=str(data_dir),
        backend={
            "url": base_url,
            "max_retries": 0,
            "retry_base_delay": 0.05,
            "retry_max_delay": 0.1,
            "circuit_reset_seconds": reset,
            "flush_interval_seconds": 5.0,
            "flush_backoff_base_seconds": 5.0,
            "flush_backoff_max_seconds": 15.0,
        },
    )
    config.agent.id = "p806-agent"
    agent = SentinelWatchAgent(config)
    agent._http_client = CountingClient(
        HTTPClientConfig(
            base_url=base_url,
            max_retries=0,
            retry_base_delay=0.05,
            retry_max_delay=0.1,
            circuit_reset_seconds=reset,
            timeout=5,
        )
    )
    agent._multi_batcher = MultiTelemetryBatcher(
        agent_id="p806-agent", config=config
    )
    return agent


async def seed(agent: SentinelWatchAgent) -> None:
    for index in range(RECORD_COUNT):
        record = ProcessTelemetry(
            agent_id="p806-agent",
            sequence=index + 1,
            pid=100 + index,
            ppid=1,
            name="process.exe",
        )
        await agent._multi_batcher.add_record("process", record)


async def legacy_flush_loop(agent: SentinelWatchAgent) -> None:
    """Flush loop as it existed at git HEAD before P8-06."""

    while agent._running:
        try:
            if agent._multi_batcher and agent._http_client:
                batches = await agent._multi_batcher.flush_all()
                for telemetry_type, chunks in batches.items():
                    for batch in chunks:
                        if not batch or not batch.records:
                            continue
                        _response, error = await agent._http_client.send_telemetry_batch(
                            batch, compress=agent.config.batching.compress
                        )
                        if error:
                            await agent._multi_batcher.requeue(telemetry_type, batch)
                agent._sync_transport_counters()
        except Exception:  # pragma: no cover - mirrors legacy behaviour
            pass
        try:
            await asyncio.sleep(5.0)
        except asyncio.CancelledError:
            break


async def run_scenario(name: str, reset: float, loop_factory) -> dict:
    stub = StubBackend()
    app = web.Application()
    app.router.add_post("/agent/v1/telemetry", stub.handle_telemetry)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    base_url = f"http://127.0.0.1:{port}"

    tmp = tempfile.TemporaryDirectory(prefix=f"sw_p806_{name}_")
    result = {"scenario": name, "circuit_reset_seconds": reset}
    agent = build_agent(Path(tmp.name), base_url, reset)
    task = None
    try:
        await seed(agent)
        agent._running = True
        loop_started = time.monotonic()
        task = asyncio.create_task(loop_factory(agent))

        while agent._http_client.telemetry_available():
            if time.monotonic() - loop_started > OUTAGE_TIMEOUT:
                raise RuntimeError("circuit never opened")
            await asyncio.sleep(0.05)
        result["seconds_until_circuit_open"] = round(
            time.monotonic() - loop_started, 3
        )
        result["buffered_at_recovery"] = agent._multi_batcher.total_buffered_records()
        result["failed_attempts_before_recovery"] = len(
            agent._http_client.attempt_times
        )

        recovery_started = time.monotonic()
        attempts_before = len(agent._http_client.attempt_times)
        hits_before = stub.hits
        stub.up = True

        while stub.accepted < RECORD_COUNT:
            if time.monotonic() - recovery_started > RECOVERY_TIMEOUT:
                raise RuntimeError(
                    f"only {stub.accepted}/{RECORD_COUNT} records delivered"
                )
            await asyncio.sleep(0.02)

        attempts = agent._http_client.attempt_times[attempts_before:]
        result.update(
            {
                "first_attempt_after_recovery_ms": round(
                    (attempts[0] - recovery_started) * 1000, 1
                )
                if attempts
                else None,
                "first_batch_accepted_ms": round(
                    (stub.first_accept - recovery_started) * 1000, 1
                ),
                "all_records_accepted_ms": round(
                    (stub.last_accept - recovery_started) * 1000, 1
                ),
                "send_attempts_after_recovery": len(attempts),
                "http_probe_requests_after_recovery": stub.hits - hits_before,
                "accepted_records": stub.accepted,
                "duplicate_records": stub.duplicates,
                "buffered_after_drain": agent._multi_batcher.total_buffered_records(),
            }
        )
    finally:
        agent._running = False
        agent._stop_event.set()
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        await agent._multi_batcher.stop()
        await agent._http_client.close()
        await runner.cleanup()
        tmp.cleanup()

    return result


def print_table(results: list[dict]) -> None:
    columns = [
        "scenario",
        "circuit_reset_seconds",
        "first_attempt_after_recovery_ms",
        "first_batch_accepted_ms",
        "all_records_accepted_ms",
        "send_attempts_after_recovery",
        "http_probe_requests_after_recovery",
        "duplicate_records",
        "accepted_records",
    ]
    widths = {column: max(len(column), 8) for column in columns}
    print(" | ".join(column.ljust(widths[column]) for column in columns))
    print("-+-".join("-" * widths[column] for column in columns))
    for row in results:
        print(" | ".join(str(row.get(column)).ljust(widths[column]) for column in columns))


async def main() -> int:
    results = [
        await run_scenario("legacy", 60.0, legacy_flush_loop),
        await run_scenario("current", 15.0, lambda a: a._flush_loop()),
    ]
    print_table(results)
    output = Path(tempfile.gettempdir()) / "phase8_p8_06_recovery_measurements.json"
    output.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\nJSON evidence: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
