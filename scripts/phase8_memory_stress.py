"""Phase 8 memory/bounded-buffer stress harness.

Run with the agent virtualenv (it has psutil/aiohttp):

    agent/.venv/Scripts/python.exe scripts/phase8_memory_stress.py --seconds 20

Scenario:

1. A producer enqueues realistic process telemetry as fast as it can (the
   collector rate is bounded by the backpressure check).
2. A consumer mirrors ``SentinelWatchAgent._flush_loop``: bounded chunks,
   circuit probe, exponential-ish pause while the backend is unreachable.
3. The backend is a closed port for the outage phase; RSS, buffered records,
   buffered bytes, saturation and drops are sampled.
4. A local HTTP server then answers 2xx and the same bounded buffers drain,
   proving recovery and that acknowledged payloads are released.

The harness prints JSON evidence; it does not claim to reproduce the historical
6.2 GB figure, it proves the new bound holds for the measured workload.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import psutil

AGENT_SRC = Path(__file__).resolve().parents[1] / "agent" / "src"
sys.path.insert(0, str(AGENT_SRC))

from sentinelwatch_agent.models.process import ProcessTelemetry  # noqa: E402
from sentinelwatch_agent.transport.batching import (  # noqa: E402
    BatcherConfig,
    MultiTelemetryBatcher,
)
from sentinelwatch_agent.transport.http_client import (  # noqa: E402
    HTTPClient,
    HTTPClientConfig,
)


def make_record(sequence: int) -> ProcessTelemetry:
    return ProcessTelemetry(
        agent_id="agent-memory-stress",
        sequence=sequence,
        pid=1000 + sequence,
        ppid=1,
        name="stress-worker.exe",
        cmdline="stress-worker.exe --mode monitor --payload " + ("x" * 512),
    )


class _CountingHandler(BaseHTTPRequestHandler):
    accepted = 0

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw)
            count = len(body.get("batch", []))
        except Exception:
            count = 0
        _CountingHandler.accepted += count
        response = json.dumps(
            {"accepted": count, "rejected": 0, "duplicates": 0}
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, *args):
        return


def start_ok_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CountingHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


async def flush_loop(multi, client, stop: asyncio.Event, stats: dict):
    failures = 0
    while not stop.is_set():
        if client.telemetry_available():
            batches = await multi.flush_all(max_batches_per_type=2)
            for telemetry_type, chunks in batches.items():
                for batch in chunks:
                    if not batch.records:
                        continue
                    response, error = await client.send_telemetry_batch(batch)
                    if error:
                        await multi.requeue(telemetry_type, batch)
                        failures += 1
                        stats["send_failures"] += 1
                    else:
                        failures = 0
                        stats["batches_sent"] += 1
                        stats["records_acknowledged"] += int(
                            (response or {}).get("accepted", len(batch.records))
                        )
        else:
            failures += 1
        stats["max_saturation"] = max(stats["max_saturation"], multi.saturation())
        delay = min(1.0, 0.05 * (2 ** min(failures, 5)))
        await asyncio.sleep(delay)


async def producer(multi, stop: asyncio.Event, stats: dict):
    sequence = 0
    while not stop.is_set():
        sequence += 1
        await multi.add_record("process", make_record(sequence))
        stats["produced"] += 1
        if multi.is_saturated():
            stats["backpressure_events"] += 1
            await asyncio.sleep(0.05)
        else:
            await asyncio.sleep(0)


async def run(seconds: float, recovery_seconds: float) -> dict:
    config = BatcherConfig(
        max_batch_size=100,
        max_batch_interval=0.2,
        max_pending_records=2000,
        max_pending_bytes=4 * 1024 * 1024,
        backpressure_threshold=0.8,
    )
    multi = MultiTelemetryBatcher("agent-memory-stress")
    for batcher in multi._batchers.values():
        batcher.config = config

    client = HTTPClient(
        HTTPClientConfig(
            base_url="http://127.0.0.1:9",  # closed port: deterministic outage
            timeout=1,
            max_retries=0,
            retry_base_delay=0.05,
            retry_max_delay=0.2,
        )
    )
    process = psutil.Process()
    stats = {
        "produced": 0,
        "batches_sent": 0,
        "send_failures": 0,
        "records_acknowledged": 0,
        "backpressure_events": 0,
        "max_saturation": 0.0,
        "max_buffered_records": 0,
        "max_buffered_bytes": 0,
        "dropped_records": 0,
    }
    rss_samples = []
    stop = asyncio.Event()
    baseline = process.memory_info().rss
    rss_samples.append(baseline)

    prod = asyncio.create_task(producer(multi, stop, stats))
    flush = asyncio.create_task(flush_loop(multi, client, stop, stats))

    started = time.monotonic()
    while time.monotonic() - started < seconds:
        rss_samples.append(process.memory_info().rss)
        stats["max_buffered_records"] = max(
            stats["max_buffered_records"], multi.total_buffered_records()
        )
        stats["max_buffered_bytes"] = max(
            stats["max_buffered_bytes"], multi.total_buffered_bytes()
        )
        stats["dropped_records"] = multi.total_dropped_records()
        await asyncio.sleep(0.25)

    stop.set()
    await asyncio.gather(prod, flush, return_exceptions=True)
    outage_peak = max(rss_samples)

    # Recovery: a real reachable backend and a fresh circuit.
    server, port = start_ok_server()
    recovery_client = HTTPClient(
        HTTPClientConfig(
            base_url=f"http://127.0.0.1:{port}",
            timeout=2,
            max_retries=1,
            retry_base_delay=0.05,
            retry_max_delay=0.2,
        )
    )
    stop.clear()
    recovery_started = time.monotonic()
    before = multi.total_buffered_records()
    while time.monotonic() - recovery_started < recovery_seconds and multi.total_buffered_records() > 0:
        batches = await multi.flush_all(max_batches_per_type=4)
        for telemetry_type, chunks in batches.items():
            for batch in chunks:
                if not batch.records:
                    continue
                response, error = await recovery_client.send_telemetry_batch(batch)
                if error:
                    await multi.requeue(telemetry_type, batch)
                    await asyncio.sleep(0.05)
                else:
                    stats["batches_sent"] += 1
                    stats["records_acknowledged"] += int(
                        (response or {}).get("accepted", len(batch.records))
                    )
    recovery_seconds_used = time.monotonic() - recovery_started
    after = multi.total_buffered_records()
    server.shutdown()
    await recovery_client.close()
    await client.close()

    return {
        "config": {
            "max_pending_records_per_type": config.max_pending_records,
            "max_pending_bytes_per_type": config.max_pending_bytes,
            "max_batch_size": config.max_batch_size,
            "total_record_capacity": config.max_pending_records * 4,
            "total_byte_capacity": config.max_pending_bytes * 4,
        },
        "duration_seconds": seconds,
        "baseline_rss_mb": round(baseline / 1024 / 1024, 2),
        "peak_rss_mb": round(outage_peak / 1024 / 1024, 2),
        "rss_growth_mb": round((outage_peak - baseline) / 1024 / 1024, 2),
        "samples": len(rss_samples),
        "produced_records": stats["produced"],
        "max_buffered_records": stats["max_buffered_records"],
        "max_buffered_bytes": stats["max_buffered_bytes"],
        "dropped_records": stats["dropped_records"],
        "backpressure_events": stats["backpressure_events"],
        "max_saturation": round(stats["max_saturation"], 3),
        "outage_send_failures": stats["send_failures"],
        "recovery": {
            "buffered_before": before,
            "buffered_after": after,
            "seconds": round(recovery_seconds_used, 2),
            "records_acknowledged": stats["records_acknowledged"],
            "batches_sent": stats["batches_sent"],
        },
        "bounds_held": stats["max_buffered_records"] <= config.max_pending_records * 4,
    }


def measure_record_size(count: int = 1000) -> dict:
    records = [make_record(i) for i in range(count)]
    payload = json.dumps(
        [record.model_dump(mode="json") for record in records],
        separators=(",", ":"),
    ).encode("utf-8")
    return {
        "sample_records": count,
        "average_record_bytes": round(len(payload) / count),
        "ten_thousand_record_payload_mb": round(
            len(payload) / count * 10_000 / 1024 / 1024, 2
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=float, default=20.0)
    parser.add_argument("--recovery-seconds", type=float, default=20.0)
    args = parser.parse_args()
    result = {
        "record_size": measure_record_size(),
        "outage": asyncio.run(run(args.seconds, args.recovery_seconds)),
    }
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
