#!/usr/bin/env python3
"""Phase 8 P8-07: persistent agent stress evidence.

This harness measures the *implemented* agent transport path, not a
re-implementation of it:

* ``SentinelWatchAgent._flush_loop`` is the production drain loop. It is started
  directly so the circuit-probe wait, bounded backoff, chunked flushing,
  requeue and health accounting are all exercised as shipped.
* ``SentinelWatchAgent._on_collector_result`` is the production enqueue path,
  including drop accounting and the upstream backpressure sleep.
* ``MultiTelemetryBatcher``/``TelemetryBatcher`` provide the record and byte
  bounds, drop-oldest eviction and chunking.
* ``MetricsStore`` is the real lifetime-counter document used for the restart
  scenario.

Each scenario runs in its own subprocess so the resident-set measurement is not
contaminated by earlier scenarios, and so a hard exit can be used for the
restart test. Limits and transport delays are loaded from the repository's
shipped ``config/agent.yaml.example``; only ``backend.url``, ``data_dir``, agent
identity and log rotation are overridden per run.

Usage (agent virtualenv, repository root):

    agent/.venv/Scripts/python.exe scripts/phase8_p8_07_stress.py --all
    agent/.venv/Scripts/python.exe scripts/phase8_p8_07_stress.py \
        --scenario recovery --output /tmp/r.json --data-root /tmp/data

Nothing here touches a database, the network beyond 127.0.0.1, or any
application source file.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import socket
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Optional

import psutil

REPO_ROOT = Path(__file__).resolve().parents[1]
AGENT_SRC = REPO_ROOT / "agent" / "src"
if str(AGENT_SRC) not in sys.path:
    sys.path.insert(0, str(AGENT_SRC))

from sentinelwatch_agent.config import AgentConfig  # noqa: E402
from sentinelwatch_agent.main import SentinelWatchAgent  # noqa: E402
from sentinelwatch_agent.logging import setup_logging  # noqa: E402
from sentinelwatch_agent.metrics_store import COUNTER_NAMES, MetricsStore  # noqa: E402
from sentinelwatch_agent.models.process import ProcessTelemetry  # noqa: E402
from sentinelwatch_agent.transport.batching import MultiTelemetryBatcher  # noqa: E402
from sentinelwatch_agent.transport.http_client import (  # noqa: E402
    HTTPClient,
    HTTPClientConfig,
)

DEFAULT_OUTPUT_DIR = REPO_ROOT / "docs" / "phase8" / "p8-07-stress-evidence"
CONFIG_TEMPLATE = REPO_ROOT / "config" / "agent.yaml.example"
AGENT_ID = "p8-07-stress-agent"
EVIDENCE_SCHEMA_VERSION = 1

#: Process telemetry cmdline lengths. 512 bytes models a typical process
#: command line; 32 000 bytes is the model's maximum and is used to prove the
#: byte budget binds independently of the record budget.
TYPICAL_CMDLINE_BYTES = 512
MAX_CMDLINE_BYTES = 32_000


# --------------------------------------------------------------------------
# utilities
# --------------------------------------------------------------------------
def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True, default=str)
        handle.write("\n")
    os.replace(tmp, path)


def git_sha() -> str:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=20,
        )
        return result.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def pick_free_port() -> int:
    """Return a loopback port that was free a moment ago."""

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def environment() -> dict:
    try:
        memory_total = psutil.virtual_memory().total
    except Exception:  # pragma: no cover - platform specific
        memory_total = None
    return {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "os_release": platform.release(),
        "python_version": sys.version.split()[0],
        "python_implementation": platform.python_implementation(),
        "psutil_version": psutil.__version__,
        "cpu_count_logical": psutil.cpu_count(logical=True),
        "cpu_count_physical": psutil.cpu_count(logical=False),
        "memory_total_bytes": memory_total,
        "memory_total_gib": (
            round(memory_total / 1024 ** 3, 2) if memory_total else None
        ),
    }


def build_config(data_root: Path, base_url: str, *, log_level: str = "CRITICAL") -> AgentConfig:
    """Load the shipped example configuration and apply run-local overrides."""

    config = AgentConfig.load_from_file(CONFIG_TEMPLATE)
    config.data_dir = str(data_root)
    config.agent.id = AGENT_ID
    config.agent.enrollment_token = ""
    config.agent.private_key_pem = ""
    config.backend.url = base_url
    # The agent logs one ERROR per enqueue that evicts a record, so a saturated
    # buffer emits thousands of identical lines. The harness suppresses them so
    # the raw logs stay readable and the evidence directory stays small; loss is
    # accounted through the counters and measured queue state instead.
    config.logging.level = log_level
    config.logging.file = ""
    return config


def config_evidence(config: AgentConfig) -> dict:
    """Public, secret-free view of the limits actually in force."""

    return {
        "source": "config/agent.yaml.example (shipped defaults) + run overrides",
        "backend": config.backend.model_dump(),
        "batching": config.batching.model_dump(),
        "collection": config.collection.model_dump(),
        "health": config.health.model_dump(),
        "data_dir": config.data_dir,
        "agent_id": config.agent.id,
        "logging": config.logging.model_dump(),
    }


def make_process_record(index: int, cmdline_bytes: int = TYPICAL_CMDLINE_BYTES) -> ProcessTelemetry:
    return ProcessTelemetry(
        agent_id="pending",
        sequence=0,
        pid=1000 + (index % 1_000_000),
        ppid=1,
        name="p8-07-stress-worker.exe",
        exe="C:\\Program Files\\P8-07\\stress-worker.exe",
        cmdline="stress-worker.exe --mode monitor --payload " + ("x" * cmdline_bytes),
        username="NT AUTHORITY\\SYSTEM",
    )


# --------------------------------------------------------------------------
# stub backend
# --------------------------------------------------------------------------
class _StubBackend:
    """In-process HTTP backend that records what the agent actually sent."""

    def __init__(self) -> None:
        self.t0 = time.monotonic()
        self.mode = "accept"
        self.requests: list[dict] = []
        self.request_count = 0
        self.unique_accepted = 0
        self.duplicate_records = 0
        self.max_request_records = 0
        self.max_request_bytes = 0
        self._seen: set[tuple[Optional[str], int]] = set()
        self._lock = threading.Lock()
        self.server: Optional[ThreadingHTTPServer] = None
        self.thread: Optional[threading.Thread] = None
        self.port: Optional[int] = None

    def start(self, port: int = 0) -> int:
        backend = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                received = time.monotonic()
                try:
                    body = json.loads(raw)
                    records = body.get("batch") or []
                    telemetry_type = body.get("telemetry_type")
                except Exception:
                    records, telemetry_type = [], None

                with backend._lock:
                    accepted = 0
                    duplicates = 0
                    for record in records:
                        key = (telemetry_type, record.get("sequence"))
                        if key in backend._seen:
                            duplicates += 1
                        else:
                            backend._seen.add(key)
                            accepted += 1
                    backend.request_count += 1
                    backend.unique_accepted += accepted
                    backend.duplicate_records += duplicates
                    backend.max_request_records = max(
                        backend.max_request_records, len(records)
                    )
                    backend.max_request_bytes = max(backend.max_request_bytes, length)
                    if len(backend.requests) < 5000:
                        backend.requests.append(
                            {
                                "t": round(received - backend.t0, 3),
                                "path": self.path,
                                "bytes": length,
                                "records": len(records),
                                "accepted": accepted,
                                "duplicates": duplicates,
                            }
                        )

                payload = json.dumps(
                    {"accepted": accepted, "rejected": 0, "duplicates": duplicates}
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args) -> None:  # silence per-request logging
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.server.daemon_threads = True
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self.port

    def stop(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None


# --------------------------------------------------------------------------
# agent wiring helpers
# --------------------------------------------------------------------------
def client_config(config: AgentConfig) -> HTTPClientConfig:
    settings = HTTPClientConfig.from_agent_config(config)
    settings.verify_ssl = False  # loopback HTTP stub, no TLS material
    return settings


async def start_agent(
    config: AgentConfig,
) -> tuple[SentinelWatchAgent, HTTPClient, MultiTelemetryBatcher, asyncio.Task]:
    """Create the real agent object and start its production flush loop."""

    agent = SentinelWatchAgent(config)
    client = HTTPClient(client_config(config))
    multi = MultiTelemetryBatcher(config.agent.id, config)
    agent._http_client = client
    agent._multi_batcher = multi
    agent._running = True
    task = asyncio.create_task(agent._flush_loop(), name="p8-07-flush-loop")
    # Give the loop a tick so it enters its first drain cycle.
    await asyncio.sleep(0)
    return agent, client, multi, task


async def stop_agent(
    agent: SentinelWatchAgent,
    client: HTTPClient,
    task: asyncio.Task,
    *,
    wait_seconds: float = 40.0,
) -> dict:
    """Ask the real flush loop to finish, then cancel only if it overruns."""

    agent._running = False
    agent._stop_event.set()
    forced = False
    started = time.monotonic()
    try:
        await asyncio.wait_for(task, timeout=wait_seconds)
    except asyncio.TimeoutError:
        forced = True
        task.cancel()
        try:
            await task
        except (asyncio.CancelledError, Exception):
            pass
    except Exception:
        forced = True
    elapsed = time.monotonic() - started
    await client.close()
    agent.metrics_store.flush(force=True)
    return {
        "shutdown_seconds": round(elapsed, 3),
        "shutdown_forced_cancel": forced,
    }


def queue_view(multi: MultiTelemetryBatcher) -> dict:
    per_type = {}
    for name, batcher in multi._batchers.items():
        per_type[name] = {
            "records": batcher.buffer_size(),
            "bytes": batcher.buffer_bytes(),
            "dropped": batcher.get_stats().records_dropped,
            "saturation": round(batcher.saturation(), 4),
        }
    return {
        "per_type": per_type,
        "total_records": multi.total_buffered_records(),
        "total_bytes": multi.total_buffered_bytes(),
        "total_dropped": multi.total_dropped_records(),
        "saturation": round(multi.saturation(), 4),
    }


def counter_view(agent: SentinelWatchAgent) -> dict:
    return {
        "session": agent.health_monitor.get_transport_counters(),
        "lifetime": agent.health_monitor.get_lifetime_counters(),
        "store": agent.metrics_store.snapshot(),
    }


def rss_summary(samples: list[dict], baseline_mb: Optional[float] = None) -> dict:
    """Summarise the memory series robustly.

    A single anomalous sample must not decide whether memory was bounded, so the
    plateau comparison uses the peak of each quarter of the run and the slope
    uses 5-second bucket medians. ``rss`` is the Windows working set, which the
    OS may trim while the process sleeps; ``private`` is private committed
    bytes. ``peak_wset`` is maintained by the OS and is the high-water mark a
    historical RSS figure such as 6.2 GB would correspond to. Every raw sample
    is retained in the evidence.
    """

    def series(key: str, baseline: Optional[float]) -> Optional[dict]:
        pairs = [
            (sample["t"], sample[key])
            for sample in samples
            if sample.get(key) is not None
        ]
        if not pairs:
            return None
        values = [value for _t, value in pairs]
        buckets: dict[int, list[float]] = {}
        for timestamp, value in pairs:
            buckets.setdefault(int(timestamp // 5), []).append(value)
        points = [
            (bucket * 5 + 2.5, statistics.median(members))
            for bucket, members in sorted(buckets.items())
        ]
        slope = 0.0
        if len(points) >= 3:
            n = len(points)
            sx = sum(point[0] for point in points)
            sy = sum(point[1] for point in points)
            sxx = sum(point[0] * point[0] for point in points)
            sxy = sum(point[0] * point[1] for point in points)
            denominator = n * sxx - sx * sx
            if denominator:
                slope = (n * sxy - sx * sy) / denominator
        quarter = max(1, len(values) // 4)
        base = baseline if baseline is not None else values[0]
        return {
            "baseline_mb": round(base, 3),
            "min_mb": round(min(values), 3),
            "median_mb": round(statistics.median(values), 3),
            "average_mb": round(statistics.fmean(values), 3),
            "max_mb": round(max(values), 3),
            "growth_from_baseline_mb": round(max(values) - base, 3),
            "first_quarter_peak_mb": round(max(values[:quarter]), 3),
            "last_quarter_peak_mb": round(max(values[-quarter:]), 3),
            "bucket_median_slope_mb_per_second": round(slope, 6),
            "bucket_median_slope_mb_per_minute": round(slope * 60, 4),
        }

    if not samples:
        return {}
    working_set = series("rss_mb", baseline_mb)
    private = series("private_mb", None)
    peak_wset = max(
        (sample["peak_wset_mb"] for sample in samples if sample.get("peak_wset_mb")),
        default=None,
    )
    summary: dict[str, Any] = {
        "samples": len(samples),
        "metric_note": (
            "rss = Windows working set (the OS may trim it while idle); "
            "private = private committed bytes; peak_wset = OS high-water mark"
        ),
        **(working_set or {}),
        "peak_working_set_mb": round(peak_wset, 3) if peak_wset is not None else None,
    }
    if private:
        summary.update({f"private_{key}": value for key, value in private.items()})
    return summary


class Sampler:
    """Background RSS/CPU/queue sampler."""

    def __init__(self, multi: MultiTelemetryBatcher, interval: float = 0.5):
        self.multi = multi
        self.interval = interval
        self.samples: list[dict] = []
        self._stop = asyncio.Event()
        self._task: Optional[asyncio.Task] = None
        self._process = psutil.Process()
        self._cpu_start = self._process.cpu_times()
        self._wall_start = time.monotonic()

    async def _run(self) -> None:
        self._process.cpu_percent(interval=None)
        t0 = time.monotonic()
        while not self._stop.is_set():
            try:
                memory = self._process.memory_info()
                queue = queue_view(self.multi)
                # Windows reports the working set as ``rss``; the OS may trim it
                # while the process sleeps, so private committed bytes and the
                # OS-maintained peak working set are recorded alongside it.
                private = getattr(memory, "private", None)
                peak_wset = getattr(memory, "peak_wset", None)
                self.samples.append(
                    {
                        "t": round(time.monotonic() - t0, 3),
                        "rss_mb": round(memory.rss / 1024 / 1024, 3),
                        "private_mb": (
                            round(private / 1024 / 1024, 3)
                            if private is not None
                            else None
                        ),
                        "peak_wset_mb": (
                            round(peak_wset / 1024 / 1024, 3)
                            if peak_wset is not None
                            else None
                        ),
                        "cpu_percent": round(self._process.cpu_percent(interval=None), 2),
                        "buffered_records": queue["total_records"],
                        "buffered_bytes": queue["total_bytes"],
                        "dropped": queue["total_dropped"],
                        "saturation": queue["saturation"],
                    }
                )
            except (psutil.Error, OSError):
                pass
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.interval)
            except asyncio.TimeoutError:
                continue

    def start(self) -> None:
        self._task = asyncio.create_task(self._run(), name="p8-07-sampler")

    async def stop(self) -> dict:
        self._stop.set()
        if self._task is not None:
            try:
                await asyncio.wait_for(self._task, timeout=5)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                self._task.cancel()
        cpu = self._process.cpu_times()
        wall = max(1e-9, time.monotonic() - self._wall_start)
        used = (cpu.user - self._cpu_start.user) + (cpu.system - self._cpu_start.system)
        return {
            "cpu_average_percent_of_one_core": round(used / wall * 100, 2),
            "cpu_peak_sample_percent": (
                round(max((s["cpu_percent"] for s in self.samples), default=0.0), 2)
                if self.samples
                else 0.0
            ),
            "cpu_average_sample_percent": (
                round(statistics.fmean(s["cpu_percent"] for s in self.samples), 2)
                if self.samples
                else 0.0
            ),
            "wall_seconds": round(wall, 3),
        }


async def produce(
    agent: SentinelWatchAgent,
    multi: MultiTelemetryBatcher,
    *,
    batch_size: int,
    interval: float,
    max_records: Optional[int],
    cmdline_bytes: int = TYPICAL_CMDLINE_BYTES,
    stop: Optional[asyncio.Event] = None,
    pace: bool = True,
) -> dict:
    """Enqueue telemetry through the production collector callback.

    ``SentinelWatchAgent._on_collector_result`` is the exact method the real
    collectors call: it adds each record to the bounded buffer, records drops in
    the health monitor and sleeps when the buffer is saturated (backpressure).
    """

    produced = 0
    backpressure_events = 0
    started = time.monotonic()
    while True:
        if stop is not None and stop.is_set():
            break
        if max_records is not None and produced >= max_records:
            break
        count = batch_size
        if max_records is not None:
            count = min(count, max_records - produced)
        if count <= 0:
            break
        records = [
            make_process_record(produced + index, cmdline_bytes)
            for index in range(count)
        ]
        if multi.is_saturated():
            backpressure_events += 1
        result = SimpleNamespace(
            records=records, record_count=count, errors=[], duration_ms=0.0
        )
        await agent._on_collector_result("process", result)
        produced += count
        if pace:
            await asyncio.sleep(interval)
    elapsed = time.monotonic() - started
    return {
        "produced_records": produced,
        "backpressure_events": backpressure_events,
        "production_seconds": round(elapsed, 3),
        "production_rate_records_per_second": round(produced / elapsed, 2) if elapsed else 0.0,
    }


def accounting(produced: int, dropped: int, delivered: int, buffered: int) -> dict:
    return {
        "produced_records": produced,
        "dropped_records": dropped,
        "delivered_records_acknowledged": delivered,
        "buffered_records_at_end": buffered,
        "unaccounted_records": produced - (dropped + delivered + buffered),
    }


def check(name: str, expected: str, observed: Any, passed: bool) -> dict:
    return {
        "name": name,
        "expected": expected,
        "observed": observed,
        "passed": bool(passed),
    }


# --------------------------------------------------------------------------
# scenario A: sustained outage, increasing durations
# --------------------------------------------------------------------------
async def scenario_outage(duration: float) -> dict:
    data_root = Path(os.environ["P8_07_DATA_ROOT"])
    port = pick_free_port()  # nothing listens here: deterministic outage
    config = build_config(data_root, f"http://127.0.0.1:{port}")

    agent, client, multi, task = await start_agent(config)
    baseline_mb = round(psutil.Process().memory_info().rss / 1024 / 1024, 3)
    sampler = Sampler(multi, interval=0.5)
    sampler.start()

    stop_production = asyncio.Event()
    production_stats: dict[str, Any] = {}

    async def continuous() -> None:
        production_stats.update(
            await produce(
                agent,
                multi,
                batch_size=1000,
                interval=0.05,
                max_records=None,
                stop=stop_production,
            )
        )

    production_task = asyncio.create_task(continuous(), name="p8-07-producer")
    window_start = time.monotonic()
    counters_before = counter_view(agent)
    await asyncio.sleep(duration)
    stop_production.set()
    await asyncio.gather(production_task, return_exceptions=True)
    window_seconds = time.monotonic() - window_start
    counters_after = counter_view(agent)
    circuit_open_at_end = not client.telemetry_available()

    # Stop sampling before shutdown so the plateau statistic covers only the
    # measured outage window.
    cpu = await sampler.stop()
    shutdown = await stop_agent(agent, client, task)
    # Requeue evictions can still happen while the loop shuts down, so the
    # health counters are read again after it has stopped.
    final_counters = counter_view(agent)

    queue = queue_view(multi)
    produced = _produced_total(agent, multi)
    dropped = queue["total_dropped"]
    buffered = queue["total_records"]
    samples = sampler.samples
    peak_records = max((s["buffered_records"] for s in samples), default=buffered)
    peak_bytes = max((s["buffered_bytes"] for s in samples), default=queue["total_bytes"])
    rss = rss_summary(samples, baseline_mb)
    limits = config.batching

    result = {
        "scenario": f"A-outage-{int(duration)}s",
        "status": "EXECUTED",
        "duration_seconds": round(window_seconds, 3),
        "workload": {
            "telemetry_type": "process",
            "batch_size_records": 1000,
            "requested_interval_seconds": 0.05,
            "cmdline_bytes": TYPICAL_CMDLINE_BYTES,
            "backend": f"http://127.0.0.1:{port} (closed port)",
            "production": production_stats,
        },
        "measurements": {
            "rss": rss,
            "cpu": cpu,
            "queue": queue,
            "peak_buffered_records": peak_records,
            "peak_buffered_bytes": peak_bytes,
            "counters_before_window": counters_before,
            "counters_at_window_end": counters_after,
            "counters_final": final_counters,
            "shutdown": shutdown,
            "circuit_open_at_end": circuit_open_at_end,
            "samples": samples,
        },
        "accounting": accounting(produced, dropped, 0, buffered),
        "checks": [],
    }
    result["checks"] = [
        check(
            "record_bound_enforced",
            f"peak buffered records <= max_pending_records ({limits.max_pending_records})",
            peak_records,
            peak_records <= limits.max_pending_records,
        ),
        check(
            "byte_bound_enforced",
            f"peak buffered bytes <= max_pending_bytes ({limits.max_pending_bytes})",
            peak_bytes,
            peak_bytes <= limits.max_pending_bytes,
        ),
        check(
            "no_silent_loss",
            "produced == dropped + buffered while no delivery is possible",
            result["accounting"]["unaccounted_records"],
            result["accounting"]["unaccounted_records"] == 0,
        ),
        check(
            "drop_counters_consistent",
            "batcher records_dropped == health records_dropped after shutdown",
            {
                "batcher": dropped,
                "health": final_counters["session"]["records_dropped"],
            },
            final_counters["session"]["records_dropped"] == dropped,
        ),
        check(
            "memory_bounded",
            "peak process memory stays within 200 MB of baseline",
            {
                "baseline_mb": rss["baseline_mb"],
                "peak_working_set_mb": rss["peak_working_set_mb"],
                "max_rss_sample_mb": rss["max_mb"],
                "max_private_mb": rss.get("private_max_mb"),
            },
            (rss["peak_working_set_mb"] or rss["max_mb"]) - rss["baseline_mb"] <= 200.0,
        ),
        check(
            "memory_plateau",
            "last-quarter peak private bytes <= 1.25 * first-quarter peak",
            {
                "first_quarter_peak_mb": rss.get("private_first_quarter_peak_mb"),
                "last_quarter_peak_mb": rss.get("private_last_quarter_peak_mb"),
            },
            (rss.get("private_last_quarter_peak_mb") or 0)
            <= (rss.get("private_first_quarter_peak_mb") or 0) * 1.25,
        ),
    ]
    return result


def _produced_total(agent: SentinelWatchAgent, multi: MultiTelemetryBatcher) -> int:
    """Records handed to the batcher, reconstructed from the invariant.

    ``TelemetryBatcher`` assigns a monotonically increasing sequence to every
    record it accepts, including records it later evicts. ``_sequence`` is
    therefore an exact count of records that entered that batcher and is used
    here as the authoritative produced total.
    """

    return sum(batcher._sequence for batcher in multi._batchers.values())


# --------------------------------------------------------------------------
# scenario B: buffer saturation (record limit and byte limit)
# --------------------------------------------------------------------------
async def scenario_saturation(mode: str) -> dict:
    data_root = Path(os.environ["P8_07_DATA_ROOT"])
    port = pick_free_port()
    config = build_config(data_root, f"http://127.0.0.1:{port}")

    # No flush loop: this scenario isolates the buffer and its accounting.
    agent = SentinelWatchAgent(config)
    multi = MultiTelemetryBatcher(config.agent.id, config)
    agent._multi_batcher = multi

    limits = {
        "max_pending_records": config.batching.max_pending_records,
        "max_pending_bytes": config.batching.max_pending_bytes,
        "max_batch_size": config.batching.max_size,
        "backpressure_threshold": config.batching.backpressure_threshold,
    }

    if mode == "records":
        batch_size, target, cmdline = 1000, 12000, TYPICAL_CMDLINE_BYTES
    else:
        batch_size, target, cmdline = 150, 3000, MAX_CMDLINE_BYTES

    sampler = Sampler(multi, interval=0.25)
    sampler.start()
    production = await produce(
        agent,
        multi,
        batch_size=batch_size,
        interval=0.01,
        max_records=target,
        cmdline_bytes=cmdline,
        pace=True,
    )
    cpu = await sampler.stop()

    queue = queue_view(multi)
    health_counters = agent.health_monitor.get_transport_counters()
    batcher_dropped = queue["total_dropped"]
    produced = production["produced_records"]
    buffered = queue["total_records"]

    result = {
        "scenario": f"B-saturation-{mode}",
        "status": "EXECUTED",
        "mode": mode,
        "limits": limits,
        "workload": {
            "telemetry_type": "process",
            "batch_size_records": batch_size,
            "target_records": target,
            "cmdline_bytes": cmdline,
            "flush_loop_running": False,
        },
        "measurements": {
            "production": production,
            "queue": queue,
            "rss": rss_summary(sampler.samples),
            "cpu": cpu,
            "health_counters": health_counters,
            "buffered_records_by_type": {
                name: value["records"] for name, value in queue["per_type"].items()
            },
        },
        "accounting": accounting(produced, batcher_dropped, 0, buffered),
        "checks": [],
    }

    if mode == "records":
        result["checks"] = [
            check(
                "record_bound_enforced",
                f"buffered records <= {limits['max_pending_records']}",
                buffered,
                buffered <= limits["max_pending_records"],
            ),
            check(
                "record_bound_saturated",
                "buffer reaches the configured record limit",
                buffered,
                buffered == limits["max_pending_records"],
            ),
            check(
                "drop_oldest_reported",
                "batcher records_dropped == health records_dropped",
                {"batcher": batcher_dropped, "health": health_counters["records_dropped"]},
                batcher_dropped == health_counters["records_dropped"],
            ),
            check(
                "no_silent_loss",
                "produced == buffered + dropped",
                result["accounting"]["unaccounted_records"],
                result["accounting"]["unaccounted_records"] == 0,
            ),
        ]
    else:
        result["checks"] = [
            check(
                "byte_bound_enforced",
                f"buffered bytes <= {limits['max_pending_bytes']}",
                queue["total_bytes"],
                queue["total_bytes"] <= limits["max_pending_bytes"],
            ),
            check(
                "byte_bound_binds_before_record_bound",
                "byte limit reached while record count is below its own limit",
                {"buffered_records": buffered, "record_limit": limits["max_pending_records"]},
                buffered < limits["max_pending_records"],
            ),
            check(
                "drop_oldest_reported",
                "batcher records_dropped == health records_dropped",
                {"batcher": batcher_dropped, "health": health_counters["records_dropped"]},
                batcher_dropped == health_counters["records_dropped"],
            ),
            check(
                "no_silent_loss",
                "produced == buffered + dropped",
                result["accounting"]["unaccounted_records"],
                result["accounting"]["unaccounted_records"] == 0,
            ),
        ]
    return result


# --------------------------------------------------------------------------
# scenario C: recovery and duplicate handling
# --------------------------------------------------------------------------
async def scenario_recovery() -> dict:
    data_root = Path(os.environ["P8_07_DATA_ROOT"])
    port = pick_free_port()
    config = build_config(data_root, f"http://127.0.0.1:{port}")

    agent, client, multi, task = await start_agent(config)
    sampler = Sampler(multi, interval=0.5)
    sampler.start()

    # Burst that comfortably exceeds one flush cycle, then keep it queued.
    production = await produce(
        agent,
        multi,
        batch_size=1000,
        interval=0.2,
        max_records=2000,
    )

    outage_started = time.monotonic()
    circuit_open_at: Optional[float] = None
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        if not client.telemetry_available():
            circuit_open_at = time.monotonic()
            break
        await asyncio.sleep(0.1)

    counters_at_open = counter_view(agent)
    queue_at_open = queue_view(multi)

    backend = _StubBackend()
    backend.start(port)
    backend_ready = time.monotonic()

    first_accept_at: Optional[float] = None
    drained_at: Optional[float] = None
    drain_deadline = time.monotonic() + 180
    while time.monotonic() < drain_deadline:
        if first_accept_at is None and backend.unique_accepted > 0:
            first_accept_at = time.monotonic()
        if (
            first_accept_at is not None
            and multi.total_buffered_records() == 0
            and backend.request_count > 0
        ):
            drained_at = time.monotonic()
            break
        await asyncio.sleep(0.05)

    # Allow any in-flight retry to surface a duplicate before stopping.
    await asyncio.sleep(2.0)
    queue_after = queue_view(multi)
    shutdown = await stop_agent(agent, client, task)
    cpu = await sampler.stop()
    backend.stop()

    produced = _produced_total(agent, multi)
    dropped = queue_after["total_dropped"]
    buffered = queue_after["total_records"]
    delivered = backend.unique_accepted

    result = {
        "scenario": "C-recovery",
        "status": "EXECUTED",
        "workload": {
            "telemetry_type": "process",
            "produced_records": produced,
            "backend": f"http://127.0.0.1:{port} (closed during outage, stub after)",
        },
        "measurements": {
            "outage": {
                "seconds_to_circuit_open": (
                    round(circuit_open_at - outage_started, 3) if circuit_open_at else None
                ),
                "counters_at_circuit_open": counters_at_open,
                "queue_at_circuit_open": queue_at_open,
                "circuit_never_opened": circuit_open_at is None,
            },
            "recovery": {
                "seconds_backend_unreachable": (
                    round(backend_ready - circuit_open_at, 3) if circuit_open_at else None
                ),
                "seconds_to_first_acknowledged_batch": (
                    round(first_accept_at - backend_ready, 3) if first_accept_at else None
                ),
                "seconds_to_queue_drained": (
                    round(drained_at - backend_ready, 3) if drained_at else None
                ),
                "drained": drained_at is not None,
            },
            "stub_backend": {
                "requests": backend.request_count,
                "unique_records_accepted": backend.unique_accepted,
                "duplicate_records": backend.duplicate_records,
                "max_request_records": backend.max_request_records,
                "max_request_bytes": backend.max_request_bytes,
            },
            "queue_at_end": queue_after,
            "rss": rss_summary(sampler.samples),
            "cpu": cpu,
            "counters_at_end": counter_view(agent),
            "shutdown": shutdown,
            "samples": sampler.samples,
        },
        "accounting": accounting(produced, dropped, delivered, buffered),
        "checks": [],
    }
    recovery_measurements = result["measurements"]["recovery"]
    result["checks"] = [
        check(
            "circuit_opened_during_outage",
            "telemetry circuit opens while the backend is unreachable",
            {"seconds_to_circuit_open": result["measurements"]["outage"]["seconds_to_circuit_open"]},
            circuit_open_at is not None,
        ),
        check(
            "recovery_within_probe_budget",
            "first acknowledged batch within 25 s of the backend returning",
            recovery_measurements["seconds_to_first_acknowledged_batch"],
            recovery_measurements["seconds_to_first_acknowledged_batch"] is not None
            and recovery_measurements["seconds_to_first_acknowledged_batch"] <= 25.0,
        ),
        check(
            "queue_drained",
            "queued telemetry fully delivered after recovery",
            {"drained": recovery_measurements["drained"], "buffered": buffered},
            recovery_measurements["drained"] and buffered == 0,
        ),
        check(
            "no_duplicate_ingestion",
            "stub backend observed zero duplicate records",
            backend.duplicate_records,
            backend.duplicate_records == 0,
        ),
        check(
            "chunked_requests",
            f"no request larger than max_size ({config.batching.max_size}) records",
            backend.max_request_records,
            backend.max_request_records <= config.batching.max_size,
        ),
        check(
            "no_silent_loss",
            "produced == delivered + dropped + buffered",
            result["accounting"]["unaccounted_records"],
            result["accounting"]["unaccounted_records"] == 0,
        ),
    ]
    return result


# --------------------------------------------------------------------------
# scenario D: restart durability (three real processes)
# --------------------------------------------------------------------------
def disk_snapshot(path: Path) -> dict:
    """Read the persisted document from disk without registering a start."""

    store = MetricsStore(path)
    return {"snapshot": store.snapshot(), "load_error": store.load_error}


def run_child(args: list[str]) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    return subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        env=env,
        timeout=300,
    )


async def scenario_restart_writer() -> dict:
    data_root = Path(os.environ["P8_07_DATA_ROOT"])
    port = pick_free_port()
    config = build_config(data_root, f"http://127.0.0.1:{port}")

    agent, client, multi, task = await start_agent(config)
    await produce(agent, multi, batch_size=1000, interval=0.2, max_records=3000)

    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if agent.health_monitor.get_transport_counters()["batches_attempted"] >= 2:
            break
        await asyncio.sleep(0.2)

    # Let the debounced (1 s) counter flush reach disk before the hard exit.
    await asyncio.sleep(1.5)
    memory_counters = counter_view(agent)
    queue = queue_view(multi)
    metrics_path = Path(config.data_dir) / "health_metrics.json"
    on_disk = disk_snapshot(metrics_path)
    files = sorted(
        str(path.relative_to(config.data_dir))
        for path in Path(config.data_dir).rglob("*")
        if path.is_file()
    )

    result = {
        "pid": os.getpid(),
        "data_dir": str(config.data_dir),
        "metrics_path": str(metrics_path),
        "memory_counters": memory_counters,
        "queue_before_exit": queue,
        "state_file_on_disk": on_disk,
        "state_file_bytes": metrics_path.stat().st_size if metrics_path.exists() else 0,
        "data_dir_files": files,
        "hard_exit": True,
    }
    return result


async def scenario_restart_verify() -> dict:
    data_root = Path(os.environ["P8_07_DATA_ROOT"])
    config = build_config(data_root, "http://127.0.0.1:9")
    agent = SentinelWatchAgent(config)  # register_start() increments the counter
    multi = MultiTelemetryBatcher(config.agent.id, config)
    metrics_path = Path(config.data_dir) / "health_metrics.json"
    files = sorted(
        str(path.relative_to(config.data_dir))
        for path in Path(config.data_dir).rglob("*")
        if path.is_file()
    )
    return {
        "pid": os.getpid(),
        "queue_persisted_records": multi.total_buffered_records(),
        "metrics": counter_view(agent),
        "state_file_bytes": metrics_path.stat().st_size if metrics_path.exists() else 0,
        "data_dir_files": files,
    }


async def scenario_restart() -> dict:
    data_root = Path(os.environ["P8_07_DATA_ROOT"])
    data_root.mkdir(parents=True, exist_ok=True)
    metrics_path = data_root / "health_metrics.json"

    writer = run_child(
        [
            "--scenario",
            "restart-writer",
            "--output",
            str(data_root.parent / "restart-writer.json"),
            "--data-root",
            str(data_root),
        ]
    )
    writer_payload = json.loads((data_root.parent / "restart-writer.json").read_text("utf-8"))

    verify1 = run_child(
        [
            "--scenario",
            "restart-verify",
            "--output",
            str(data_root.parent / "restart-verify-1.json"),
            "--data-root",
            str(data_root),
        ]
    )
    verify2 = run_child(
        [
            "--scenario",
            "restart-verify",
            "--output",
            str(data_root.parent / "restart-verify-2.json"),
            "--data-root",
            str(data_root),
        ]
    )
    v1 = json.loads((data_root.parent / "restart-verify-1.json").read_text("utf-8"))
    v2 = json.loads((data_root.parent / "restart-verify-2.json").read_text("utf-8"))

    after_writer = disk_snapshot(metrics_path)
    counters_writer_disk = after_writer["snapshot"]["counters"]
    counters_v1 = v1["metrics"]["store"]["counters"]
    counters_v2 = v2["metrics"]["store"]["counters"]
    restart_counts = [
        writer_payload["state_file_on_disk"]["snapshot"]["restart_count"],
        v1["metrics"]["store"]["restart_count"],
        v2["metrics"]["store"]["restart_count"],
    ]
    queue_artifacts = [
        name
        for name in v2["data_dir_files"]
        if "queue" in name.lower() or "buffer" in name.lower()
    ]

    result = {
        "scenario": "D-restart",
        "status": "EXECUTED",
        "processes": {
            "writer_pid": writer_payload["pid"],
            "verify1_pid": v1["pid"],
            "verify2_pid": v2["pid"],
            "writer_returncode": writer.returncode,
            "verify1_returncode": verify1.returncode,
            "verify2_returncode": verify2.returncode,
        },
        "writer": writer_payload,
        "verify1": v1,
        "verify2": v2,
        "measurements": {
            "restart_counts": restart_counts,
            "state_file_bytes": v2["state_file_bytes"],
            "state_file_load_error": v2["metrics"]["store"].get("load_error"),
            "counters_on_disk_after_writer": counters_writer_disk,
            "counters_after_restart_1": counters_v1,
            "counters_after_restart_2": counters_v2,
            "memory_counters_before_hard_exit": writer_payload["memory_counters"]["session"],
            "queue_before_hard_exit": writer_payload["queue_before_exit"],
            "queue_persisted_records_after_restart": v2["queue_persisted_records"],
            "queue_persistence_artifacts": queue_artifacts,
            "data_dir_files_after_restart": v2["data_dir_files"],
        },
        "checks": [],
    }
    writer_session = writer_payload["memory_counters"]["session"]
    result["checks"] = [
        check(
            "counters_persisted_before_hard_exit",
            "state file holds at least one attempted batch",
            {
                "attempted_on_disk": counters_writer_disk["batches_attempted"],
                "attempted_in_memory": writer_session["batches_attempted"],
            },
            counters_writer_disk["batches_attempted"] >= 1,
        ),
        check(
            "lifetime_counters_survive_restart",
            "counter values identical after two further process starts",
            {"after_restart_1": counters_v1, "after_restart_2": counters_v2},
            counters_v1 == counters_v2 and set(counters_v1) == set(COUNTER_NAMES),
        ),
        check(
            "restart_count_monotonic",
            "restart_count increments 1 -> 2 -> 3",
            restart_counts,
            restart_counts == [1, 2, 3],
        ),
        check(
            "queue_not_persisted",
            "pending records before exit > 0 and 0 buffered after restart",
            {
                "before_exit": writer_payload["queue_before_exit"]["total_records"],
                "after_restart": v2["queue_persisted_records"],
            },
            writer_payload["queue_before_exit"]["total_records"] > 0
            and v2["queue_persisted_records"] == 0,
        ),
        check(
            "no_queue_state_file",
            "no queue/buffer persistence artifact in the data directory",
            queue_artifacts,
            queue_artifacts == [],
        ),
        check(
            "state_file_parseable",
            "version 1 document loaded without error",
            {
                "load_error": v2["metrics"]["store"].get("load_error"),
                "version": v2["metrics"]["store"]["version"],
            },
            v2["metrics"]["store"].get("load_error") is None
            and v2["metrics"]["store"]["version"] == 1,
        ),
        check(
            "state_file_bounded",
            "lifetime state file <= 4096 bytes",
            v2["state_file_bytes"],
            v2["state_file_bytes"] <= 4096,
        ),
    ]
    return result


# --------------------------------------------------------------------------
# scenario E: long-running stability with a reachable backend
# --------------------------------------------------------------------------
async def scenario_stability(duration: float, rate: float) -> dict:
    data_root = Path(os.environ["P8_07_DATA_ROOT"])
    backend = _StubBackend()
    port = backend.start(0)
    config = build_config(data_root, f"http://127.0.0.1:{port}")

    agent, client, multi, task = await start_agent(config)
    sampler = Sampler(multi, interval=1.0)
    sampler.start()

    batch_size = 10
    interval = batch_size / rate
    stop_production = asyncio.Event()
    production_stats: dict[str, Any] = {}

    async def continuous() -> None:
        production_stats.update(
            await produce(
                agent,
                multi,
                batch_size=batch_size,
                interval=interval,
                max_records=None,
                stop=stop_production,
            )
        )

    production_task = asyncio.create_task(continuous(), name="p8-07-producer")
    started = time.monotonic()
    await asyncio.sleep(duration)
    stop_production.set()
    await asyncio.gather(production_task, return_exceptions=True)
    elapsed = time.monotonic() - started

    # Let the loop finish draining so accounting closes exactly.
    drain_deadline = time.monotonic() + 60
    while multi.total_buffered_records() > 0 and time.monotonic() < drain_deadline:
        await asyncio.sleep(0.2)

    queue_after = queue_view(multi)
    cpu = await sampler.stop()
    shutdown = await stop_agent(agent, client, task)
    backend.stop()

    produced_total = _produced_total(agent, multi)
    dropped = queue_after["total_dropped"]
    buffered = queue_after["total_records"]
    delivered = backend.unique_accepted
    rss = rss_summary(sampler.samples)

    result = {
        "scenario": "E-stability",
        "status": "EXECUTED",
        "duration_seconds": round(elapsed, 3),
        "workload": {
            "telemetry_type": "process",
            "batch_size_records": batch_size,
            "target_rate_records_per_second": rate,
            "cmdline_bytes": TYPICAL_CMDLINE_BYTES,
            "backend": f"http://127.0.0.1:{port} (stub, always 200)",
            "production": production_stats,
        },
        "measurements": {
            "rss": rss,
            "cpu": cpu,
            "queue_at_end": queue_after,
            "stub_backend": {
                "requests": backend.request_count,
                "unique_records_accepted": backend.unique_accepted,
                "duplicate_records": backend.duplicate_records,
                "max_request_records": backend.max_request_records,
                "max_request_bytes": backend.max_request_bytes,
            },
            "counters_at_end": counter_view(agent),
            "shutdown": shutdown,
            "samples": sampler.samples,
        },
        "accounting": accounting(produced_total, dropped, delivered, buffered),
        "checks": [],
    }
    peak_queue = max((s["buffered_records"] for s in sampler.samples), default=buffered)
    result["checks"] = [
        check(
            "no_dropped_records",
            "no buffer eviction at the documented steady rate",
            dropped,
            dropped == 0,
        ),
        check(
            "queue_stable",
            "peak sampled queue depth < 2000 records",
            peak_queue,
            peak_queue < 2000,
        ),
        check(
            "memory_stable",
            "last-quarter peak private bytes <= 1.25 * first-quarter peak",
            {
                "first_quarter_peak_mb": rss.get("private_first_quarter_peak_mb"),
                "last_quarter_peak_mb": rss.get("private_last_quarter_peak_mb"),
                "peak_working_set_mb": rss["peak_working_set_mb"],
            },
            (rss.get("private_last_quarter_peak_mb") or 0)
            <= (rss.get("private_first_quarter_peak_mb") or 0) * 1.25,
        ),
        check(
            "no_duplicate_ingestion",
            "stub backend observed zero duplicate records",
            backend.duplicate_records,
            backend.duplicate_records == 0,
        ),
        check(
            "no_silent_loss",
            "produced == delivered + dropped + buffered",
            result["accounting"]["unaccounted_records"],
            result["accounting"]["unaccounted_records"] == 0,
        ),
        check(
            "all_records_delivered",
            "delivered == produced",
            {"produced": produced_total, "delivered": delivered},
            delivered == produced_total,
        ),
    ]
    return result


# --------------------------------------------------------------------------
# scenario runner
# --------------------------------------------------------------------------
def finish_scenario(result: dict, config: AgentConfig) -> dict:
    result["environment"] = environment()
    result["config"] = config_evidence(config)
    result["record_size"] = record_size_estimate()
    result["started_at"] = result.get("started_at") or utc_now()
    result["finished_at"] = utc_now()
    result.setdefault("limitations", [])
    return result


def record_size_estimate() -> dict:
    typical = make_process_record(0, TYPICAL_CMDLINE_BYTES).model_dump_json()
    maximum = make_process_record(0, MAX_CMDLINE_BYTES).model_dump_json()
    return {
        "typical_cmdline_bytes": TYPICAL_CMDLINE_BYTES,
        "typical_serialized_record_bytes": len(typical.encode("utf-8")),
        "maximum_cmdline_bytes": MAX_CMDLINE_BYTES,
        "maximum_serialized_record_bytes": len(maximum.encode("utf-8")),
    }


async def dispatch(args: argparse.Namespace) -> dict:
    data_root = Path(args.data_root)
    data_root.mkdir(parents=True, exist_ok=True)
    if args.scenario == "outage":
        return await scenario_outage(args.duration)
    if args.scenario == "saturation":
        return await scenario_saturation(args.mode)
    if args.scenario == "recovery":
        return await scenario_recovery()
    if args.scenario == "restart":
        return await scenario_restart()
    if args.scenario == "restart-writer":
        return await scenario_restart_writer()
    if args.scenario == "restart-verify":
        return await scenario_restart_verify()
    if args.scenario == "stability":
        return await scenario_stability(args.duration, args.rate)
    raise SystemExit(f"unknown scenario: {args.scenario}")


def scenario_main(args: argparse.Namespace) -> int:
    # Scenarios resolve their data directory from this variable so that a
    # nested child (restart writer/verify) inherits the parent's isolation.
    os.environ["P8_07_DATA_ROOT"] = str(Path(args.data_root).resolve())
    setup_logging(build_config(Path(args.data_root), "http://127.0.0.1:9"))
    started_at = utc_now()
    result = asyncio.run(dispatch(args))
    result["started_at"] = started_at
    if args.scenario not in {"restart-writer", "restart-verify"}:
        result = finish_scenario(
            result, build_config(Path(args.data_root), "http://127.0.0.1:9")
        )
    write_json(Path(args.output), result)
    print(json.dumps({"scenario": result.get("scenario", args.scenario), "output": args.output}))
    if args.scenario == "restart-writer":
        # Hard exit: no graceful shutdown, no forced metrics flush, no batcher
        # drain. The restart scenario then proves what actually survived.
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(0)
    return 0


# --------------------------------------------------------------------------
# orchestrator
# --------------------------------------------------------------------------
def git_branch() -> str:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=20,
        )
        return result.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def orchestrate(args: argparse.Namespace) -> int:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    sha = git_sha()
    run_dir = Path(args.output_dir) / "runs" / f"{stamp}-{sha[:7]}"
    counter = 1
    while run_dir.exists():
        counter += 1
        run_dir = Path(args.output_dir) / "runs" / f"{stamp}-{sha[:7]}-{counter}"
    raw_dir = run_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    config = build_config(run_dir / "config-probe", "http://127.0.0.1:9")
    plan = [
        ("scenario-a-outage-15s", ["--scenario", "outage", "--duration", "15"]),
        ("scenario-a-outage-30s", ["--scenario", "outage", "--duration", "30"]),
        ("scenario-a-outage-60s", ["--scenario", "outage", "--duration", "60"]),
        ("scenario-b-record-limit", ["--scenario", "saturation", "--mode", "records"]),
        ("scenario-b-byte-limit", ["--scenario", "saturation", "--mode", "bytes"]),
        ("scenario-c-recovery", ["--scenario", "recovery"]),
        ("scenario-d-restart", ["--scenario", "restart"]),
        ("scenario-e-stability", ["--scenario", "stability", "--duration", "180"]),
    ]

    manifest = {
        "evidence_schema_version": EVIDENCE_SCHEMA_VERSION,
        "started_at": utc_now(),
        "git": {"branch": git_branch(), "head": sha},
        "environment": environment(),
        "config": config_evidence(config),
        "record_size": record_size_estimate(),
        "harness": str(Path(__file__).resolve().relative_to(REPO_ROOT)),
        "scenarios": [name for name, _ in plan],
        "isolation": (
            "one subprocess per scenario; loopback-only stub backend; "
            "per-scenario data directory; no database access"
        ),
    }
    write_json(run_dir / "manifest.json", manifest)

    summary: dict[str, Any] = {
        "run_dir": str(run_dir.relative_to(REPO_ROOT)),
        "started_at": manifest["started_at"],
        "scenarios": {},
        "failures": [],
    }

    for name, extra in plan:
        output = run_dir / f"{name}.json"
        data_root = run_dir / "agent-data" / name
        data_root.mkdir(parents=True, exist_ok=True)
        command = [
            sys.executable,
            str(Path(__file__).resolve()),
            *extra,
            "--output",
            str(output),
            "--data-root",
            str(data_root),
        ]
        env = dict(os.environ)
        env["P8_07_DATA_ROOT"] = str(data_root)
        env["PYTHONUNBUFFERED"] = "1"
        log_path = raw_dir / f"{name}.log"
        started = time.monotonic()
        with open(log_path, "wb") as log_handle:
            completed = subprocess.run(
                command,
                cwd=str(REPO_ROOT),
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                env=env,
            )
        elapsed = time.monotonic() - started
        entry: dict[str, Any] = {
            "returncode": completed.returncode,
            "wall_seconds": round(elapsed, 3),
            "raw_log": str(log_path.relative_to(REPO_ROOT)),
            "evidence": str(output.relative_to(REPO_ROOT)) if output.exists() else None,
        }
        if completed.returncode != 0 or not output.exists():
            entry["error"] = f"scenario failed (exit {completed.returncode})"
            summary["failures"].append(name)
        else:
            payload = json.loads(output.read_text("utf-8"))
            entry["status"] = payload.get("status")
            entry["checks"] = payload.get("checks", [])
            entry["accounting"] = payload.get("accounting")
            entry["metrics"] = _summary_metrics(name, payload)
        summary["scenarios"][name] = entry

    summary["finished_at"] = utc_now()
    summary["all_checks_passed"] = all(
        item["passed"]
        for entry in summary["scenarios"].values()
        for item in entry.get("checks", [])
    ) and not summary["failures"]

    plateau = _outage_plateau(summary)
    summary["outage_plateau"] = plateau
    write_json(run_dir / "summary.json", summary)
    print(json.dumps(summary, indent=2))
    return 0 if not summary["failures"] else 1


def _summary_metrics(name: str, payload: dict) -> dict:
    measurements = payload.get("measurements", {})
    metrics: dict[str, Any] = {}
    if "rss" in measurements:
        metrics["rss"] = measurements["rss"]
    if "cpu" in measurements:
        metrics["cpu"] = measurements["cpu"]
    if name.startswith("scenario-a"):
        metrics["queue"] = measurements.get("queue")
    if name.startswith("scenario-b"):
        metrics["queue"] = measurements.get("queue")
        metrics["production"] = measurements.get("production")
    if name.startswith("scenario-c"):
        metrics["recovery"] = measurements.get("recovery")
        metrics["stub_backend"] = measurements.get("stub_backend")
    if name.startswith("scenario-d"):
        metrics["restart_counts"] = measurements.get("restart_counts")
        metrics["queue_persisted_records_after_restart"] = measurements.get(
            "queue_persisted_records_after_restart"
        )
    if name.startswith("scenario-e"):
        metrics["queue_at_end"] = measurements.get("queue_at_end")
        metrics["stub_backend"] = measurements.get("stub_backend")
        metrics["duration_seconds"] = payload.get("duration_seconds")
    return metrics


def _outage_plateau(summary: dict) -> dict:
    peaks = {}
    for name, entry in summary["scenarios"].items():
        if not name.startswith("scenario-a"):
            continue
        rss = entry.get("metrics", {}).get("rss") or {}
        if rss.get("max_mb") is not None:
            peaks[name] = rss["max_mb"]
    if len(peaks) < 2:
        return {}
    ordered = sorted(peaks.values())
    return {
        "peak_rss_mb_by_scenario": peaks,
        "longest_over_shortest": round(ordered[-1] / ordered[0], 3) if ordered[0] else None,
        "bounded": ordered[-1] <= ordered[0] * 1.25,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="P8-07 agent stress evidence")
    parser.add_argument("--all", action="store_true", help="run every scenario")
    parser.add_argument(
        "--scenario",
        choices=[
            "outage",
            "saturation",
            "recovery",
            "restart",
            "restart-writer",
            "restart-verify",
            "stability",
        ],
    )
    parser.add_argument("--mode", choices=["records", "bytes"], default="records")
    parser.add_argument("--duration", type=float, default=60.0)
    parser.add_argument("--rate", type=float, default=100.0)
    parser.add_argument("--output", help="scenario JSON path")
    parser.add_argument("--data-root", help="per-scenario data directory")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    args = parser.parse_args()

    if args.all:
        return orchestrate(args)
    if not args.scenario:
        parser.error("use --all or --scenario")
    if not args.output or not args.data_root:
        parser.error("--scenario requires --output and --data-root")
    return scenario_main(args)


if __name__ == "__main__":
    sys.exit(main())
