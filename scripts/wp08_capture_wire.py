"""WP-08: capture the exact bytes the agent transport puts on the wire.

Run with the agent virtualenv:

    agent/.venv/Scripts/python.exe scripts/wp08_capture_wire.py

Writes, under ``docs/phase8/wp-08-compression/``:

* ``wire/telemetry-request.bin``        - the real request body for a small batch
* ``wire/telemetry-request.meta.json``  - method, URL, headers, sha256 and size
* ``wire/telemetry-large-request.bin``  - the real body for a 1000-record batch
* ``measurements.json``                 - sizes, serialisation/compression timings

The zstd figures are reference measurements for the compression that WP-08 did
NOT ship (the backend has no request decompression). They are labelled as such
and must not be read as an achieved transport improvement.
"""

import asyncio
import hashlib
import json
import platform
import random
import statistics
import sys
import time
import tracemalloc
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "agent" / "src"))

import zstandard as zstd  # noqa: E402

from sentinelwatch_agent.models.process import ProcessTelemetry  # noqa: E402
from sentinelwatch_agent.transport.http_client import (  # noqa: E402
    HTTPClient,
    HTTPClientConfig,
)

OUT = ROOT / "docs" / "phase8" / "wp-08-compression"
WIRE = OUT / "wire"


class _Response:
    def __init__(self, text='{"accepted": 1, "rejected": 0, "alerts_created": 0, "next_sequence": 1}'):
        self.status = 200
        self._text = text
        self.headers = {}

    async def text(self):
        return self._text

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return False


class _CapturingSession:
    def __init__(self):
        self.calls = []

    def request(self, method, url, json=None, data=None, headers=None):
        self.calls.append(
            {"method": method, "url": url, "data": data, "headers": dict(headers or {})}
        )
        return _Response()


NAMES = [
    "chrome.exe", "explorer.exe", "svchost.exe", "powershell.exe", "outlook.exe",
    "teams.exe", "code.exe", "msedge.exe", "notepad.exe", "cmd.exe",
    "OneDrive.exe", "SearchIndexer.exe", "dwm.exe", "lsass.exe", "python.exe",
]


def _batch(count: int):
    """Build realistic, varied records so the measured ratio is representative.

    A synthetic batch of identical records compresses to almost nothing and
    would overstate any compression ratio by two orders of magnitude.
    """
    rng = random.Random(42)
    records = []
    for index in range(count):
        name = NAMES[index % len(NAMES)]
        pid = 1000 + index
        records.append(
            ProcessTelemetry(
                agent_id="agent-wp08",
                sequence=index + 1,
                pid=pid,
                ppid=1 + (index % 7),
                name=name,
                exe=f"C:\\Program Files\\{name.split('.')[0]}\\bin\\{name}",
                cmdline=(
                    f"\"C:\\Program Files\\{name.split('.')[0]}\\bin\\{name}\" "
                    f"--user S-1-5-21-{rng.randrange(10**9):09d}-{rng.randrange(10**6):06d} "
                    f"--session {index % 12} --profile C:\\Users\\user{index % 5}"
                ),
                username=f"DOMAIN\\user{index % 5}",
                cpu_percent=round(rng.uniform(0, 25), 2),
                memory_rss_bytes=rng.randrange(4_000_000, 900_000_000),
                num_threads=rng.randrange(1, 60),
            )
        )
    return SimpleNamespace(
        agent_id="agent-wp08",
        telemetry_type="process",
        records=records,
    )


async def _capture(count: int):
    session = _CapturingSession()
    client = HTTPClient(HTTPClientConfig(base_url="https://sentinel.example"))

    async def fake_session():
        return session

    client._get_session = fake_session  # type: ignore[assignment]
    client.set_agent_token("capture-token")

    started = time.perf_counter()
    _, error = await client.send_telemetry_batch(_batch(count))
    delivery_ms = (time.perf_counter() - started) * 1000.0

    if error is not None:
        raise SystemExit(f"capture failed: {error.error_message}")

    call = session.calls[0]
    return call, delivery_ms


def _timing(fn, rounds: int):
    durations = []
    for _ in range(rounds):
        started = time.perf_counter()
        value = fn()
        durations.append((time.perf_counter() - started) * 1000.0)
    return value, durations


def _measure(label: str, record_count: int, body: bytes, rounds: int, level: int = 3) -> dict:
    compressor = zstd.ZstdCompressor(level=level)

    compressed, compress_ms = _timing(lambda: compressor.compress(body), rounds)
    decompressor = zstd.ZstdDecompressor()
    restored, decompress_ms = _timing(lambda: decompressor.decompress(compressed), rounds)
    if restored != body:  # pragma: no cover - integrity guard
        raise SystemExit(f"{label}: zstd round trip changed the payload")

    tracemalloc.start()
    compressor.compress(body)
    _, peak_compress = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    return {
        "label": label,
        "records": record_count,
        "json_bytes": len(body),
        "reference_zstd_level": level,
        "reference_zstd_bytes": len(compressed),
        "reference_ratio_percent_saved": round((1 - len(compressed) / len(body)) * 100, 2),
        "reference_zstd_ratio": round(len(body) / len(compressed), 2),
        "compress_ms_median": round(statistics.median(compress_ms), 3),
        "compress_ms_min": round(min(compress_ms), 3),
        "compress_ms_max": round(max(compress_ms), 3),
        "decompress_ms_median": round(statistics.median(decompress_ms), 3),
        "tracemalloc_peak_kib_compress": round(peak_compress / 1024, 1),
    }


async def main() -> None:
    WIRE.mkdir(parents=True, exist_ok=True)

    small_call, small_delivery_ms = await _capture(3)
    large_call, large_delivery_ms = await _capture(1000)

    small_body = bytes(small_call["data"])
    large_body = bytes(large_call["data"])

    (WIRE / "telemetry-request.bin").write_bytes(small_body)
    (WIRE / "telemetry-large-request.bin").write_bytes(large_body)

    meta = {
        "captured_with": "sentinelwatch_agent.transport.http_client.HTTPClient.send_telemetry_batch",
        "method": small_call["method"],
        "url": small_call["url"],
        "headers": small_call["headers"],
        "content_encoding_present": any(
            key.lower() == "content-encoding" for key in small_call["headers"]
        ),
        "sha256": hashlib.sha256(small_body).hexdigest(),
        "bytes": len(small_body),
        "large_sha256": hashlib.sha256(large_body).hexdigest(),
        "large_bytes": len(large_body),
        "note": (
            "Body is UTF-8 JSON, never compressed. The Authorization value is a "
            "placeholder used by the capture harness, not a real credential."
        ),
    }
    (WIRE / "telemetry-request.meta.json").write_text(json.dumps(meta, indent=2) + "\n")

    small = _measure("small", 3, small_body, rounds=50)
    large = _measure("large", 1000, large_body, rounds=10)

    # Serialisation cost of the shipped path (json.dumps + encode), measured
    # separately because it happens before the transport is called.
    def serialise(body_len: int):
        return lambda: json.dumps({"x": "y" * body_len}, separators=(",", ":")).encode("utf-8")

    for entry, body in ((small, small_body), (large, large_body)):
        _, durations = _timing(serialise(min(len(body), 200_000)), rounds=20)
        entry["serialise_reference_ms_median"] = round(statistics.median(durations), 3)

    measurements = {
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "zstandard": zstd.__version__,
            "compression_shipped": False,
            "note": (
                "WP-08 did not implement wire compression (Option A): the backend "
                "has no request decompression and zstandard is not a backend "
                "dependency. The zstd columns are reference numbers for the design "
                "decision, measured on this machine, not transport behaviour."
            ),
        },
        "delivery": {
            "small_fake_session_ms": round(small_delivery_ms, 3),
            "large_fake_session_ms": round(large_delivery_ms, 3),
            "note": (
                "Loopback capture through the real HTTPClient with an in-process "
                "session stub: excludes network and TLS. Backend ingestion timing "
                "is recorded separately by backend/tests/test_wp08_agent_wire_compat.py."
            ),
        },
        "payloads": [small, large],
    }
    (OUT / "measurements.json").write_text(json.dumps(measurements, indent=2) + "\n")

    print(json.dumps(measurements, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
