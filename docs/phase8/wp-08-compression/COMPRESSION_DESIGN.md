# WP-08 — HTTP telemetry compression and transport integrity

**Status:** implemented (Option A — truthful configuration), verified
**Repository:** `main` @ `e3cce92d24a7aa4550ffd175d6da959f349b3816`
**Defect:** SW-008 — `batching.compress: true` is inert
**Date:** 2026-12-01

---

## 1. Summary

The agent configuration advertised `batching.compress: true` (and a
`compression_level`) while the HTTP transport always sent **uncompressed UTF-8
JSON** with no `Content-Encoding` and `"compressed": false` in the payload. The
flag had no effect anywhere in the send path.

Investigation showed that genuine wire compression is **not supported by the
current architecture**: the backend has no request-body decompression, its only
"compressed" code path cannot be reached by a real request, and `zstandard` is
not a backend dependency. Making compression real therefore required backend
product code plus a new dependency, which the WP-08 authorization reserved for a
separate approval.

**Approved decision (user, 2026-12-01): Option A — agent-only truthful
configuration.** No backend product code and no new dependency were added.
Instead the agent no longer advertises a capability it does not have:

* `batching.compress` defaults to **false** and `compress: true` is **rejected at
  load time** with an actionable error.
* `HTTPClient.send_telemetry_batch()` no longer accepts the ignored `compress`
  argument.
* `_request_with_retry()` no longer stamps `Content-Encoding: zstd` on any body
  unless a caller explicitly states that encoding (it never did).
* Every shipped configuration example and every document that described
  compression now states the actual behaviour.

The wire format is unchanged, so existing agents and backend consumers keep
working, and `compressed: false` remains the only value the agent emits.

---

## 2. Confirmed behaviour before the change

| Question | Answer | Evidence |
|---|---|---|
| Did `compress: true` compress anything? | No | `send_telemetry_batch(batch, compress=True)` never read the parameter; body was `json.dumps(...).encode("utf-8")` |
| Was `Content-Encoding` sent? | No | Header block only set `Content-Type` for `raw_body`; the payload always used `raw_body` |
| What did the payload say? | `"compressed": false` | Hard-coded in the payload dict |
| Did the backend accept compressed bodies? | No | Route binds `request: TelemetryBatchRequest` (`batch: List[Dict]`), so FastAPI JSON-parses the body before any decompression code runs; `dctx.decompress(batch)` would then be called on a list |
| Was `zstandard` available to the backend? | No | `import zstandard` → `ModuleNotFoundError` in `backend/.venv`; absent from `backend/pyproject.toml` |
| Did any other request claim an encoding it did not apply? | Yes | `_request_with_retry()` defaulted `Content-Encoding` to `"zstd"` for any `data=` body |

Measured confirmation that the backend cannot honour an encoded body
(`docs/phase8/wp-08-compression/backend-ingest.json`):

```json
"content_encoding_zstd": {
  "status": 400,
  "detail": { "detail": "There was an error parsing the body" }
}
```

The request reached routing and was rejected as unparsable JSON. Nothing in the
backend inspects `Content-Encoding`.

---

## 3. Decision and rationale

| Option | Outcome | Why not chosen |
|---|---|---|
| Genuine compression now | Agent zstd + `Content-Encoding: zstd`; backend decompression middleware; `zstandard` added to backend dependencies | Requires backend product code and a new backend dependency — outside the approved agent-only scope; needs explicit approval |
| **Option A — truthful configuration (chosen)** | No compression; configuration cannot claim it | Removes the false capability with the smallest safe change; keeps wire format, retry, auth, TLS and idempotency untouched |
| Defer | Record only | Leaves an operator-visible lie in the configuration |

`compress` and `compression_level` remain in the schema so existing configuration
files still parse, but `compress: true` now fails fast instead of being ignored.
This is a deliberate, documented breaking change for a key that never did
anything: silently accepting it is exactly the defect.

---

## 4. Implementation

| File | Change |
|---|---|
| `agent/src/sentinelwatch_agent/config.py` | `BatchingConfig.compress` default `False`; `compression_level` marked reserved; new `model_validator` rejects `compress: true` with a message naming the transport limitation and this document |
| `agent/src/sentinelwatch_agent/transport/http_client.py` | `send_telemetry_batch()` signature reduced to `(batch)` — the dead `compress` argument is gone; docstring states the JSON-only contract; `_request_with_retry()` only sets `Content-Encoding` when `content_encoding` is explicitly passed |
| `agent/src/sentinelwatch_agent/main.py` | Batch flush calls `send_telemetry_batch(batch)`; no longer forwards a configuration value the transport ignores |
| `agent/src/sentinelwatch_agent/transport/batching.py` | `BatcherConfig` no longer carries `compress` / `compression_level` — the batcher never compressed, so the fields implied a capability it did not have |
| `agent/config/agent.yaml.example`, `config/agent.yaml.example` | `"compress": true` → `"compress": false`; `compression_level` removed from the examples; comment explains why |
| `docs/deployment/CONFIGURATION.md`, `AGENT_BUFFERING_AND_BACKPRESSURE.md`, `docs/data-flow.md`, `docs/architecture/SYSTEM_ARCHITECTURE.md` | Compression claims replaced with the real behaviour |

Unchanged deliberately:

* payload schema and key order (`agent_id`, `telemetry_type`, `batch`,
  `compressed`, `sequence`), so backend consumers and dedup keys are unaffected;
* authentication, TLS context, retry/backoff, jitter, circuit breaker, timeouts;
* batch-size limits (`max_size` 100 default, backend `MAX_BATCH_RECORDS` 1000);
* `models/base.py` `compressed` field (still `False`, never set otherwise).

### Behaviour matrix after the change

| Configuration | Result |
|---|---|
| `batching.compress: false` (default) | Plain JSON body, `Content-Type: application/json`, no `Content-Encoding` |
| `batching.compress: true` | `AgentConfig` / `BatchingConfig` validation error at load: *"batching.compress=true is not supported … Set batching.compress to false or remove the key."* |
| key omitted | Same as `false` |
| `batching.compression_level` | Accepted (1–22) but unused; retained only so older files load |

### Wire contract (captured from the real transport)

```
POST https://sentinel.example/agent/v1/telemetry
Authorization: Bearer <agent token>
Content-Type: application/json
(no Content-Encoding)

{"agent_id":"agent-wp08","telemetry_type":"process","batch":[…],"compressed":false,"sequence":1}
```

Artifact: `wire/telemetry-request.bin` (2 233 bytes, 3 records),
`wire/telemetry-large-request.bin` (713 013 bytes, 1 000 records),
`wire/telemetry-request.meta.json` (headers, sha256, sizes,
`content_encoding_present: false`).

---

## 5. Performance measurements

Measured on this machine (Windows 11, CPython 3.12.10, zstandard 0.25.0) by
`scripts/wp08_capture_wire.py`; raw output in `measurements.json` and
`logs/capture.log`.

> These zstd figures are **reference measurements for the compression that was
> not shipped**. They exist to size a future implementation and must not be read
> as an achieved transport improvement.

| Metric | Small batch (3 records) | Large batch (1 000 records) |
|---|---|---|
| JSON body size (shipped) | 2 233 B | 713 013 B |
| Reference zstd level 3 size | 612 B | 39 393 B |
| Reference size reduction | 72.59 % | 94.48 % |
| Reference ratio | 3.65× | 18.10× |
| Compression time (median) | 0.015 ms | 1.21 ms |
| Decompression time (median) | 0.006 ms | 0.338 ms |
| Peak traced memory during compression | 2.3 KiB | 699.1 KiB |
| Transport call, in-process stub (median-ish single run) | 0.695 ms | 33.778 ms |
| JSON serialisation reference (median) | 0.012 ms | 0.618 ms |

Backend ingestion of the same bytes (in-process ASGI, SQLite, detection rules
included — not transport cost): 3 records in 399.6 ms (first request, includes
warm-up), 1 000 records in 14 237 ms.

CPU overhead of the shipped change: none — the change deletes a branch and a
parameter; no compression work exists on any path. Memory overhead: none; the
body is still serialised exactly once.

The large-batch ratio is inflated by repeated command-line structure in the
synthetic records; a real endpoint batch would land lower. It is reported as
measured, not as a projection.

---

## 6. Residual findings (outside the approved agent-only scope)

| ID | Finding | Impact | Required to close |
|---|---|---|---|
| **WP-08-F1** | `backend/src/sentinelwatch_backend/config.py` `AgentConfigConfig.batching` and `backend/config/backend.yaml[.example]` still default to `"compress": true` in the agent-config payload the backend distributes | None at runtime today: `_apply_server_config()` only merges `collection_intervals` and ignores `batching`, so no agent rejects the payload. It is still a misleading default in distributed configuration | A backend config change (one default + two YAML files); needs approval |
| **WP-08-F2** | The backend's `if request.compressed:` branch (`agent_communication.py:746-760`) is unreachable for real requests and would fail on a list (`dctx.decompress(list)`) if it were | Dead code; a future compressor cannot use it | Backend middleware + `zstandard` dependency, per §7 |
| **WP-08-F3** | `zstandard` is an agent-only dependency; the backend cannot decompress anything today | Blocks genuine compression | Add to `backend/pyproject.toml` |

These are recorded, not fixed: WP-08 was authorized as agent-only.

---

## 7. What genuine compression would require (future work package)

1. Backend: decompress `Content-Encoding: zstd` request bodies **before** model
   validation (middleware or a raw-body route), bounded by a maximum
   decompressed size to prevent zip bombs.
2. `zstandard` added to `backend/pyproject.toml` and installed in the backend
   virtualenv.
3. Agent: restore an explicit `compress` control wired to
   `ZstdCompressor(level=…).compress(body)`, set `Content-Encoding: zstd`, keep
   `Content-Type: application/json`, and set `"compressed": true` — or keep the
   JSON body and compress only the `batch` array, matched to whatever the
   backend implements.
4. Capability negotiation (config flag or backend-advertised capability) so an
   agent never sends an encoding an older backend cannot read.
5. The reference measurements above already show the CPU cost is negligible
   (≤1.3 ms for a 713 KB batch), so the remaining risk is compatibility, not
   performance.

---

## 8. Acceptance criteria

| Criterion | Result |
|---|---|
| Configuration accurately controls compression | **PASS (as truthful configuration)** — `true` is refused, `false` is the only working mode, and the docs say so |
| Enabled mode sends genuinely compressed bytes | **NOT IMPLEMENTED** — deliberately out of scope; see §7 |
| Headers correctly identify the encoding | **PASS** — no encoding is claimed because none is applied; an explicit encoding is still forwarded |
| Backend correctly processes the compressed payload | **NOT APPLICABLE** — no compressed payload is produced by the agent; the backend rejects encoded bodies it cannot parse (evidence recorded) |
| Disabled mode remains compatible | **PASS** — bytes and headers unchanged; backend ingest of the captured bytes: 3 accepted, replay reports 3 duplicates |
| Retry and idempotency remain correct | **PASS** — retries replay identical bytes and headers; backend deduplicates a replay |
| Performance measurements documented | **PASS** — §5, `measurements.json` |
| All relevant regression tests pass | **PASS** — agent 212 passed; backend ingestion/wire 31 passed; full backend 506 passed, 7 warnings |
| Existing repository changes preserved | **PASS** — see the WP-08 report for the git reconciliation |
