# WP-08 — HTTP telemetry compression and transport integrity

**Defect:** SW-008 — `batching.compress: true` is inert (LOW, CONFIRMED)
**Repository:** `main` @ `e3cce92d24a7aa4550ffd175d6da959f349b3816` (unchanged; nothing committed)
**Date:** 2026-12-01
**Outcome:** SW-008 closed as **FIXED AND VERIFIED — truthful configuration
(Option A)**. Genuine wire compression is **not implemented** and was not
implemented; the configuration no longer claims it.

---

## 1. What was investigated

| Area | Finding |
|---|---|
| Agent config schema | `BatchingConfig.compress: bool = True`, `compression_level: int = 3` (validated 1–22). `BatcherConfig` carried the same two unused fields |
| Config validation | `compression_level` range only; `compress` was never validated or used |
| Configuration examples | `agent/config/agent.yaml.example` and `config/agent.yaml.example` both shipped `"compress": true` |
| HTTPClient | `send_telemetry_batch(batch, compress=True)` ignored `compress`; body was always `json.dumps(...).encode("utf-8")`; payload hard-coded `"compressed": false` |
| Telemetry serialisation | Serialised exactly once (compact separators) and passed as `raw_body`; no JSON re-encoding |
| Batch limits | Agent `max_size` default 100 (1–5000); backend `MAX_BATCH_RECORDS = 1000` |
| Headers | `Content-Type: application/json` always; `Content-Encoding` set to `zstd` **only** for non-`raw_body` bodies — i.e. never for telemetry, but a latent false header for any future `data=` caller |
| Backend decompression | **None.** The route binds a JSON model before any decompression; the `if request.compressed:` branch would call `dctx.decompress()` on a `List[Dict]`. `zstandard` is not installed in `backend/.venv` and is not a backend dependency |
| Retry / idempotency | Backoff + jitter, circuit breaker, 400 not retried, 500 retried; backend deduplicates by record identity |
| Compression dependencies | `zstandard>=0.22.0` is an agent dependency (0.25.0 installed); absent from the backend |

Rejected `Content-Encoding: zstd` is observable: the backend answers **400
"There was an error parsing the body"** (`backend-ingest.json`), i.e. it neither
honours nor silently misreads an encoding it does not implement.

---

## 2. Scope decision (approved)

Genuine compression required backend product code (request decompression
middleware) **and** a new backend dependency. WP-08 reserved backend changes for
explicit approval, so the choice was escalated before any code was written.

**User decision (2026-12-01): Option A — agent-only truthful configuration.**
No backend product code, no new dependency.

---

## 3. Changes made

### Product code (agent only)

| File | Change |
|---|---|
| `agent/src/sentinelwatch_agent/config.py` | `BatchingConfig.compress` default `False`; `compression_level` documented as reserved; new `model_validator` **rejects** `compress: true` with an actionable message (names the missing backend decompression and `COMPRESSION_DESIGN.md`) |
| `agent/src/sentinelwatch_agent/transport/http_client.py` | `send_telemetry_batch()` signature is now `(batch)` — the ignored `compress` argument removed; docstring states the JSON-only contract; `_request_with_retry()` only sets `Content-Encoding` when a caller explicitly passes `content_encoding` (removes the latent `zstd` default) |
| `agent/src/sentinelwatch_agent/main.py` | Flush path calls `send_telemetry_batch(batch)` |
| `agent/src/sentinelwatch_agent/transport/batching.py` | Dead `compress` / `compression_level` fields removed from `BatcherConfig` and its factory |
| `agent/config/agent.yaml.example`, `config/agent.yaml.example` | `"compress": false`, `compression_level` removed, explanatory comment |

### Documentation

`docs/deployment/CONFIGURATION.md`, `AGENT_BUFFERING_AND_BACKPRESSURE.md`,
`docs/data-flow.md`, `docs/architecture/SYSTEM_ARCHITECTURE.md` — compression
claims replaced with the real behaviour (JSON, no `Content-Encoding`), plus the
new WP-08 documents.

### Not changed

Telemetry schema, payload keys/order, `compressed: false`, authentication, TLS
context, retry/backoff/jitter, circuit breaker, timeouts, batch limits, backend
product code, backend dependencies. No git reset/clean/checkout/restore; nothing
committed, pushed or deployed.

---

## 4. Tests

### New tests

| File | Tests | Covers |
|---|---|---|
| `agent/tests/test_wp08_compression.py` | 19 | config rejection/default, wire bytes are plain JSON, correct headers, no bogus encoding, empty/small/large payloads, 400 vs 500 retry, retry replays identical bytes, idempotent repeats, payload key order/format, no path accepts precompressed bytes |
| `backend/tests/test_wp08_agent_wire_compat.py` | 4 | replays the **captured agent bytes** through the real endpoint: 3 accepted; identical replay → 3 duplicates; 1 000-record batch accepted; `Content-Encoding: zstd` body refused (400) |

### Wire-level evidence (not a mock of the assertion)

`scripts/wp08_capture_wire.py` drives the real `HTTPClient` with an in-process
session stub and writes the actual request body and headers:

* `wire/telemetry-request.bin` — 2 233 B, 3 process records, starts with `{`
* `wire/telemetry-large-request.bin` — 713 013 B, 1 000 records
* `wire/telemetry-request.meta.json` — `Content-Type: application/json`,
  `content_encoding_present: false`, sha256 of both bodies
* The backend test posts those exact bytes (only the placeholder token is
  replaced) and records the response in `backend-ingest.json`.

### Results (actual)

| Gate | Command | Result |
|---|---|---|
| WP-08 agent tests | `pytest agent/tests/test_wp08_compression.py -q` | **19 passed** |
| Full agent suite | `pytest agent/tests -q` | **212 passed** (exit 0) |
| Backend ingestion + wire | `pytest backend/tests/test_phase7_ingestion.py backend/tests/test_wp08_agent_wire_compat.py -q` | **31 passed** (exit 0) |
| Full backend suite | `pytest tests -q` from `backend/` | **452 passed, 2 xfailed** (exit 0, 3 m 54 s) — `logs/backend-full-suite-backend-cwd.log` |
| Full backend suite (repo-root cwd, for reference) | `pytest backend/tests -q` from the repository root | 451 passed, 2 xfailed, **1 failed** — `test_migrations_pending_reports_head_state`, a cwd artifact (alembic looks for `alembic.ini` relative to the cwd); the same test **passes** when run from `backend/`. Unrelated to WP-08, no backend code changed — `logs/backend-full-suite.log` |
| Frontend tests / tsc / build | not run | **not required** — no frontend file changed |

Logs: `docs/phase8/wp-08-compression/logs/`.

---

## 5. Measurements (actual, not projected)

From `docs/phase8/wp-08-compression/measurements.json` (Windows 11, CPython
3.12.10, zstandard 0.25.0). zstd figures are **reference only** — that
compression is not shipped.

| Metric | 3 records | 1 000 records |
|---|---|---|
| JSON body (shipped) | 2 233 B | 713 013 B |
| zstd level 3 reference | 612 B (72.59 % smaller) | 39 393 B (94.48 % smaller) |
| Compression median | 0.015 ms | 1.21 ms |
| Decompression median | 0.006 ms | 0.338 ms |
| Peak traced memory (compress) | 2.3 KiB | 699.1 KiB |
| Transport call through in-process stub | 0.695 ms | 33.778 ms |
| Backend ingest (ASGI + SQLite + rules) | 399.6 ms | 14 237 ms |

Shipped-path overhead: **zero** — the change removes a branch and a parameter and
adds no compression work or copies. The reference numbers exist to size a future
implementation; they are not claimed as a delivered improvement.

---

## 6. Acceptance criteria

| Criterion | Result |
|---|---|
| Configuration accurately controls compression | **PASS** — `false` (default) sends JSON; `true` fails validation with actionable text |
| Enabled mode sends genuinely compressed bytes | **NOT IMPLEMENTED** — deliberately out of scope (approved Option A) |
| Headers correctly identify the encoding | **PASS** — no encoding claimed, none applied; explicit encodings still forwarded |
| Backend correctly processes the compressed payload | **NOT APPLICABLE** — agent emits no compressed payload; backend refuses undecodable bodies (400), recorded |
| Disabled mode remains compatible | **PASS** — identical bytes/headers; backend accepted the captured body and recognised its replay as duplicates |
| Retry and idempotency remain correct | **PASS** — 400 no retry, 500 retried, retries replay identical bytes, duplicate replay deduplicated |
| Performance measurements documented | **PASS** — §5 and `measurements.json` |
| All relevant regression tests pass | **PASS** — 212 agent tests, 31 backend ingestion/wire tests |
| Existing repository changes preserved | **PASS** — §8 |

---

## 7. Limitations and residual findings

1. **No compression exists, so tests 3, 5 (compressed variant) and 8 (agent
   side) are NOT APPLICABLE**, not passed. The matrix states this explicitly.
2. **WP-08-F1 (backend default):** `backend/src/sentinelwatch_backend/config.py`
   and `backend/config/backend.yaml[.example]` still advertise
   `batching.compress: true` in the agent-config payload. No runtime effect —
   `_apply_server_config()` merges only `collection_intervals` — but it is a
   misleading distributed default. Needs a backend config change (approval).
3. **WP-08-F2 (dead backend branch):** `agent_communication.py:746-760`
   decompresses `batch` after JSON parsing, so it is unreachable for real
   requests and would raise on a list.
4. **WP-08-F3:** `zstandard` remains agent-only; the backend cannot decompress
   anything today. A future genuine-compression package needs the middleware and
   the dependency (design in `COMPRESSION_DESIGN.md` §7).
5. **Breaking change, deliberate:** an agent configured with
   `batching.compress: true` now fails at startup with a message telling the
   operator to set it to `false`. This is the point of WP-08; it is documented in
   both examples and in `docs/deployment/CONFIGURATION.md`.
6. **Full backend suite cwd sensitivity:** run from the repository root it
   reports 451 passed / 1 failed (`test_migrations_pending_reports_head_state`,
   because `migrations_pending()` resolves `alembic.ini` relative to the cwd).
   Run from `backend/`, where the suite is normally executed, all 452 tests
   pass. No backend file was modified by WP-08, so this is a harness detail, not
   a regression; it is recorded rather than hidden.

---

## 8. Repository preservation

| Point | State |
|---|---|
| Branch / HEAD | `main` @ `e3cce92d24a7aa4550ffd175d6da959f349b3816` (unchanged) |
| Git status before WP-08 | 179 entries — 73 modified, 105 untracked, 1 deleted |
| Git status after WP-08 | 186 entries — 76 modified, 109 untracked, 1 deleted |
| WP-08 new untracked files | `agent/tests/test_wp08_compression.py`, `backend/tests/test_wp08_agent_wire_compat.py`, `scripts/wp08_capture_wire.py`, `WP_08_REMEDIATION_REPORT.md` |
| WP-08 new evidence | `docs/phase8/wp-08-compression/` (inside the already-untracked `docs/phase8/`) |
| Destructive git commands | none |
| Commits / pushes / deployments / submissions | none |
| WP-01 … WP-07 work | preserved; no earlier evidence file was overwritten |

---

## 9. Deliverables

* `WP_08_REMEDIATION_REPORT.md` (this file)
* `docs/phase8/wp-08-compression/COMPRESSION_DESIGN.md`
* `docs/phase8/wp-08-compression/COMPRESSION_TEST_MATRIX.md`
* `docs/phase8/wp-08-compression/measurements.json`
* `docs/phase8/wp-08-compression/backend-ingest.json`
* `docs/phase8/wp-08-compression/wire/` (request bodies + headers + hashes)
* `docs/phase8/wp-08-compression/logs/` (pytest and capture output)
* Updated configuration documentation and the master defect register

---

## 10. Stop

WP-08 is complete under the approved Option A. Per the authorization, work stops
here. WP-09 (CSP/observability), WP-10 (final documentation), SW-002, SW-203,
SW-215 and PostgreSQL compatibility were **not** touched, and the backend
residuals in §7 were **not** fixed.
