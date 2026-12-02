# WP-08 — Compression test matrix

**Scope:** the 14 tests required by the WP-08 authorization, against the shipped
Option A behaviour (truthful configuration; no wire compression).
**Date:** 2026-12-01 · **Repository:** `main` @ `e3cce92`

Status vocabulary: **PASS** (verified by an executed test or captured artifact),
**NOT APPLICABLE** (the behaviour the test describes cannot occur in this
design), **FAIL** (checked and broken).

| # | Required test | Status | Evidence |
|---|---|---|---|
| 1 | Compression enabled | **PASS (negative control)** — enabling is refused, not silently ignored | `agent/tests/test_wp08_compression.py::TestConfigurationValidation::test_compress_true_is_rejected_with_an_actionable_message`, `::TestWirePayload::test_compression_cannot_be_enabled_anywhere_in_the_send_path` |
| 2 | Compression disabled | **PASS** — default is uncompressed JSON | `::TestConfigurationValidation::test_default_is_uncompressed`, `::TestWirePayload::test_disabled_mode_sends_the_existing_json_format` |
| 3 | Actual compressed wire payload | **NOT APPLICABLE** — no compressed payload is produced; the captured wire body is plain JSON | `wire/telemetry-request.bin` (starts with `{`), `wire/telemetry-request.meta.json` (`content_encoding_present: false`), `::TestWirePayload::test_wire_body_is_plain_utf8_json_not_compressed_bytes` |
| 4 | Correct `Content-Encoding` header | **PASS** — absent when nothing is compressed; forwarded only when a caller states an encoding | `::TestHeaders::test_content_type_is_json_and_no_content_encoding_is_claimed`, `::test_request_without_compression_never_claims_zstd`, `::test_explicit_content_encoding_is_still_forwarded`; captured headers in `wire/telemetry-request.meta.json` |
| 5 | Backend receives and parses the payload | **PASS** — the captured bytes replay through the real endpoint | `backend/tests/test_wp08_agent_wire_compat.py::test_agent_wire_bytes_are_parsed_and_persisted` → 200, `accepted: 3`; `backend-ingest.json` |
| 6 | Empty and small payloads | **PASS** | `::TestPayloadSizes::test_empty_batch` (`batch: []`, `sequence: 0`), `::test_disabled_mode_sends_the_existing_json_format`; small capture = 3 records / 2 233 B |
| 7 | Large telemetry batches | **PASS** — 1 000 records (backend `MAX_BATCH_RECORDS`) | `::TestPayloadSizes::test_large_batch_stays_plain_json_and_under_the_backend_limit`; `wire/telemetry-large-request.bin` (713 013 B); `backend-ingest.json` `large_batch` → 1 000 accepted |
| 8 | Invalid compressed payload handling | **NOT APPLICABLE (agent) / DOCUMENTED (backend)** — the agent cannot emit a compressed body; a body mislabelled `Content-Encoding: zstd` is refused by the backend rather than misparsed | `::TestCompressedPayloadsAreRefusedLocally::test_no_api_path_accepts_precompressed_bytes`; `backend/tests/...::test_content_encoding_zstd_is_rejected_not_misparsed` → 400 |
| 9 | Unsupported encoding handling | **PASS** — no request claims an unsupported encoding; an encoded body is rejected | `::TestHeaders::test_request_without_compression_never_claims_zstd`; backend test above |
| 10 | HTTP 400 and 500 responses | **PASS** — 400 is not retried; 500 is retried to exhaustion then reported recoverable | `::TestRetryAndIdempotency::test_http_400_is_not_retried`, `::test_http_500_is_retried_then_reported` |
| 11 | Retry after temporary failure | **PASS** — 500 then 200 succeeds on the second attempt with identical bytes | `::test_temporary_failure_then_success_retries_the_identical_body` |
| 12 | Duplicate acknowledgement and ingestion idempotency | **PASS** — identical bytes replay → `accepted: 0`, `duplicates: 3` | `backend/tests/...::test_resending_the_identical_bytes_is_idempotent`; `backend-ingest.json` `duplicate_replay` |
| 13 | Configuration validation | **PASS** — default false, `true` rejected with an actionable message, level range still enforced, legacy files parse | `::TestConfigurationValidation` (4 tests) |
| 14 | Compatibility with existing uncompressed agents | **PASS** — payload keys/order unchanged; backend ingestion suite green on the same contract | `::TestPayloadCompatibility::test_document_keys_and_order_are_unchanged`, `::TestRetryAndIdempotency::test_repeated_send_produces_identical_idempotent_payloads`; `logs/backend-ingestion.log` (31 passed) |

## Logical-record equivalence

Only one mode exists after WP-08, so there are two things to compare rather than
two transport modes:

1. **Payload bytes** produced by the transport before and after the change are
   identical in shape, keys, order and values (`compressed: false` in both). The
   only behavioural difference is that a request can no longer be *told* to
   compress.
2. **Backend interpretation** of the captured bytes: 3 records sent → 3 received,
   3 accepted, 0 rejected; 1 000 records sent → 1 000 received, 1 000 accepted,
   0 rejected. The same bytes replayed are recognised as 3 duplicates, proving
   the ingestion identity is stable.

## Commands

```bash
# capture wire artifacts + measurements (agent venv)
agent/.venv/Scripts/python.exe scripts/wp08_capture_wire.py

# WP-08 agent tests
agent/.venv/Scripts/python.exe -m pytest agent/tests/test_wp08_compression.py -q

# full agent suite
agent/.venv/Scripts/python.exe -m pytest agent/tests -q

# backend wire + ingestion tests (run from the repository root)
backend/.venv/Scripts/python.exe -m pytest backend/tests/test_phase7_ingestion.py \
    backend/tests/test_wp08_agent_wire_compat.py -q

# full backend suite (run from backend/: alembic resolves alembic.ini from the cwd)
cd backend && ./.venv/Scripts/python.exe -m pytest tests -q
```

Logs: `logs/agent-wp08-tests.log`, `logs/agent-full-suite.log`,
`logs/backend-wire-tests.log`, `logs/backend-ingestion.log`,
`logs/backend-full-suite-backend-cwd.log` (452 passed, 2 xfailed),
`logs/backend-full-suite.log` (repo-root cwd run: 451 passed, 1 cwd-dependent
failure), `logs/capture.log`.
