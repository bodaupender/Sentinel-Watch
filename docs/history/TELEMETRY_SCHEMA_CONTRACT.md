# TELEMETRY SCHEMA CONTRACT

SentinelWatch Phase 7 — ingestion contract enforced before any ORM/database/detection work.

Source of truth: `backend/src/sentinelwatch_backend/telemetry_validation.py`.
Agent emitters: `agent/src/sentinelwatch_agent/models/{process,service,startup,eventlog}.py`.

## 1. Envelope

`POST /agent/v1/telemetry` (Bearer agent access token)

```json
{
  "agent_id": "<uuid>",
  "telemetry_type": "process|service|startup|eventlog",
  "batch": [ { ...record... } ],
  "compressed": false,
  "sequence": 1234
}
```

- `agent_id` must equal the authenticated token's agent (`403` otherwise).
- `telemetry_type` must be one of the four supported collectors (`400` otherwise).
- Maximum batch size is **1000 records** (`413` above it).
- Each record is capped at **512,000 bytes**, JSON nesting depth **12**, and **200 fields**. Strings are capped at **262,144 characters**.
- Unknown collector fields are preserved (`extra="allow"`) rather than rejected: signatures, config audits and scheduled-task metadata are needed by detection rules and are stored in JSON/extras.

Response:

```json
{
  "received": 2, "accepted": 1, "duplicates": 1, "rejected": 0,
  "alerts_created": 0, "next_sequence": 1004, "rejected_details": []
}
```

`rejected_details` contains `index`, `error` code and a safe `detail`. Rejected values are never echoed (command lines can contain credentials).

## 2. Per-type required fields

### Process (`process`)

| Field | Type / range |
|---|---|
| `pid` | integer, 0…4,194,304 (booleans rejected) |
| `ppid` | integer, 0…4,194,304 |
| `name` | non-empty string, ≤255 |
| `sequence` | integer ≥ 0 |
| `collected_at` | ISO 8601 (naive = UTC) |
| optional | `exe` ≤4096, `username` ≤255, `cmdline` ≤32768, `cpu_percent` 0…100, `memory_percent` 0…100, `num_threads` ≥0, `num_handles` ≥0, `parent_name`/`parent_exe`, `create_time`, `observed_at` |

### Service (`service`)

| Field | Type / range |
|---|---|
| `name` | non-empty ≤255 |
| `status` | non-empty ≤50 |
| `start_type` | non-empty ≤50 |
| `sequence` | integer ≥ 0 |
| optional | `pid` ≥0, `display_name`, `description` ≤1024, `binary_path` ≤4096, `account`, `collected_at` |

### Startup (`startup`)

| Field | Type / range |
|---|---|
| `source` | non-empty ≤50 |
| `name` | non-empty ≤255 |
| `sequence` | integer ≥ 0 |
| optional | `command` ≤4096, `user_context` ≤255, `enabled` boolean, `collected_at` |

### Event log (`eventlog`)

| Field | Type / range |
|---|---|
| `event_id` | integer 0…65,535 |
| `record_id` | integer ≥0 |
| `level` | non-empty ≤50 |
| `computer` | non-empty ≤255 |
| `sequence` | integer ≥ 0 |
| optional | `source`/`channel` ≤255, `message` ≤65,536, `raw_xml` ≤262,144, `event_timestamp`, `collected_at` |

`True`/`False` are rejected wherever an integer is required (Python treats booleans as ints).

## 3. Rejection strategy

Partial acceptance, matching the agent's batch/retry architecture:

- Valid records in a batch are persisted and evaluated.
- Each invalid record is counted in `rejected` and described in `rejected_details`.
- The request returns HTTP 200 with `accepted`/`rejected`/`duplicates` counts; a single malformed record cannot crash ingestion or reject the whole batch.
- Validation happens **before** ORM construction, database writes and detection evaluation.
- The agent treats an HTTP 200 as an acknowledgement of the batch; records the backend reports as `rejected` are counted in `records_rejected_validation` and are not retried forever. Records reported as `duplicates` are counted once as acknowledged, not as new ingestions (WP-05).

Codes: `invalid_record`, `invalid_field`, `invalid_timestamp`, `unsupported_telemetry_type`, `record_too_large`, `nested_too_deep`, `too_many_fields`, `unserializable_record`.

## 4. Security boundaries

- Oversized payload → HTTP 413 (batch) or per-record rejection.
- Deep/large nested JSON → rejected before persistence.
- Invalid Unicode / non-JSON values → rejected as `unserializable_record`.
- Extra fields are bounded to prevent unbounded blobs.
- Validation messages never include the offending value; logs record only the exception type.
- Detection rules only ever see validated, typed records.

## 5. Contract verification

- `backend/tests/test_phase7_ingestion.py` (26 tests): valid process, invalid PID, missing fields, wrong timestamps, unknown type, oversized batch/record, invalid nested data, mixed and partial batches, persistence, deduplication.
- Live runtime (2026-11-28): `pid: "abc"` → `rejected: 1`, detail `pid: Input should be a valid integer`; zero rows written. Bad `collected_at` → `invalid_timestamp`. Real agent batches: process 219/219, service 610/610, startup 426/426 accepted with 0 rejected.
- `backend/tests/test_phase7_ingestion.py` re-run for WP-05 (2026-12-01): 27 passed, including deduplication and partial/mixed batches.

## 6. Agent delivery counters (WP-05)

The agent's heartbeat reports how every generated record was accounted for. At quiescence:

```
records_generated == records_acknowledged + records_rejected_validation
                     + records_dropped + pending (queue_depth)
```

`records_acknowledged` counts unique records the backend confirmed as stored (`accepted +
duplicates`, so a retry whose acknowledgement was lost is not double counted and not lost).
`records_rejected_validation` is permanent backend refusal; `records_dropped` is local buffer
loss. `records_attempt_failed` is attempt-level and must not be added to the partition.
`events_rejected` is a deprecated aggregate kept for one release
(`attempt_failed + rejected_validation + dropped`). Full definitions, worked examples and limits:
`docs/phase8/wp-05-telemetry-accounting/COUNTER_SEMANTICS.md`.

## 7. Out of scope / not implemented

- No JSON Schema document is generated; the Pydantic models are the executable contract.
- Cross-field semantic rules (e.g. `ppid` must exist in the same snapshot) are not enforced.
- Event-log extraction fields remain free-form inside `extracted`.
- Payload size limits are per record/batch, not per agent per minute (rate limiting is separate).
