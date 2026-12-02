# TIMESTAMP AND TIMEZONE POLICY

SentinelWatch Phase 7 — last verified 2026-11-28 against commit `e3cce92` (working tree, uncommitted).

## 1. Policy

1. **Storage is UTC.** Every persisted timestamp represents UTC.
2. **Aware values internally.** Application code uses timezone-aware `datetime` objects in UTC. Naive values are only accepted at trust boundaries (legacy rows, older agents, API input) and are *labelled* UTC, never interpreted as server-local time.
3. **API output is ISO 8601 with an explicit offset.** The backend serialises `2026-11-28T07:16:27.236953Z` (or `+00:00`); it never emits a bare local-time string.
4. **Local time is presentation only.** The frontend converts to the browser's timezone for absolute display and computes relative time from the UTC instant.
5. **No silent historical shift.** Existing SQLite rows store UTC wall-clock values written by earlier phases (the process timezone is UTC+05:30). They are read as UTC without adding or subtracting five hours.
6. **Invalid or missing timestamps are shown as `—`**, never as "now" or as a fabricated date.

## 2. Backend

### `UTCDateTime` type decorator

`backend/src/sentinelwatch_backend/models/custom_types.py`

- Replaces `DateTime(timezone=True)` on all 57 model columns across 11 model files.
- On bind, converts aware values to UTC and drops the tzinfo for SQLite storage (SQLite has no timezone type), keeping the UTC wall clock.
- On result, attaches `timezone.utc` to naive values, so ORM objects are always aware.
- Aware non-UTC input is converted with `astimezone(timezone.utc)`.

The database column type stays `DATETIME`/`TIMESTAMP`; no destructive type change and no data rewrite was performed.

### Why not migrate historical rows?

Historical rows were written with `datetime.now(timezone.utc)` by the API/SQLAlchemy default, so their stored wall clock is already UTC. Converting them at migration time would shift them by the host offset (5h30m) and corrupt every relative time. The decorator instead makes the existing convention explicit.

### Serialisation

- Pydantic/FastAPI responses emit aware datetimes with `Z`/`+00:00` because ORM values are aware.
- Ingestion normalises inbound strings (`Z`, explicit offsets, naive) to aware UTC before ORM construction (`telemetry_validation._coerce_datetime`).
- Timestamps embedded inside alert evidence JSON are converted to ISO strings (`_record_to_telemetry_dict`), avoiding `TypeError` during JSON encoding and preserving the offset.

### Regression tests

- `backend/tests/test_phase7_ingestion.py` covers serialisation/deserialisation, explicit offsets, naive handling, invalid timestamps and UTC normalisation.
- `backend/tests/test_phase7_runtime_contract.py` covers the runtime contract that failed end-to-end.
- The full backend suite (410 tests) passes.

## 3. Agent

- Timestamps are generated with `datetime.now(timezone.utc)` and serialised as ISO 8601 (`Z` suffix).
- Precision is microseconds; sub-second ordering does not depend on the host timezone.
- The agent does not apply daylight-saving offsets: UTC has no DST, so a DST transition cannot move an event.
- Missing values remain missing rather than being filled with local time.
- The ingestion validator rejects unparseable timestamps with `invalid_timestamp` and does not persist the record.

## 4. Frontend

`frontend/src/lib/time.ts` (re-exported by `frontend/src/lib/utils.ts`):

- `parseApiTimestamp` accepts strings with `Z` or an explicit offset, and strings without one (treated as UTC — the backend convention), returning `null` for missing/invalid input.
- `formatRelativeTime` returns `—` for invalid values, "just now" for very recent values, and correct past/future wording.
- `formatDateTime` renders the browser-local absolute time; the dashboard additionally shows the raw ISO value in a `title` tooltip.
- Future timestamps are labelled as such instead of showing a negative "-3m ago" relative string.

Verified live: an alert created at `2026-11-28T07:16:27Z` displayed as `12:46 PM` in the browser's UTC+05:30 locale and `6m ago` at 12:52 local, while a fresh row did not appear five hours old.

## 5. Edge cases

| Input | Behaviour |
|---|---|
| `2026-11-28T07:00:00Z` | Parsed as UTC |
| `2026-11-28T07:00:00+00:00` | Parsed as UTC |
| `2026-11-28T12:30:00+05:30` | Converted to `07:00:00Z` |
| `2026-11-28T07:00:00` (no offset) | Treated as UTC, documented legacy convention |
| `not-a-date` | Ingestion rejects; UI shows `—` |
| Missing | UI shows `—`; agent omits the field |
| Future | UI labels it as future; no crash |

## 6. Known limitations

- SQLite cannot store offsets; correctness relies on the decorator always being used. Direct `sqlite3` reads return UTC wall-clock strings with no marker.
- PostgreSQL stores `TIMESTAMPTZ` when the model is ported; the decorator is a no-op for aware values and remains compatible.
- Historical rows whose writer was not UTC (none identified in this project) cannot be detected automatically.
- The Windows agent's host timezone is irrelevant to generation, but a misconfigured OS clock will still produce wrong instants; clock skew is not corrected.
