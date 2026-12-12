# INGESTION IDEMPOTENCY DESIGN

SentinelWatch Phase 7 — duplicate telemetry prevention.

Implementation: `backend/src/sentinelwatch_backend/telemetry_validation.py`, `backend/src/sentinelwatch_backend/api/v1/agent_communication.py`, migration `20261128_1200_c1f4a7d92b30_add_telemetry_dedup_keys.py`.

## 1. Existing identifiers reviewed

- The agent already numbers every record with a monotonically increasing `sequence` assigned by the batcher; retries and offline replay preserve those numbers.
- Event-log records already carry `record_id` (Windows event record number) per channel.
- Batches carry a starting `sequence`; no batch ID exists.
- Telemetry tables had no unique constraint, so a retry created duplicate rows (documented in Phase 6).

The solution therefore reuses existing stable data; it does not invent a new client-generated UUID.

## 2. Fingerprint

For each validated record:

```
dedup_key = SHA-256(JSON({
  "type": telemetry_type,
  "agent": agent_id,
  "identity": { <identity fields> }
}, sort_keys=True, separators=(",", ":")))
```

Identity fields:

| Type | Fields |
|---|---|
| process | `pid`, `name`, `create_time`, `collected_at`, `sequence` |
| service | `name`, `status`, `start_type`, `collected_at`, `sequence` |
| startup | `source`, `name`, `command`, `collected_at`, `sequence` |
| eventlog | `source`, `channel`, `record_id`, `event_id`, `event_timestamp`, `sequence` |

Design notes:

- **Scope:** `agent_id` is part of the hash *and* part of the database uniqueness. The same PID/record ID from another endpoint can never suppress this one. An agent belongs to exactly one organization, so this also isolates tenants.
- **Retry stability:** a retried batch carries identical sequence, collected_at and identity fields → identical hash → no second row.
- **Snapshot distinction:** `collected_at` separates two legitimate observations of the same process/service at different times.
- **Within-snapshot uniqueness:** `sequence` separates otherwise identical startup entries. Live verification found 128/426 startup entries collapsed by an earlier identity-only hash because startup inventories legitimately repeat `source`/`name`/empty `command`; adding the batcher sequence fixed it (426 accepted, 0 duplicates on the next snapshot).
- Free-form `cmdline` is deliberately excluded from process identity (it may be redacted differently); `pid + name + create_time + collected_at + sequence` is sufficient.

## 3. Persistence

- New nullable `dedup_key` column on `process_telemetry`, `service_telemetry`, `startup_inventory`, `event_log_entries`.
- Unique index per table: `(agent_id, dedup_key)`.
- Historical rows keep `dedup_key = NULL`; SQLite/PostgreSQL allow multiple NULLs, so migration is non-destructive and old data is preserved untouched.
- Model definitions use `Index(..., unique=True)` (not `UniqueConstraint`) so the ORM metadata matches the migration and future autogenerate does not try to re-create the constraint.

## 4. Request handling

1. Validate each record (`validate_record`).
2. Compute `dedup_key` and attach it to the record.
3. Batch lookup: one indexed `SELECT dedup_key ... WHERE agent_id = ? AND dedup_key IN (...)` classifies obvious duplicates.
4. For each remaining record:
   - `BEGIN NESTED` savepoint → insert → flush;
   - on `IntegrityError` (a concurrent request won the race) → roll back only this savepoint, count as duplicate, expunge the object;
   - on success → count accepted and collect its sequence for detection.
5. Detection runs only on the accepted sequences, queried with `IN (...)` to remain correct when duplicates/rejections leave gaps.
6. Counts returned: `received`, `accepted`, `duplicates`, `rejected`, `rejected_details`.

This makes the database the authority under concurrency while keeping the common case to a single lookup.

## 5. Scenarios

| Scenario | Result |
|---|---|
| First submission | stored, `accepted=1` |
| Same record again | `duplicates=1`, no new row |
| Same batch again | all duplicates, `accepted=0` |
| Timeout after commit, then retry | retry sees existing keys, no duplicate |
| Offline replay | sequences/collected_at preserved → deduplicated |
| Concurrent identical requests | unique index + savepoint → one accepted, rest duplicates |
| Partial batch (invalid rows) | valid rows accepted and deduplicated; invalid rows rejected and never stored |
| Agent restart | replay of the same buffered batch still deduplicates via the stored key |
| Two agents / two tenants | different `agent_id` in hash and index → no cross-suppression |

## 6. API compatibility

- New fields are additive and default to zero; the Windows agent's `accepted`/`rejected` handling is unchanged.
- A duplicate is never reported as newly accepted, so agent counters and `alerts_created` stay truthful.
- Response remains HTTP 200 for per-record rejection; only envelope violations (bad type, >1000 records, auth) use 4xx.

## 7. Migration

`backend/alembic/versions/20261128_1200_c1f4a7d92b30_add_telemetry_dedup_keys.py`

- Adds four nullable columns.
- Creates four unique indexes.
- No data rewrite, no constraint on historical rows (`NULL` keys).
- SQLite compatible (additive `ALTER TABLE` + `CREATE UNIQUE INDEX`).
- Verified by `scripts/verify_phase7_migration.py` against a populated copy; the user's development database was never touched.
- Fresh-database Alembic upgrade was not separately re-run in this phase; the isolated runtime database and test fixtures exercised the same schema. Marked as a verification gap.

## 8. Tests

`backend/tests/test_phase7_ingestion.py` covers same event twice, same batch twice, concurrent submissions (asyncio), same ID from different agents, partial batches, restart-style re-submission and persistence counts. `scripts/measure_phase7_ingestion.py` measured 4 concurrent identical 50-record batches: 50 accepted, 150 duplicates.

## 9. Limitations and residual risk

- Deduplication is per agent, by design; two agents reporting the same host event are stored separately.
- Historical rows (`dedup_key = NULL`) are never deduplicated against new submissions.
- A batch replayed *after an agent data-directory reset* gets new sequences and is stored again; the agent's identity reset is treated as a new endpoint identity.
- No TTL/retention policy for dedup keys beyond the telemetry retention policy; keys live with their rows.
- `sequence` is process-local and restarts at 1, but `collected_at` plus identity still separates post-restart snapshots.
