# POSTGRESQL COMPATIBILITY REPORT (Phase 8, WS4)

**Date:** 2026-11-29 (verification work executed 2026-11-28)
**Scope:** database portability of the SentinelWatch backend, with emphasis on PostgreSQL.
**Documentation-only phase:** no source, test, migration or configuration file was changed.

Status labels: **IMPLEMENTED**, **TESTED**, **RUNTIME VERIFIED**, **NOT TESTED**, **BLOCKED**,
**KNOWN LIMITATION**.

---

## 1. Verdict

**PostgreSQL runtime compatibility is NOT TESTED.** No claim of PostgreSQL compatibility is made in
this document or anywhere in Phase 8.

- **SQLite:** fresh and populated migration paths are **RUNTIME VERIFIED** against temporary
  databases (§2), and metadata consistency is checked (`metadata_diff = 0`).
- **PostgreSQL:** schema *compilation* only; **no server connection, no migration run, no query
  execution**. **BLOCKED** by unavailable credentials.

## 2. SQLite results (runtime verified)

Executed during this documentation phase:

```
python scripts/verify_phase8_migrations.py
exit=0
```

Output (persisted at `%TEMP%/p8docs_migration_verify.json`):

| Check | Fresh SQLite | Populated SQLite |
|---|---|---|
| Tables after upgrade | 20 | — |
| Missing tables | `[]` | — |
| ORM/metadata diff | 0 | — |
| Alembic revision | `a8e2d5c41f77` | `a8e2d5c41f77` |
| Dedup unique index | true | preserved |
| UTC timestamp round trip | true | preserved |
| Duplicate rejected by unique index | — | true |
| Status normalisation | — | upper/lower → `online`, stale → `stale`, unknown → `offline` |
| Rows preserved | — | true (4 after downgrade/re-upgrade) |
| Foreign-key violations | — | 0 |
| Downgrade → re-upgrade | — | `ONLINE` → `online` |
| Application smoke (insert via ORM) | passed | — |

Full detail in `DATABASE_MIGRATION_VERIFICATION.md`.

**Important scope note:** SQLite passing does not establish PostgreSQL behaviour. SQLite is
permissive about column types and does not enforce the same DDL semantics as PostgreSQL, so these
results verify migration ordering, data rewriting, indexes and ORM agreement — not portability.

## 3. What was checked for PostgreSQL — static only

Script: `scripts/phase8_postgres_schema_check.py`. It compiles the SQLAlchemy metadata with the
PostgreSQL dialect; it does not connect.

An earlier run in this session (2026-11-28) reported: 19 tables in the agent-relevant metadata
compilation, 22 JSON/JSONB columns, 57 `TIMESTAMP WITH TIME ZONE` columns, and no SQLite-only
syntax. That console output was **not persisted to a file**, and the check was **not re-run** during
this documentation phase. It is therefore recorded as a session observation, not as evidence-grade
artifact. Its only architectural conclusion — JSONB is available for JSON payload columns and
timezone-aware timestamps are used throughout — is also visible in the models.

## 4. Runtime PostgreSQL attempt — NOT TESTED / BLOCKED

`scripts/verify_phase8_migrations.py` and `scripts/phase8_postgres_probe.py` report:

```json
"postgresql": {
  "status": "NOT TESTED",
  "reason": "A local postgres.exe is listening on 127.0.0.1:5432 but no credential candidate
             connected and no psql client is installed. Set SW_PHASE8_POSTGRES_URL to an isolated
             test database to enable runtime PostgreSQL verification."
}
```

Observed facts:

* A `postgres.exe` process is listening on `127.0.0.1:5432`.
* Every candidate credential tried by the probe failed (`InvalidPasswordError`).
* `SW_PHASE8_POSTGRES_URL` is unset, and no `psql` client is installed.
* No database was created, migrated, altered or dropped; no elevated privileges were used.

**BLOCKED:** runtime PostgreSQL verification requires an isolated test database URL with a working
role. It cannot be produced from the repository alone.

## 5. What PostgreSQL verification would have to cover (NOT TESTED)

1. Full Alembic chain (`base` → `a8e2d5c41f77`) on an empty PostgreSQL database.
2. `compare_metadata` after migration (expect no diff).
3. The agent-status data migration on populated rows, including the downgrade/re-upgrade round trip.
4. JSONB storage/round trip for telemetry payloads and alert evidence.
5. `TIMESTAMP WITH TIME ZONE` round trip preserving UTC offsets.
6. Unique dedup index behaviour (duplicate telemetry rejected, not silently stored).
7. Foreign-key enforcement and cascade behaviour.
8. Enum/`String` column semantics for agent status.
9. Query plans/behaviour for the list endpoints' filters and ordering (`nulls_last`, etc.).
10. Connection pooling behaviour under the backend's async engine (`asyncpg`/`aiosqlite` parity).

None of these has been executed against PostgreSQL.

## 6. Limitations — KNOWN LIMITATION

* No PostgreSQL server credentials; the listening service is not usable.
* Compile-time dialect checks cannot catch runtime DDL differences, locking, index-name length or
  privilege issues.
* The backend test suite is SQLite-only; there is no CI job or fixture that provisions PostgreSQL.
* SQLite's `metadata_diff = 0` is a strong internal-consistency check but is database-specific.

## 7. Status summary

| Area | Status |
|---|---|
| SQLite fresh migration, metadata agreement, UTC/dedup checks | RUNTIME VERIFIED |
| SQLite populated migration + reversible status migration | RUNTIME VERIFIED |
| PostgreSQL schema compilation | TESTED (static, prior session observation, no artifact) |
| PostgreSQL migration execution | **NOT TESTED** |
| PostgreSQL query/JSONB/timestamptz behaviour | **NOT TESTED** |
| PostgreSQL compatibility claim | **Not made** |
