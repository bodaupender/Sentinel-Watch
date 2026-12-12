# DATABASE MIGRATION VERIFICATION (Phase 8, WS4)

**Date:** 2026-11-29 (verification executed 2026-11-28 and re-run 2026-11-29)
**Scope:** Alembic chain integrity, fresh-database upgrade, populated-database upgrade, data
normalisation, reversibility and foreign keys.
**Documentation-only phase:** no migration, source, test or configuration file was changed.

Status labels: **IMPLEMENTED**, **TESTED**, **RUNTIME VERIFIED**, **NOT TESTED**, **BLOCKED**,
**KNOWN LIMITATION**.

---

## 1. Migration chain

* Location: `backend/alembic/versions/`
* Chain inspected by reading `revision` / `down_revision` from every revision file; it is linear.
* **Current head: `a8e2d5c41f77`**
  (`20261128_1500_a8e2d5c41f77_normalize_agent_status_values.py`).
* The status migration's parent is `c1f4a7d92b30`; no revision declares `a8e2d5c41f77` as its
  parent, so there is exactly one head.
* Tooling: `backend/alembic.ini`, async engine configured through `SW_ALEMBIC_DB_URL` (the
  verification script sets a `sqlite+aiosqlite:///…` URL per temporary database).

## 2. Fresh-database verification — RUNTIME VERIFIED

Script: `scripts/verify_phase8_migrations.py` → `verify_fresh_sqlite()`.
Run during this documentation phase against a new temporary SQLite database:

```
exit=0
database: fresh-sqlite
tables: 20
missing_tables: []
metadata_diff: 0
dedup_unique_index: true
utc_timestamp_roundtrip: true
application_smoke: passed
alembic_revision: a8e2d5c41f77
```

Evidence file: `%TEMP%/p8docs_migration_verify.json`.

What this proves:

* the full chain upgrades an empty database without error;
* every table declared in ORM metadata exists after migration (missing = none);
* ORM metadata and migrated schema agree exactly (`compare_metadata` diff = 0);
* the telemetry dedup unique index exists;
* timezone-aware timestamps survive a write/read round trip;
* an ORM insert/query smoke test works on the migrated schema.

## 3. Populated-database verification — RUNTIME VERIFIED

Same script → `verify_populated_sqlite()`. A database is upgraded to `c1f4a7d92b30` (the
pre-normalisation revision), seeded with legacy data, then upgraded to the head.

```
database: populated-sqlite
rows_preserved: true
status_normalisation:
  agent-upper: online      (stored "ONLINE")
  agent-lower: online      (stored "online")
  agent-stale: stale
  agent-weird: offline     (unrecognised value)
dedup_key_preserved: true
duplicate_rejected_by_unique_index: true
utc_timestamp_preserved: true
foreign_key_violations: 0
downgrade_status: "ONLINE"
reupgrade_status: "online"
rows_after_roundtrip: 4
```

What this proves:

* the status migration rewrites both historical spellings and maps unknown values to `offline`;
* `stale` is preserved as a distinct canonical state;
* no rows are lost (`rows_preserved`; 4 rows after the full downgrade/re-upgrade round trip);
* downgrade restores the legacy uppercase representation and re-upgrade normalises it again;
* telemetry dedup keys and UTC timestamps survive the upgrade;
* no foreign-key violations are introduced.

**Scope of "populated":** the script seeds its own small fixture (four agents plus telemetry). It is
not a copy of a production database.

## 4. How to reproduce

```
cd <repository root>
python scripts/verify_phase8_migrations.py          # exit 0, JSON on stdout
```

The script creates every database under a `tempfile.mkdtemp(prefix="sw_phase8_migrations_")`
directory and runs Alembic with `cwd=backend/`. It never touches a configured application database.
Its own docstring states that PostgreSQL is reported separately
(`scripts/phase8_postgres_schema_check.py`).

## 5. PostgreSQL migration verification — NOT TESTED / BLOCKED

The same run reports:

```json
"postgresql": {
  "status": "NOT TESTED",
  "reason": "A local postgres.exe is listening on 127.0.0.1:5432 but no credential candidate
             connected and no psql client is installed. Set SW_PHASE8_POSTGRES_URL to an isolated
             test database to enable runtime PostgreSQL verification."
}
```

* No PostgreSQL database was created or migrated.
* No downgrade/re-upgrade, FK or index check was executed against PostgreSQL.
* Static schema compilation is not a migration verification.
* **BLOCKED** on an isolated PostgreSQL URL with a working role.

## 6. Missing evidence

1. **PostgreSQL runtime** (above).
2. **Production-shaped dataset.** The populated fixture has four agents; a database with tens of
   thousands of mixed-status rows was not available.
3. **Migration timing / lock impact.** No measurement of how long the status `UPDATE` takes on a
   large table, or of write locking during it.
4. **Concurrent writes during migration.** Not exercised; the migration is data-only but was not
   run while the backend was serving traffic.
5. **Original run output** from the earlier session run was not redirected to a file; this
   document uses the re-run whose output is persisted.

## 7. Note on a leftover temporary artifact

`%TEMP%/sw_phase8_migrations_85eoiry0/populated.db` from the earlier session run sits at revision
`c1f4a7d92b30` with an empty `agents` table. It is an intermediate working file from a script run,
not evidence of a failed migration: the verification script asserts its results during the run and
removes its work directory on success, and this leftover predates the current script invocation.
It should not be used as evidence in either direction.

## 8. Status summary

| Check | Status |
|---|---|
| Linear chain, single head `a8e2d5c41f77` | IMPLEMENTED / verified by inspection |
| Fresh SQLite upgrade, metadata diff 0 | RUNTIME VERIFIED |
| Populated SQLite upgrade + status normalisation | RUNTIME VERIFIED |
| Downgrade → re-upgrade | RUNTIME VERIFIED (SQLite) |
| Foreign keys, dedup index, UTC timestamps | RUNTIME VERIFIED (SQLite) |
| Large/production dataset, lock timing | NOT TESTED |
| PostgreSQL migration | **NOT TESTED — BLOCKED** |
