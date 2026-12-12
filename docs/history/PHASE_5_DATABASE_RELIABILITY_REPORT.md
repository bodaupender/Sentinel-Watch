# Phase 5 — Database and Operational Reliability

**Findings addressed:** SW-015 (retention configuration unused), SW-017 (SQLite JSONB schema drift and missing `api_keys` ORM registration)
**Date:** 2026-11-25
**Status:** Implemented, verified against SQLite; PostgreSQL **NOT TESTED**. Stopped for review.

---

## 1. Scope, environment and method

| Item | Value |
|---|---|
| Repository | `SentinelWatch` (workspace root), working tree only — nothing committed |
| Host | Windows (win32), Python 3.12 |
| SQLAlchemy | 2.1.9 |
| Alembic | 1.20.1 |
| Database used for tests | SQLite via `aiosqlite` (fresh temporary files; `:memory:` for unit tests) |
| PostgreSQL | **Not available** — see §5 |
| Production/dev database | `backend/data/sentinelwatch.db` — **not modified**, read-only copy used for every migration/recovery test |

Method:

1. Enumerated every ORM model in `backend/src/sentinelwatch_backend/models/` and every revision in `backend/alembic/versions/`.
2. Applied `alembic upgrade head` to an empty temporary SQLite file and introspected the result (`PRAGMA table_info`, `index_list`, `foreign_key_list`).
3. Diffed the migrated schema against `Base.metadata` with Alembic's own `compare_metadata` (the same comparison `alembic revision --autogenerate` uses).
4. Repeated the migration on a **copy** of the development database, comparing row counts per table, indexes, `PRAGMA integrity_check` and `PRAGMA foreign_key_check` before/after.
5. Implemented retention and exercised it through unit tests, the real CLI, and a real `uvicorn` startup.

The comparison harness and demo scripts lived in `backend/.phase5_tmp/` and were deleted after the runs; every command and result is reproduced below.

---

## 2. Findings summary

| ID | Finding | Status | Evidence |
|---|---|---|---|
| SW-015 | `RetentionConfig` was read from YAML and never used; no job ever deleted data | **Fixed** — scheduled cleanup job, CLI command, per-type policy, batching, dry run | §6, §10 |
| SW-017 | Migrated SQLite schema declared JSON columns as `JSONB` while the models declare `JSON` on SQLite; `ApiKey` model was not exported/registered with the model package | **Fixed** — normalization migration, model/variant fix, registry export, drift test | §4, §9 |

Schema drift was measured at **22 columns across 10 tables** before the fix and **0** after; no missing tables, columns, constraints or indexes were found (§4).

Six additional defects were found and fixed while verifying the above (§8). They were directly in the path of the required work: migrations could not be pointed at an isolated database, deployments never applied new migrations, environment variables lost to YAML, the `api_keys` column type, a permanent false negative in the integrity check, and a crashing `db-info` command.

---

## 3. Task 1 — Database model consistency

### 3.1 Inventory

19 ORM tables (plus Alembic's `alembic_version`):

| Table | Rows of interest | Foreign keys | Notable constraints / indexes |
|---|---|---|---|
| `organizations` | tenant root | — | `ix_organizations_slug` unique |
| `organization_memberships` | org ↔ user | `organizations.id` CASCADE, `users.id` CASCADE | `uq_membership_org_user` unique |
| `users` | accounts | — | unique `username`, unique `email`, `ix_users_status_role` |
| `api_keys` | programmatic keys | `users.id` CASCADE | unique `key_hash`, JSON `scopes` |
| `roles`, `permissions`, `role_permissions` | RBAC | join table CASCADE | unique role/permission names, composite PK |
| `agents` | endpoints | `organizations.id` RESTRICT | unique `machine_guid`, unique `cert_fingerprint`, `ix_agents_status_last_seen` |
| `agent_credentials` | rotating refresh hash | `agents.id` CASCADE | unique `agent_id`, unique `token_hash` |
| `enrollment_tokens` | enrollment | `organizations.id` CASCADE | unique `token_hash` |
| `alerts` | detections | `agents.id` CASCADE | `ix_alerts_agent_status`, `ix_alerts_severity_created`, `ix_alerts_correlation` |
| `evidence` | alert evidence | `alerts.id` CASCADE | `alert_id` unique (1:1) |
| `process_telemetry` | process snapshots | `agents.id` CASCADE | `ix_process_telemetry_agent_collected`, `ix_process_telemetry_name_collected` |
| `service_telemetry` | service snapshots | `agents.id` CASCADE | `ix_service_telemetry_name_status` |
| `startup_inventory` | autoruns | `agents.id` CASCADE | `ix_startup_inventory_agent_collected` |
| `event_log_entries` | Windows events | `agents.id` CASCADE | `ix_event_log_source_level` |
| `rules` | detection rules | `organizations.id` CASCADE | `uq_rules_organization_name` unique, `ix_rules_status_type` |
| `suppression_rules` | suppression | `organizations.id` CASCADE | `ix_suppression_rules_type_active` |
| `audit_log` | WORM audit | `organizations.id` RESTRICT | `ix_audit_log_timestamp_actor`, `ix_audit_log_action_result` |

Migration history (13 revisions, single head `b7d4c1e28f90` after this phase):

```
d159a22c9f6a  fresh init
9d7c8eadf81a  add agent identity fields
0fefb87a87bb  add enrollment tokens table
1c222968a5a3  add parent process fields
9acedda78f62  add observed_at / ingested_at
acb2eff62c65  add terminated_at (process)
5e081836a886  add terminated_at (process, follow-up)
88fde11c46c0  add dedup_key / correlation_id / terminated_at
6f08e41d9c2b  organization tenants + backfill
97c56a8bf4d1  agent refresh credentials
2d20f61ce1aa  service runtime fields
c9150d71fe32  process status and runtime counts
b7d4c1e28f90  normalize SQLite JSON declarations   <-- added in Phase 5
```

### 3.2 Measured drift (SW-017)

`compare_metadata(MigrationContext, Base.metadata)` against a freshly migrated SQLite database:

**Before (revision `c9150d71fe32`): 22 differences — all `modify_type`, all the same class**

```
modify_type: agents.assigned_config        JSONB() -> JSONB(astext_type=Text())
modify_type: agents.last_fingerprint       JSONB() -> JSONB(astext_type=Text())
modify_type: agents.health_data            JSONB() -> JSONB(astext_type=Text())
modify_type: agents.health_alerts          JSONB() -> JSONB(astext_type=Text())
modify_type: alerts.mitre_techniques       JSONB() -> JSONB(astext_type=Text())
modify_type: alerts.mitre_tactics          JSONB() -> JSONB(astext_type=Text())
modify_type: api_keys.scopes               JSONB() -> JSONB(astext_type=Text())
modify_type: audit_log.details             JSONB() -> JSONB(astext_type=Text())
modify_type: event_log_entries.extracted   JSONB() -> JSONB(astext_type=Text())
modify_type: evidence.raw_records          JSONB() -> JSONB(astext_type=Text())
modify_type: evidence.process_tree         JSONB() -> JSONB(astext_type=Text())
modify_type: evidence.network_connections  JSONB() -> JSONB(astext_type=Text())
modify_type: evidence.file_hashes          JSONB() -> JSONB(astext_type=Text())
modify_type: evidence.threat_intel         JSONB() -> JSONB(astext_type=Text())
modify_type: process_telemetry.connections JSONB() -> JSONB(astext_type=Text())
modify_type: rules.mitre_techniques        JSONB() -> JSONB(astext_type=Text())
modify_type: rules.mitre_tactics           JSONB() -> JSONB(astext_type=Text())
modify_type: rules.tags                    JSONB() -> JSONB(astext_type=Text())
modify_type: service_telemetry.dependencies JSONB() -> JSONB(astext_type=Text())
modify_type: users.mfa_backup_codes        JSONB() -> JSONB(astext_type=Text())
modify_type: users.permissions             JSONB() -> JSONB(astext_type=Text())
modify_type: users.refresh_tokens          JSONB() -> JSONB(astext_type=Text())
```

Cause: the initial migration declared every JSON column with `postgresql.JSONB(...)` unconditionally. The models declare `JSONB().with_variant(JSON, "sqlite")`, so on SQLite the two paths disagreed. `db_init.verify_database_schema()` only compared table *names*, so this never surfaced at runtime.

What was **not** drifted (verified by the same diff): no missing or extra tables, no missing/extra columns, no index or unique-constraint differences, no foreign-key differences. The `alembic_version` table is the only non-ORM table, and it is now excluded from `verify_database_schema()`'s `extra_tables`.

**After (revision `b7d4c1e28f90`): 0 differences**, on both a migrated fresh database and a migrated copy of the development database.

### 3.3 `api_keys` model (SW-017, second half)

The `ApiKey` class existed in `models/user.py` but:

* was not exported from `models/__init__.py` (so `from sentinelwatch_backend.models import ApiKey` failed and it was easy to miss);
* was not named in `database.init_database()`'s model import block;
* declared `scopes` as bare `JSONB`, without the SQLite variant, so its declared type did not even match the other JSON columns.

Fixed: exported and added to `__all__`, added to the `init_database()` import block, and `scopes` now uses `JSONB().with_variant(JSON, "sqlite")`. The migration normalizes the column so the migrated and model-created schemas agree:

```
api_keys DDL before: ... scopes JSONB NOT NULL ...
api_keys DDL after : ... scopes JSON NOT NULL ...
```

---

## 4. Task 2 — SQLite verification

All runs used temporary databases. `backend/data/sentinelwatch.db` was never opened for writing (checked by modification time and read-only integrity check afterwards).

### 4.1 Migration on an empty database

```
$ cd backend && PYTHONPATH=src python -m alembic -x db_url=sqlite+aiosqlite:///<tmp>/migrated.db upgrade head
returncode: 0
INFO  [alembic.runtime.migration] Running upgrade  -> d159a22c9f6a, Migration script template.
...
INFO  [alembic.runtime.migration] Running upgrade c9150d71fe32 -> b7d4c1e28f90, Normalize SQLite JSON column declarations to JSON (SW-017).
migrated tables (20): ['agent_credentials', 'agents', 'alembic_version', 'alerts', 'api_keys',
 'audit_log', 'enrollment_tokens', 'event_log_entries', 'evidence', 'organization_memberships',
 'organizations', 'permissions', 'process_telemetry', 'role_permissions', 'roles', 'rules',
 'service_telemetry', 'startup_inventory', 'suppression_rules', 'users']
alembic_version: [('b7d4c1e28f90',)]
ORM diff: 0 ([])
```

### 4.2 Behaviour matrix

| Check | Result | How it was verified |
|---|---|---|
| Database initialization | **PASS** | `alembic upgrade head` on an empty file creates 20 tables; `initialize_database_safe()` creates and migrates a missing database (log `database_not_found_creating` → `database_initialized`) |
| Model creation | **PASS** | `Base.metadata.create_all` creates all 19 model tables; after the fix it produces the *same* schema as migrations (diff 0) |
| Foreign keys | **PASS** | `PRAGMA foreign_key_check` empty on fresh and migrated databases; inserting an `alerts` row with an unknown `agent_id` on a connection with `PRAGMA foreign_keys=ON` raises `IntegrityError` (`test_foreign_keys_are_enforced_when_enabled`) |
| JSON data | **PASS** | `alerts.mitre_techniques` (list), `alerts.mitre_tactics` (list of objects) and `api_keys.scopes` round-trip unchanged after commit + `expunge_all` (`test_json_columns_round_trip`) |
| Transactions / commit | **PASS** | `get_db_session()` commits on normal exit; rows persist and are visible on a new session (`test_session_dependency_commits_and_rolls_back`) |
| Rollbacks | **PASS** | `session.rollback()` after an uncommitted insert leaves the count unchanged; `get_db_session()` rolls back when the block raises (`RuntimeError`) and the row is absent afterwards |
| CRUD | **PASS** | Created/read/updated/deleted organizations, users, agents, alerts, evidence, telemetry, rules, suppressions, audit rows across the Phase 4 and Phase 5 suites (379 backend tests) |
| Relationships | **PASS** | `Agent.process_telemetry` / `.alerts` / `.credential`, `Alert.evidence`, `Organization.memberships`, `User.organization_memberships` exercised through API and model tests |
| Concurrent operations | **NOT TESTED** | See §12 — SQLite is single-writer; no meaningful concurrency test was run |

---

## 5. Task 3 — PostgreSQL

**Status: NOT TESTED.**

```
$ command -v psql        -> (not found)
$ command -v pg_ctl      -> (not found)
$ python -c "import asyncpg"  -> ModuleNotFoundError: No module named 'asyncpg'
$ python -c "import psycopg"  -> ModuleNotFoundError: No module named 'psycopg'
```

No PostgreSQL server, client or Python driver is available on this host, so no fresh migration, JSONB, constraint, index, transaction, concurrency, query or rollback test was executed against PostgreSQL.

Nothing in this report should be read as a PostgreSQL compatibility claim. What *is* established for PostgreSQL is only static:

* the new migration is a no-op on any non-SQLite dialect (`if not _is_sqlite(): return`), so PostgreSQL JSONB columns are untouched;
* `ApiKey.scopes` and the other JSON columns still compile to `JSONB` on PostgreSQL because `with_variant(..., "sqlite")` only changes SQLite;
* `database.get_engine()` passes `pool_size`, `max_overflow`, `pool_timeout`, `pool_recycle` only for non-SQLite URLs, and the DDL used by the new migration is dialect-guarded.

These are code facts, not test results. PostgreSQL remains **NOT TESTED** until an isolated database is available.

---

## 6. Task 4 — Retention (SW-015)

### 6.1 What existed

`RetentionConfig` (7 `*_days` fields) was parsed from `config/backend.yaml`, and `docs/security-design.md` explicitly stated that no scheduled purge enforced it. Nothing in `backend/src` read `config.retention`.

### 6.2 What was implemented

New module `backend/src/sentinelwatch_backend/retention.py`:

| Data type | Table | Age column | Policy field |
|---|---|---|---|
| Process telemetry | `process_telemetry` | `collected_at` | `process_telemetry_days` (30) |
| Service telemetry | `service_telemetry` | `collected_at` | `service_telemetry_days` (90) |
| Startup inventory | `startup_inventory` | `collected_at` | `startup_inventory_days` (365) |
| Event log | `event_log_entries` | `collected_at` | `eventlog_days` (365) |
| Evidence | `evidence` | `collected_at` | `evidence_days` (365) |
| Alerts | `alerts` | `created_at` | `alerts_days` (365) |
| Audit log | `audit_log` | `timestamp` | `audit_logs_days` (2555 = 7 years) |

Safety rules that are enforced in code, not just documented:

1. **No indiscriminate deletion.** Each table uses its own predicate and its own window. `agents`, `users`, `organizations`, `rules`, `suppression_rules`, `enrollment_tokens`, `api_keys`, `roles` and `permissions` have no retention window in the documented policy and are never touched by the job.
2. **`0` disables, it does not truncate.** `RetentionConfig` allows `0` for any `*_days`; the purge loop returns `skipped_reason="retention-disabled"` for that table. A mis-typed `0` cannot wipe live data. (Covered by `test_audit_retention_disabled_by_zero_days`.)
3. **Evidence preservation is bidirectional.**
   * Evidence is deleted only when it is past `evidence_days` **and** its alert is past `alerts_days` (or already gone). Evidence still inside its own window is kept even if the alert is old.
   * An alert is deleted only when it is past `alerts_days` **and** has no evidence inside `evidence_days`. Without this guard the `evidence.alert_id → alerts.id ON DELETE CASCADE` FK would destroy evidence that is still protected.
   * Verified by `test_evidence_inside_its_window_blocks_alert_purge` (alert 500 d old + evidence 10 d old → both survive) and `test_alert_and_evidence_within_no_window_are_both_purged`.
4. **Batched, committed deletion.** Rows are selected by primary key in batches of `batch_size` (default 500) and each batch is committed, so locks are short and progress survives a crash. `max_batches_per_run` (default 200) bounds one run; when it is reached the result is flagged `truncated=True` and the remainder is picked up next interval.
5. **One table cannot abort the run.** A failing table is rolled back, recorded with `skipped_reason`, and the remaining tables still run.
6. **Audit retention is 7 years** (2555 d), not infinite. The model comment says audit rows are "never deleted (WORM)"; that comment is now inconsistent with the documented policy and should be reconciled by the owners. The code follows the documented 2555-day policy and never deletes anything younger.
7. **Dry run.** `dry_run` (config or `--dry-run`) counts and reports without writing. Verified by the CLI transcript in §10: `would be deleted: 7`, row counts unchanged.

Scheduling and operations:

* `RetentionScheduler` starts from the application lifespan, sleeps one `interval_hours` (1–168, default 24) before the first run, runs `run_retention_cleanup`, logs errors, and is cancelled on shutdown.
* CLI: `python -m sentinelwatch_backend.main db-retention [--dry-run] [--batch-size N]` returns exit 0 and prints per-table results.
* New config knobs (with defaults, backwards compatible) alongside the seven documented `*_days` values: `enabled`, `interval_hours`, `batch_size`, `max_batches_per_run`, `dry_run`. `config/backend.yaml.example` documents them.
* Each table emits `retention_table_processed`; each run emits `retention_run_completed` with `total_deleted` and duration.

### 6.3 Retention unit tests (9)

`backend/tests/test_database_reliability.py::TestRetentionEnforcement`

| Test | Assertion |
|---|---|
| `test_only_rows_past_their_window_are_deleted` | 40 d process / 120 d service / 400 d startup / 400 d event deleted; 1 d, 10 d, 2 d rows kept; total 4 |
| `test_dry_run_reports_without_deleting` | `matched=5`, `deleted=0`, table still has 5 rows |
| `test_evidence_inside_its_window_blocks_alert_purge` | old alert + 10 d evidence both survive |
| `test_alert_and_evidence_within_no_window_are_both_purged` | evidence deleted first, then alert; both counts 0 |
| `test_audit_retention_disabled_by_zero_days` | `skipped_reason="retention-disabled"`, row kept |
| `test_audit_rows_past_policy_are_deleted` | 2600 d row deleted, 10 d row kept |
| `test_batch_limit_stops_a_long_run` | 10 rows, batch 3, max 2 → 6 deleted, `truncated=True`, 4 remain |
| `test_unrelated_tables_are_untouched` | users/agents/organizations unchanged |
| `test_scheduler_starts_and_stops` | `running` true after start, idempotent start, false after stop |

---

## 7. Task 5 — Operational reliability

| Check | Result | Evidence |
|---|---|---|
| Database recovery (integrity) | **PASS** | `PRAGMA integrity_check=ok` and `PRAGMA foreign_key_check=[]` before and after migrating a copy, and after a retention purge |
| Backup | **PASS** | Startup created `sentinelwatch_pre_migration.db` before upgrading the copy; `db_init.backup_database("phase5_test")` produced a file; CLI exists (`db-backup`) |
| Restore | **PASS** | Deleted all organizations from a temp DB, restored from the backup, the inserted row was back; `confirm=False` is refused (`test_backup_and_restore_round_trip`) |
| Connection failures | **PASS** | `check_database_connection()` returns `False` (not an exception) for an unopenable SQLite path (`test_connection_failure_is_reported_not_raised`) |
| Transaction handling | **PASS** | see §4.2 (commit / rollback / dependency) |
| Foreign-key enforcement | **PASS** | App engine sets `PRAGMA foreign_keys=ON` on connect; test proves a violation raises `IntegrityError`; `db-verify` now reports `Foreign keys OK: True` |
| Async session lifecycle | **PASS** | `get_db_session()` commits, rolls back on exception, and closes; verified that a raised error leaves no rows |
| Connection pooling | **PARTIAL** | SQLite: no pool sizing is configured (single-file, `check_same_thread=False`). PostgreSQL pool settings (`pool_size`, `max_overflow`, `pool_timeout`, `pool_recycle`) are passed only for non-SQLite URLs — not exercised, PostgreSQL **NOT TESTED** |
| Migrations during deployment | **PASS** | see §9.2 — pending revision detected, backup taken, upgrade applied, second start is a no-op |
| Live application startup | **PASS** | real `uvicorn` run on `127.0.0.1:8099`, `/health` → `200`, fresh DB migrated to head, scheduler started, port released on shutdown (§11) |

---

## 8. Additional defects found and fixed

All six were discovered while performing the required tasks and were blocking them.

| # | Defect | Effect | Fix |
|---|---|---|---|
| 1 | `alembic/env.py` overwrote `sqlalchemy.url` with the app config URL, ignoring `cfg.set_main_option(...)` | Migrations could not target any database other than the one in `config/backend.yaml`; an "isolated" test run silently opened the development database | URL precedence added: `-x db_url` → `config.attributes["sqlalchemy_url"]` → `SW_ALEMBIC_DB_URL` → app config. `db_init` now passes `SW_ALEMBIC_DB_URL` to the subprocess and sets the attribute |
| 2 | `initialize_database_safe()` returned early whenever the database file existed | New migration files were **never applied** to an already-initialized deployment; schema stayed at the revision present at first install | Compares `alembic_version` with the script head; if pending, backs up then upgrades; if current, returns without spawning Alembic |
| 3 | `BackendConfig.load_from_file()` passed YAML as keyword arguments, which outrank environment variables in pydantic-settings | Documented precedence "defaults < file < env" was false for every field except the special-cased JWT secret; `SW_BACKEND_DATABASE__URL` could not repoint the database | `apply_env_overrides()` overlays `SW_BACKEND_A__B` values onto the YAML mapping before the model is built (JSON-looking values are parsed) |
| 4 | `ApiKey.scopes` used bare `JSONB`; `ApiKey` was not exported or registered | Model/migration type mismatch; `from ...models import ApiKey` failed | SQLite variant added, exported in `models/__init__.py`, added to `init_database()` imports |
| 5 | `verify_database_integrity()` read `PRAGMA foreign_keys` on a brand-new connection, where it is always `0` | Integrity verification reported `foreign_keys_ok: False` and `checks_passed: False` even for a perfectly healthy database — a permanent false alarm | Enables the pragma on the checking connection, reports `foreign_keys_supported`/`integrity_ok`, and bases `checks_passed` on `foreign_key_check` violations + `integrity_check` |
| 6 | `database_info_cli()` called `asyncio.run(get_database_info())` for a synchronous function | `db-info` always failed with `a coroutine was expected` | Calls the function directly |

---

## 9. Migration results

### 9.1 New revision `b7d4c1e28f90`

`backend/alembic/versions/20261125_1000_b7d4c1e28f90_normalize_sqlite_json_types.py`

* SQLite only; returns immediately on any other dialect (PostgreSQL untouched).
* Rebuilds the 10 affected tables in batch mode, retargeting the 22 JSON columns from `JSONB` to `JSON`.
* `downgrade()` retargets them back to `JSONB`.
* SQLite has no `ALTER COLUMN TYPE`, so batch mode recreates each table; `env.py` does not enable `PRAGMA foreign_keys`, so the drop/recreate step cannot cascade into child rows. This was verified by row counts, not assumed.

### 9.2 Applied to a copy of the development database

```
source (read-only): backend/data/sentinelwatch.db
working copy      : <tmp>/dev_copy.db

revision before: ('c9150d71fe32',)
rows before: 30 across 20 tables
api_keys ddl before: JSONB NOT NULL
ORM diff before: 22

upgrade rc: 0
INFO  Running upgrade c9150d71fe32 -> b7d4c1e28f90, Normalize SQLite JSON column declarations to JSON (SW-017).

revision after: ('b7d4c1e28f90',)
rows after: 30 across 20 tables
row count differences: none
integrity after: ok   fk violations: 0
index differences: none
api_keys ddl after: JSON NOT NULL
alerts ddl after : JSON
ORM diff after: 0 []
```

The development database itself still reports `c9150d71fe32` and its modification time is unchanged (`2026-11-20 18:02`), i.e. it was not touched. It will migrate automatically on the next application start (with a pre-migration backup) or via `migrate head`.

### 9.3 Deployment path

```
revision at start      : c9150d71fe32
migrations_pending     : True
-- startup migration (initialize_database_safe) --
  database_migrations_pending current=c9150d71fe32 head=b7d4c1e28f90
initialize_database_safe: True
pre-migration backup   : True sentinelwatch_pre_migration.db
revision after         : b7d4c1e28f90
-- second startup (already at head) --
migrations_pending     : False
initialize_database_safe: True
verify_database_schema : {'schema_ok': True, 'tables_found': 20, 'missing_tables': [], 'extra_tables': []}
verify_database_integrity: {'foreign_keys_ok': True, 'checks_passed': True, 'integrity_ok': True,
                            'foreign_keys_supported': True, 'errors': []}
```

### 9.4 Regression guard

`TestMigrationConsistency::test_fresh_migration_matches_orm_metadata` runs the real Alembic CLI against a fresh temporary SQLite file and fails if `compare_metadata` returns anything. This makes any future model/migration drift a test failure instead of silent noise.

---

## 10. Retention verification — real CLI on a copy of the dev database

Seed (raw SQL on the copy): 2 process rows (40 d, 1 d), 2 service rows (120 d, 5 d), 1 startup row (400 d), 2 event rows (400 d, 2 d), 2 alerts (both 400 d; one with 10 d evidence, one with 400 d evidence), 1 audit row 3000 d and 1 audit row 1 d.

```
rows before: {'process_telemetry': 2, 'service_telemetry': 2, 'startup_inventory': 1,
              'event_log_entries': 2, 'alerts': 2, 'evidence': 2, 'audit_log': 2}

$ python -m sentinelwatch_backend.main db-retention --dry-run
exit: 0
   process_telemetry: 1 row(s) would be deleted (older than 30d, batches=0)
   service_telemetry: 1 row(s) would be deleted (older than 90d, batches=0)
   startup_inventory: 1 row(s) would be deleted (older than 365d, batches=0)
   event_log_entries: 1 row(s) would be deleted (older than 365d, batches=0)
   evidence: 1 row(s) would be deleted (older than 365d, batches=0)
   alerts: 1 row(s) would be deleted (older than 365d, batches=0)
   audit_log: 1 row(s) would be deleted (older than 2555d, batches=0)
   Total: 7

rows after dry run: {'process_telemetry': 2, 'service_telemetry': 2, 'startup_inventory': 1,
                     'event_log_entries': 2, 'alerts': 2, 'evidence': 2, 'audit_log': 2}

$ python -m sentinelwatch_backend.main db-retention
exit: 0
   process_telemetry: 1 row(s) deleted (older than 30d, batches=1)
   service_telemetry: 1 row(s) deleted (older than 90d, batches=1)
   startup_inventory: 1 row(s) deleted (older than 365d, batches=1)
   event_log_entries: 1 row(s) deleted (older than 365d, batches=1)
   evidence: 1 row(s) deleted (older than 365d, batches=1)
   alerts: 1 row(s) deleted (older than 365d, batches=1)
   audit_log: 1 row(s) deleted (older than 2555d, batches=1)
   Total: 7

rows after real run: {'process_telemetry': 1, 'service_telemetry': 1, 'startup_inventory': 0,
                      'event_log_entries': 1, 'alerts': 1, 'evidence': 1, 'audit_log': 1}
remaining alert ids: ['alert-fresh-evidence']
remaining evidence ids: ['evi-fresh']
remaining process ids: ['pt-new']

$ python -m sentinelwatch_backend.main db-verify
exit: 0
   Foreign keys OK: True
   Checks passed: True
   All integrity checks passed
```

Note the preservation rule in the output: the 400-day-old alert whose evidence is only 10 days old (`alert-fresh-evidence` / `evi-fresh`) was **not** deleted, while the 400-day-old alert with 400-day-old evidence was.

---

## 11. Live startup verification

Real server, real lifespan, fresh temporary database:

```
launched pid=598
port owner: TCP 127.0.0.1:8099 LISTENING
GET /health -> 200 {"status":"healthy","timestamp":"2026-11-25T04:09:23Z","version":"0.1.0"}

startup log:
  database_not_found_creating "No existing database found, creating new schema..."
  database_initialized
  retention_scheduler_started {"interval_hours": 1, "dry_run": false}
  application_started
  Uvicorn running on http://127.0.0.1:8099

live db: revision ('b7d4c1e28f90',) | tables 20 | integrity ok
after stop: nothing listening on 8099
```

A shutdown run also logged `application_stopping → retention_scheduler_stopped → application_stopped`, confirming the scheduler task is cancelled cleanly.

---

## 12. Limitations and NOT TESTED items

1. **PostgreSQL — NOT TESTED.** No server, client, `asyncpg` or `psycopg` on this host (§5). No PostgreSQL claim is made.
2. **SQLite concurrency — NOT TESTED.** SQLite serializes writers; the retention job is batched but no concurrent-writer test was designed. Multi-worker deployments would run the scheduler once per worker: runs are idempotent and batched, but they are not coordinated through a lock. On PostgreSQL a single scheduled worker (or an advisory lock) is the correct deployment.
3. **Retention is global, not per-tenant.** The policy is a deployment-wide age limit; there is no per-organization window, legal hold, or selective exemption. A legal hold would currently require disabling the job.
4. **Audit retention conflicts with the model comment.** `AuditLog` says audit rows are never deleted (WORM); the documented policy is 2555 days. The implementation follows the documented 2555 days. If true WORM is required, set `audit_logs_days: 0` (disables audit purging) — this should be decided by the owners.
5. **Audit purges are not themselves audited** (the audit table is the target). Runs emit structured log events only.
6. **Backup/restore is SQLite file-copy only.** There is no PostgreSQL backup, no encryption, no off-host copy, no retention of multiple backup generations (`backup_database()` overwrites `sentinelwatch_pre_migration.db`). Recovery point/time objectives are not met by this alone.
7. **Documentation is now stale in places.** `docs/security-design.md` ("No scheduled purge job currently enforces them"), `docs/acceptance-matrix.md`, `TECHNICAL_DEBT.md` (TD-20) and `FINAL_COMPLETION_AUDIT.md` describe the pre-Phase-5 state. They were **not** modified in this phase; they need an update once this report is accepted.
8. **JSONB on PostgreSQL still has no functional-index usage.** GIN indexes for JSON columns are not defined; unchanged by this phase.
9. **`verify_database_schema()` remains name-only.** It compares table names, not columns/types. The new `compare_metadata` test is the column/type guard, but only runs in the test suite, not at startup.
10. **Retention interval is process-local**, as is the baseline store and rate limiter noted in earlier phases.
11. **No live endpoint data** was used; telemetry rows were constructed for the retention runs.
12. **The dev database was deliberately not migrated.** It is one revision behind (`c9150d71fe32`) and will be upgraded at next start; this was verified on a copy, not in place.

---

## 13. Modified and added files

Added:

* `backend/src/sentinelwatch_backend/retention.py`
* `backend/alembic/versions/20261125_1000_b7d4c1e28f90_normalize_sqlite_json_types.py`
* `backend/tests/test_database_reliability.py` (20 tests)
* `PHASE_5_DATABASE_RELIABILITY_REPORT.md`

Modified:

* `backend/alembic/env.py` — migration URL precedence (`-x db_url`, `config.attributes`, `SW_ALEMBIC_DB_URL`, app config)
* `backend/src/sentinelwatch_backend/config.py` — `apply_env_overrides()`; `RetentionConfig` gains validated `enabled`/`interval_hours`/`batch_size`/`max_batches_per_run`/`dry_run` and `Field(ge=0)` day bounds
* `backend/src/sentinelwatch_backend/db_init.py` — `migrations_pending()`, always-migrate startup with conditional backup, explicit URL to the Alembic subprocess, integrity-check false-negative fix, `alembic_version` excluded from schema extras
* `backend/src/sentinelwatch_backend/database.py` — `ApiKey` named in the model import block
* `backend/src/sentinelwatch_backend/main.py` — retention scheduler in the lifespan; `db-retention` CLI; `db-info` fixed
* `backend/src/sentinelwatch_backend/models/user.py` — `ApiKey.scopes` SQLite variant
* `backend/src/sentinelwatch_backend/models/__init__.py` — `ApiKey` exported
* `backend/config/backend.yaml.example` — retention operational settings documented
* `backend/tests/test_config.py` — env-over-YAML precedence and retention config tests

Temporary files (`backend/.phase5_tmp/`) were deleted after the runs.

---

## 14. Verification summary

| Check | Command | Result |
|---|---|---|
| Backend test suite | `cd backend && PYTHONPATH=src python -B -m pytest -q -p no:cacheprovider` | **379 passed**, exit 0 (was 356; +20 new Phase 5 tests, +3 config tests) |
| Agent test suite | `cd agent && ./.venv-win/Scripts/python.exe -B -m pytest -q -p no:cacheprovider` | **120 passed**, exit 0 |
| Frontend typecheck | `cd frontend && npm run typecheck` | exit 0, no errors |
| Schema drift, fresh SQLite | `compare_metadata` after `alembic upgrade head` | 0 differences (22 before) |
| Schema drift, migrated dev copy | same, on `<tmp>/dev_copy.db` | 0 differences; 30 → 30 rows; `integrity_check=ok`; 0 FK violations; identical indexes |
| Retention, unit | `tests/test_database_reliability.py::TestRetentionEnforcement` | 9/9 pass |
| Retention, CLI | `db-retention --dry-run` then `db-retention` on a copy | 7 would-delete / 7 deleted; preserved alert with fresh evidence |
| Deployment migration | `initialize_database_safe()` on a copy | `c9150d71fe32 → b7d4c1e28f90`, backup created, second start no-op |
| Live startup | `uvicorn` on `127.0.0.1:8099`, `GET /health` | 200 healthy; DB at head; scheduler started and stopped |
| PostgreSQL | — | **NOT TESTED** (§5) |

---

## 15. STOP — for review

SW-015 and SW-017 are implemented and verified on SQLite. PostgreSQL remains **NOT TESTED** and no PostgreSQL compatibility is claimed. The development database was not modified; it is one revision behind and will self-migrate (with backup) on next start.

Awaiting review before any further phase.
