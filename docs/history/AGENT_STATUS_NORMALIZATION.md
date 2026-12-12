# AGENT STATUS NORMALIZATION (Phase 8, WS1)

**Date:** 2026-11-29 (documents work executed 2026-11-28)
**Scope:** canonical agent presence status, database representation, migration and verification.
**Documentation-only phase:** no source, test, migration or configuration file was changed to produce this document.

Status labels used throughout:

| Label | Meaning |
|---|---|
| IMPLEMENTED | Code exists in the working tree and was read for this document |
| TESTED | An automated test exercises the behaviour; test names are listed |
| RUNTIME VERIFIED | Observed in a running system, with the artifact named |
| NOT TESTED | No execution evidence exists |
| BLOCKED | Cannot be verified without an external prerequisite |
| KNOWN LIMITATION | Verified behaviour has a documented boundary |

---

## 1. Defect being fixed

`agents.status` was declared as `Enum(AgentStatus)` without `values_callable`, so SQLAlchemy
persisted enum **names** (`ONLINE`) for rows created from enum members, while registration,
heartbeat and presence reporting compared the enum **values** (`online`). Both spellings could
therefore exist in one database. Presence reporting counted only the lowercase form, which
produced the Phase 7 symptom: endpoints plainly alive while the dashboard reported
`Online Endpoints = 0` and `Stale = 100%`.

## 2. Canonical contract — IMPLEMENTED

Source: `backend/src/sentinelwatch_backend/models/agent_status.py`.

| Item | Value |
|---|---|
| Canonical statuses | `online`, `offline`, `stale`, `unregistered` |
| Presence statuses (dashboard) | `online`, `offline`, `stale` |
| Online freshness threshold | 180 s (`ONLINE_THRESHOLD_SECONDS`) |
| Stale threshold | 900 s (`STALE_THRESHOLD_SECONDS`) |
| Unknown / unrecognised value | normalises to `offline` (fail closed) |
| `None` | `offline`, unless the caller explicitly asks for `unregistered` |

`normalize_agent_status()` accepts `AgentStatus` members, strings (including legacy uppercase and
whitespace) and `None`. `is_online_status()` canonicalises before comparing.

Persistence: `AgentStatusType` (`TypeDecorator`) in the same module writes
`member.value` (lowercase) and normalises on read, so rows written by older builds cannot disable
presence reporting. `models/agent.py` binds the column to `AgentStatusType()` and exposes
`canonical_status`. Reads and filters in `api/v1/agents.py` normalise before comparing; agent
registration/heartbeat in `api/v1/agent_communication.py` write the enum value.

## 3. Migration — IMPLEMENTED, TESTED

* File: `backend/alembic/versions/20261128_1500_a8e2d5c41f77_normalize_agent_status_values.py`
* Revision: `a8e2d5c41f77`; `down_revision = c1f4a7d92b30`
* Nature: **data-only**. No table is recreated, no row is deleted, no column type changes.
* Header docstring states every recognisable value is rewritten to lowercase and anything else
  (NULL, empty, unknown) becomes `offline`; the downgrade uppercases canonical values.
* **Current Alembic head:** `a8e2d5c41f77`. Confirmed by inspecting every revision in
  `backend/alembic/versions/`: `c1f4a7d92b30` is revised by `a8e2d5c41f77`, and no revision names
  `a8e2d5c41f77` as its `down_revision`. The chain is linear.

Migration evidence (executed during this documentation phase, exit code 0, output persisted at
`%TEMP%/p8docs_migration_verify.json`; see `DATABASE_MIGRATION_VERIFICATION.md` for the full run):

```
populated-sqlite:
  rows_preserved: true
  status_normalisation: {agent-upper: online, agent-lower: online,
                         agent-stale: stale, agent-weird: offline}
  downgrade_status: "ONLINE"
  reupgrade_status: "online"
  rows_after_roundtrip: 4
  foreign_key_violations: 0
```

This is the strongest available evidence that the migration rewrites both spellings and is
reversible. It runs against a **temporary SQLite database** created by
`scripts/verify_phase8_migrations.py`; the seven pre-migration rows are seeded by that script, not
sampled from a production database.

## 4. Automated tests — TESTED

File: `backend/tests/test_phase8_agent_status.py` (6 tests).

| Test | What it asserts |
|---|---|
| `test_normalisation_covers_every_historical_spelling` | Uppercase, mixed case, whitespace and unknown values normalise correctly |
| `test_canonical_status_set_matches_the_product` | Canonical set is exactly `online/offline/stale/unregistered` |
| `test_reported_status_normalises_legacy_uppercase` | API-facing status normalises legacy rows |
| `test_column_persists_the_enum_value_not_its_name` | The column writes `online`, not `ONLINE` |
| `test_api_list_and_detail_report_legacy_uppercase_rows_correctly` | List/detail endpoints report legacy uppercase rows as canonical |
| `test_status_filters_use_heartbeat_freshness` | Filters apply the 180 s / 900 s freshness rules |

Results: these tests are part of the backend suite recorded as **428 passed** in
`PHASE_8_P8_06_CIRCUIT_BREAKER_RECOVERY_REPORT.md` §6 (run `cd backend && python -m pytest tests -q`,
2 m 13 s, 2026-11-28). The working tree has not changed since that run except for documentation
files, so the result applies to the current source. The suite was **not re-run** during this
documentation-only phase.

## 5. Runtime evidence — RUNTIME VERIFIED (scoped)

From `%TEMP%/sw_phase8_e2e_x7hwe7ni/evidence.json` (Phase 8 E2E, `status: passed`,
run 2026-11-28T10:29:33Z → 10:30:26Z against `http://127.0.0.1:25675` with a temporary SQLite database):

| Observation | Value |
|---|---|
| Real agent registered and reported | `agent_found: true`, `reported_status: "online"` |
| Heartbeat `health_metrics` block present | `true` |
| Telemetry accepted for that agent | `telemetry_process_total: 1` |
| Alerts created by the smoke ingestion | 2 (`alerts_created: 2`) |

The populated-migration status map above additionally shows `stale` and an unknown value →
`offline`, i.e. the non-online branches are verified in the migration harness rather than only in
the dashboard.

**Not observed:** a live dashboard rendering "Online Endpoints" from a legacy uppercase database.
The Phase 7 doc records the defect; this phase verifies the normalisation and API values, not the
dashboard card pixels.

## 6. Missing evidence and limitations — KNOWN LIMITATION

1. **No production/legacy dataset.** The populated migration test seeds its own seven-agent
   fixture. A database that accumulated mixed spellings over months was not available.
2. **Original run output not persisted.** The populated migration was run earlier in the session
   without redirecting output; the re-run documented in §3 is the persisted artifact.
3. **Uppercase write path.** The fix guarantees normalisation, but the pre-fix write behaviour is
   proven by tests, not by replaying an old binary against a database.
4. **Freshness is heartbeat-based.** Status does not change by itself when the backend is down;
   the 180 s / 900 s thresholds are relative to the last heartbeat the backend received.
5. **PostgreSQL migration untested** (shared limitation, see `POSTGRESQL_COMPATIBILITY_REPORT.md`).

## 7. Summary

| Aspect | Status |
|---|---|
| Canonical contract, tolerant reads, normalised writes | IMPLEMENTED |
| Data migration to canonical lowercase, reversible | IMPLEMENTED, TESTED (SQLite) |
| Current Alembic head | `a8e2d5c41f77` (single head) |
| Automated tests | TESTED (6 tests, part of 428-passing backend suite) |
| Live agent reports `online` | RUNTIME VERIFIED (E2E evidence file) |
| Live legacy database / dashboard card | NOT TESTED |
| PostgreSQL migration | NOT TESTED (no credentials) |
