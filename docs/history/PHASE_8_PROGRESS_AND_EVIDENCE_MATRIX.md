# SentinelWatch — Phase 8 Progress and Evidence Matrix

**Review type:** read-only inspection (no source or documentation modified, no dependencies installed, no tests re-executed for this review, no commits/pushes/resets/cleans)
**Date:** 2026-11-28
**Branch / HEAD:** `main` / `e3cce92d24a7aa4550ffd175d6da959f349b3816`

All results below are taken from artifacts that exist in the working tree or `%TEMP%`, or from
suites actually executed earlier in this same session on the current source. Nothing is
inferred as "passed" from intent alone; where no evidence artifact exists, the row says so.

---

## 1. Report inventory — what actually exists

| Required Phase 8 document | Status |
|---|---|
| `PHASE_8_OPERATIONAL_RELIABILITY_REPORT.md` | **MISSING** |
| `AGENT_STATUS_NORMALIZATION.md` (P8-01) | **MISSING** |
| `AGENT_BUFFERING_AND_BACKPRESSURE.md` (P8-02) | **MISSING** (explicitly outstanding, objective 5) |
| `AGENT_HEALTH_METRICS.md` (P8-03) | **MISSING** |
| `POSTGRESQL_COMPATIBILITY_REPORT.md` (P8-04) | **MISSING** |
| `DATABASE_MIGRATION_VERIFICATION.md` (P8-04) | **MISSING** |
| `MULTI_TENANT_ISOLATION_REPORT.md` (P8-05) | **MISSING** |
| `WINDOWS_SECURITY_LOG_VERIFICATION.md` (P8-05) | **MISSING** |
| `FINAL_FRONTEND_ERROR_STATE_MATRIX.md` (P8-05) | **MISSING** (`FRONTEND_ERROR_STATE_MATRIX.md` is the Phase 7 document) |
| `PHASE_8_P8_06_CIRCUIT_BREAKER_RECOVERY_REPORT.md` | **PRESENT** |

Only P8-06 produced its written report. Every other Phase 8 workstream has code, scripts and
tests but **no documentation artifact**. This is the dominant reason for the PARTIALLY
COMPLETE verdicts below; it is a reporting gap, not (as far as the evidence shows) a
functional one.

---

## 2. Master evidence matrix

| Workstream | Implementation | Tests | Runtime verification | Documentation | Remaining gaps | Verdict |
|---|---|---|---|---|---|---|
| **P8-01** Agent status normalization | Canonical enum + tolerant `TypeDecorator` + data migration (`models/agent_status.py`, `models/agent.py`, `api/v1/agents.py`, `api/v1/agent_communication.py`, `alembic/...a8e2d5c41f77_normalize_agent_status_values.py`) | `backend/tests/test_phase8_agent_status.py` — 6 tests | E2E live agent reported `online`; migration script executed (output not persisted); head `a8e2d5c41f77` is the single head | **None** | No committed evidence log for the populated-DB round trip; no `AGENT_STATUS_NORMALIZATION.md`; legacy uppercase read path verified only via tests | **PARTIALLY COMPLETE** |
| **P8-02** Bounded buffering / memory / backpressure | Record + byte bounds, drop-oldest with counters, chunked flush, saturation signal, bounded event-seen LRU (`transport/batching.py`, `main.py`) | `agent/tests/test_phase8_buffering.py` — 9 tests; `test_phase8_transport_recovery.py` — 5 tests | Memory-stress script exists (`scripts/phase8_memory_stress.py`), executed earlier with bounds holding; **no saved output artifact** | **None** | `AGENT_BUFFERING_AND_BACKPRESSURE.md` not created; the P8-06 flush settings need documenting there; stress numbers not persisted | **PARTIALLY COMPLETE** |
| **P8-03** Persistent / reset-aware health metrics | `metrics_store.py` (atomic JSON, debounce, quarantine), session vs lifetime counters, heartbeat `health_metrics` block, `queue_bytes`/`records_dropped` | `agent/tests/test_phase8_metrics.py` — 13 tests | Real persisted artifact `%TEMP%/sw_phase8_e2e_x7hwe7ni/agent-data/health_metrics.json` (counters + `restart_count: 1`); E2E heartbeat carried lifetime block | **None** | No `AGENT_HEALTH_METRICS.md`; no restart-under-load measurement (only single restart) | **PARTIALLY COMPLETE** |
| **P8-04** PostgreSQL / migration verification | Fresh-schema helper, status migration, UTC/JSONB-compatible types (`scripts/verify_phase8_migrations.py`, `scripts/phase8_postgres_schema_check.py`, `scripts/phase8_postgres_probe.py`) | Migration/metadata consistency covered by backend suite (`test_database_reliability.py`); no dedicated PG test (none can run) | SQLite fresh + populated migration executed earlier (20 tables, metadata diff 0, FK check 0, downgrade/re-upgrade); PG **compile-only** (19 tables, 22 JSONB, 57 timestamptz); live PG refused credentials → **NOT TESTED** | **None** | No PG credentials (`SW_PHASE8_POSTGRES_URL` unset; `InvalidPasswordError` on 5432); both required docs missing; no persisted SQLite verification log | **PARTIALLY COMPLETE** |
| **P8-05** Final operational readiness | Shared `ApiState` components used by `AIInvestigationPage`; tenant isolation filters; E2E operational flow | `backend/tests/test_phase8_tenant_isolation.py` — 3 tests; `frontend/src/components/ApiState.test.tsx` — 7 tests; full backend 428, frontend 42 | E2E passed (isolation 401/404/0 counts, alert triage/resolve/history 200, audit 2); frontend typecheck + production build OK | **None** (Phase 7 matrix only) | Elevated Windows Security-channel read **NOT TESTED** (agent log: privilege 1314); per-page live error states not individually exercised; three required docs missing | **PARTIALLY COMPLETE** |
| **P8-06** Circuit-breaker recovery + flush coordination | Bounded probe interval, recovery signal, breaker state-machine fixes, bounded flush backoff, shutdown wake-up | `agent/tests/test_phase8_recovery.py` — 19 collected (15 functions); full agent suite 180 passed | Controlled before/after measurement (60.25 s → 15.58 s, 0 duplicates) + real-agent E2E post-restart delivery (8 batches / 350 acked, 0 dropped) | `PHASE_8_P8_06_CIRCUIT_BREAKER_RECOVERY_REPORT.md` | Config examples documented; only limitation is stub-based timing (already disclosed) | **COMPLETE AND VERIFIED** |

---

## 3. Per-workstream evidence detail

### P8-01 — Agent status normalization
**Implementation evidence**
- `backend/src/sentinelwatch_backend/models/agent_status.py` — canonical enum, `normalize_agent_status`, `AgentStatusType` `TypeDecorator`.
- `models/agent.py:48-52,115` — status column bound to `AgentStatusType()`; `canonical_status` normalises reads.
- `api/v1/agents.py:117` — `_reported_status` normalises on list/detail; filters + `nulls_last()` ordering.
- `api/v1/agent_communication.py` — registration/heartbeat write `AgentStatus.ONLINE.value`.
- `backend/alembic/versions/20261128_1500_a8e2d5c41f77_normalize_agent_status_values.py` — data-only, reversible; `down_revision = c1f4a7d92b30`, and no revision references it, so it is the single Alembic head.

**Tests (names, 6)**
`test_normalisation_covers_every_historical_spelling`, `test_canonical_status_set_matches_the_product`, `test_reported_status_normalises_legacy_uppercase`, `test_column_persists_the_enum_value_not_its_name`, `test_api_list_and_detail_report_legacy_uppercase_rows_correctly`, `test_status_filters_use_heartbeat_freshness`.

**Runtime**
Latest E2E evidence (`%TEMP%/sw_phase8_e2e_x7hwe7ni/evidence.json`) records the real agent with
`reported_status: "online"`. The populated-DB migration run was executed earlier in this
session; its intermediate database remains at `%TEMP%/sw_phase8_migrations_85eoiry0/populated.db`,
but the run's console output was not saved to a file, so the before/after row values cannot be
re-inspected from an artifact.

**Gaps:** no written report; no persisted migration evidence log; uppercase legacy rows were
verified through tests, not through a live legacy database.

---

### P8-02 — Bounded buffering, memory and backpressure
**Implementation evidence**
- `transport/batching.py:69-70` — `max_pending_records` 10 000, `max_pending_bytes` 32 MiB;
  `:100` `records_dropped`; drop-oldest eviction; `saturation()/is_saturated()`.
- `MultiTelemetryBatcher.flush_all(max_batches_per_type=…, )` chunk lists; `requeue` keeps
  original sequence numbers.
- `main.py` — backpressure sleep on saturation, chunked draining, batch/byte counters into health.
- `collectors/eventlog.py` — bounded seen-cache (50 000) and atomic bookmark save.

**Tests (9, names)**
`test_record_bound_is_enforced_on_every_add`, `test_byte_bound_is_enforced_independently_of_record_count`,
`test_flush_splits_a_backlog_into_bounded_chunks`, `test_flush_max_batches_limits_work_per_cycle`,
`test_requeue_respects_both_bounds_and_keeps_oldest_sequences`, `test_saturation_reports_the_fullest_dimension`,
`test_multi_batcher_exposes_totals_and_chunk_lists`, `test_estimate_record_bytes_has_a_floor`,
`test_event_seen_cache_is_bounded`. Plus 5 transport tests that assert failed batches are requeued
rather than lost (`test_send_batch_returns_false_and_requeues_on_failure`, etc.).

**Runtime**
`scripts/phase8_memory_stress.py` (15 s outage scenario) exists and was executed earlier in this
session; observed bounds held (≈10.6 MB for 10 000 records, max buffered 2 000 records, recovery
drain complete, transient RSS growth ≈4.5 MB). **No output file was captured**, so these numbers
are session observations rather than re-verifiable artifacts.

**Gaps:** the required buffering/backpressure document does not exist; memory-stress evidence is
not persisted; no long-duration (hours) soak evidence.

---

### P8-03 — Persistent / reset-aware health metrics
**Implementation evidence**
- `agent/src/sentinelwatch_agent/metrics_store.py` — versioned JSON state, atomic replace,
  debounced writes, corruption quarantine, `restart_count`, `first_started_at`.
- `health.py:159,237,296-314` — session counters mirrored into lifetime state;
  `get_transport_counters`, `get_lifetime_counters`, `get_health_metrics_payload`.
- `models/health.py` — `queue_bytes`, `records_dropped`, `records_acknowledged`.
- `main.py` — `_sync_transport_counters`, heartbeat `health_metrics` block with explicit
  `session` / `lifetime` split.

**Tests (13, names)**
`test_missing_state_file_starts_at_zero`, `test_lifetime_counters_survive_store_restart`,
`test_restart_count_increments_and_is_durable`, `test_corrupt_state_is_quarantined_and_never_blocks_startup`,
`test_non_object_state_is_quarantined`, `test_newer_state_version_keeps_known_counters`,
`test_negative_and_malformed_values_cannot_corrupt_counters`, `test_state_file_is_private_on_posix`,
`test_concurrent_updates_are_not_lost`, `test_session_counters_reset_but_lifetime_does_not`,
`test_heartbeat_metrics_block_is_explicit_and_serializable`, `test_monitor_without_store_is_memory_only`,
`test_reset_clears_lifetime_counters_but_keeps_identity`.

**Runtime evidence (file exists)**
`%TEMP%/sw_phase8_e2e_x7hwe7ni/agent-data/health_metrics.json`:
`batches_sent 13, records_acknowledged 552, records_dropped 0, restart_count 1`, with
`first_started_at`/`last_started_at`/`updated_at` timestamps. The E2E also read the same
lifetime block back from a heartbeat (`batches_sent 8, records_acknowledged 350` at that
point in the run), proving the values survive the round trip.

**Gaps:** no `AGENT_HEALTH_METRICS.md`; only one restart was exercised; no evidence for disk-full
or read-only-data-directory behaviour beyond the quarantine tests.

---

### P8-04 — PostgreSQL and database migration verification
**Implementation / evidence scripts**
- `scripts/verify_phase8_migrations.py` — fresh schema, metadata diff, populated-data
  normalisation, duplicate rejection, FK check, downgrade/re-upgrade.
- `scripts/phase8_postgres_schema_check.py` — compiles the metadata for PostgreSQL
  (reported: 19 tables, 22 JSONB, 57 `TIMESTAMP WITH TIME ZONE`, no SQLite-only syntax).
- `scripts/phase8_postgres_probe.py` — credential probe.
- `scripts/verify_phase7_migration.py` — earlier chain check.
- Alembic chain is linear and ends at `a8e2d5c41f77`.

**Tests**
No dedicated PostgreSQL test exists (it cannot run without a server). Migration consistency is
covered by `backend/tests/test_database_reliability.py` (3 tests in `TestMigrationConsistency`,
passing when the suite runs from `backend/`).

**Runtime**
SQLite paths were executed earlier in this session with the results recorded in the P8-06 report's
regression section (backend 428 passed). PostgreSQL **runtime is NOT TESTED**: a server listens on
5432 but every candidate credential failed (`InvalidPasswordError`) and `SW_PHASE8_POSTGRES_URL`
is unset; `psql` is unavailable. Compile-only schema evidence is all that exists.

**Gaps:** PostgreSQL runtime verification blocked by missing credentials; no
`POSTGRESQL_COMPATIBILITY_REPORT.md`; no `DATABASE_MIGRATION_VERIFICATION.md`; SQLite verification
output not persisted.

---

### P8-05 — Final operational readiness
**Implementation evidence**
- `frontend/src/components/ApiState.tsx` (`ApiErrorState`, `ApiEmptyState`, `ApiLoadingState`) and
  `frontend/src/pages/AIInvestigationPage.tsx` importing them.
- Tenant scoping in backend queries; E2E asserts cross-tenant invisibility.

**Tests**
- `backend/tests/test_phase8_tenant_isolation.py` — 3 tests:
  `test_cross_tenant_objects_are_invisible_and_not_found`,
  `test_foreign_alert_cannot_be_triaged_or_resolved`, `test_bulk_triage_ignores_foreign_ids`.
- `frontend/src/components/ApiState.test.tsx` — 7 tests.
- Full suites (observed this session): backend **428 passed**, frontend **42 passed**, typecheck
  clean, `npm run build` succeeded.

**Runtime**
Latest E2E run: `status: passed`, with
`second_tenant_agent_total 0`, `foreign_agent_detail_status 404`, `second_tenant_alert_total 0`,
`unauthenticated_agents_status 401`, `invalid_agent_token_status 401`,
`alert_lifecycle` triage/resolve/history all 200 and `audit_total 2`.

**Gaps**
- Elevated Windows Security-channel collection **NOT TESTED** — the newest agent log still shows
  `(1314, 'OpenEventLogW', 'A required privilege is not held by the client.')`; no elevation was
  used, so `WINDOWS_SECURITY_LOG_VERIFICATION.md` cannot be written as verified.
- Per-page live error-state checks were not performed for every page; only shared-component tests
  and the Phase 7 Dashboard/Alerts observations exist.
- `FINAL_FRONTEND_ERROR_STATE_MATRIX.md`, `MULTI_TENANT_ISOLATION_REPORT.md` and
  `WINDOWS_SECURITY_LOG_VERIFICATION.md` are missing.

---

### P8-06 — Circuit-breaker recovery latency and flush coordination
**Complete and verified**; see `PHASE_8_P8_06_CIRCUIT_BREAKER_RECOVERY_REPORT.md`.

Evidence artifacts that exist:
- `agent/tests/test_phase8_recovery.py` — 19 collected tests, all passing; full agent suite 180 passed.
- `scripts/phase8_p8_06_recovery_measurement.py` → `%TEMP%/phase8_p8_06_recovery_measurements.json`
  (legacy 60 250 ms vs current 15 578 ms to first accepted batch, 0 duplicates, 40/40 delivered).
- `scripts/phase8_e2e_verification.py` → `%TEMP%/sw_phase8_e2e_x7hwe7ni/evidence.json`
  (`status: passed`; post-restart lifetime counters increased, 0 dropped).
- Config documentation updated in `config/agent.yaml.example` and `agent/config/agent.yaml.example`.

---

## 4. Cross-workstream dependencies

```
P8-01 (canonical status + migration head a8e2d5c41f77)
  └── P8-04 (migration chain / schema verification depends on the status migration)
  └── P8-05 (agent freshness + tenant-scoped status reporting)

P8-02 (bounded buffers, chunked flush)
  └── P8-06 (flush loop drains those chunks; backoff/probe interaction)
  └── P8-03 (queue depth/bytes, records_dropped counters fed from the batcher)

P8-03 (persistent counters)
  └── P8-05 (heartbeat health block consumed by dashboard/agents API)
  └── P8-06 (measurement and E2E use lifetime counters as delivery proof)

P8-06 (recovery policy)
  └── P8-05 (E2E operational readiness includes post-outage recovery)
  └── P8-02 (documentation of flush settings must be reflected in the buffering doc)
```

Ordering constraint for remaining work: P8-01 must stay at the migration head before P8-04's
PostgreSQL run; P8-02's document must incorporate P8-06's `flush_*` / `circuit_reset_seconds`
settings; P8-05's final matrix depends on P8-03's lifetime counters and P8-06's recovery evidence.

---

## 5. Outstanding defects and unverified scenarios

**Functionally open / unverified**
1. **PostgreSQL runtime — NOT TESTED.** No credentials, no `psql`; only compile-time schema checks.
2. **Elevated Windows Security event-log collection — NOT TESTED.** Privilege error 1314 remains in
   the current agent log; System/Application channels work.
3. **Memory-stress numbers are not persisted** — the script exists, the run happened, but no
   artifact survives for re-inspection.
4. **Per-page frontend error states** beyond Dashboard/Alerts are component-tested only.
5. **Single-restart evidence only** for persisted metrics (multi-restart and crash-during-write are
   covered by tests, not by an observed runtime sequence).

**Documentation debt (all mandatory per the Phase 8 plan)**
`PHASE_8_OPERATIONAL_RELIABILITY_REPORT.md`, `AGENT_STATUS_NORMALIZATION.md`,
**`AGENT_BUFFERING_AND_BACKPRESSURE.md` (confirmed not created)**, `AGENT_HEALTH_METRICS.md`,
`POSTGRESQL_COMPATIBILITY_REPORT.md`, `DATABASE_MIGRATION_VERIFICATION.md`,
`MULTI_TENANT_ISOLATION_REPORT.md`, `WINDOWS_SECURITY_LOG_VERIFICATION.md`,
`FINAL_FRONTEND_ERROR_STATE_MATRIX.md`.

**Observed but out of scope for Phase 8** (recorded so they are not mistaken for regressions)
- `/api/v1/telemetry/processes` returns snapshot-window totals that fall to 0 once the newest
  snapshot is older than a few seconds, although 201 rows persist. Not investigated under P8-06.
- Running the backend suite from the repository root fails one pre-existing migration test that
  resolves `alembic/` relative to the working directory; from `backend/` it passes (428 passed).
- `backend/src/sentinelwatch_backend/models/rule.py` is deleted in the working tree — present as
  deleted in the preserved baseline, not a Phase 8 change.

---

## 6. Git preservation comparison

| Check | Result |
|---|---|
| Branch | `main` (unchanged) |
| HEAD | `e3cce92d24a7aa4550ffd175d6da959f349b3816` (unchanged) |
| Baseline snapshot | 113 entries (`%TEMP%/phase8_status_pre.txt`, preserved from the start of Phase 8) |
| Current status entries | 137 — 70 modified, 66 untracked, 1 deleted |
| Baseline paths now missing | **0** |
| New paths since baseline | 24 (Phase 8 / P8-06 source, tests, scripts, and the two Phase 8 reports) |
| Destructive Git operations | none performed |

**Conclusion:** no baseline work has disappeared. All 113 paths that existed before Phase 8
began are still present with the same status class (modified/untracked/deleted), and every
addition is attributable to Phase 8 implementation, tests, evidence scripts, or reports.

---

## 7. Verdict summary

| Workstream | Verdict | Blocking issue |
|---|---|---|
| P8-01 | **PARTIALLY COMPLETE** | Missing `AGENT_STATUS_NORMALIZATION.md`; migration evidence log not persisted |
| P8-02 | **PARTIALLY COMPLETE** | Missing `AGENT_BUFFERING_AND_BACKPRESSURE.md`; stress output not persisted |
| P8-03 | **PARTIALLY COMPLETE** | Missing `AGENT_HEALTH_METRICS.md`; only single-restart runtime evidence |
| P8-04 | **PARTIALLY COMPLETE** | PostgreSQL runtime **NOT TESTED** (no credentials); both reports missing |
| P8-05 | **PARTIALLY COMPLETE** | Elevated Security log **NOT TESTED**; three reports missing; per-page live checks incomplete |
| P8-06 | **COMPLETE AND VERIFIED** | None (disclosed stub-based timing limitation only) |

**Phase 8 overall: PARTIALLY COMPLETE** — all six workstreams have implementation and tests, but
five lack their required documentation and two mandatory runtime verifications (PostgreSQL,
elevated Security channel) remain untested.

---

## 8. Recommended next workstream

**Primary recommendation: close P8-04's PostgreSQL runtime verification.**
It is the only acceptance criterion blocked purely by missing environment access, it is a
prerequisite for claiming schema portability, and it needs a concrete input from the operator
(`SW_PHASE8_POSTGRES_URL` with a working role, or a disposable local database where the current
OS user can create one).

**Immediately before or alongside it:** write the nine missing documents from the existing
evidence (P8-06 is the template), starting with `AGENT_BUFFERING_AND_BACKPRESSURE.md` so it records
the P8-06 `circuit_reset_seconds` / `flush_*` settings, then
`PHASE_8_OPERATIONAL_RELIABILITY_REPORT.md` as the consolidated verdict. This is low risk and
converts five PARTIALLY COMPLETE verdicts into documentation-complete ones.

**Deferred:** elevated Windows Security-channel verification (requires administrator approval and
is an environment constraint, not a code change).

No fixes were made and no further work was started.
