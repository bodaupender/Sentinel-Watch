# PHASE 8 — OPERATIONAL RELIABILITY REPORT

**Date:** 2026-11-29 (implementation and execution evidence from 2026-11-28)
**Branch / HEAD:** `main` / `e3cce92d24a7aa4550ffd175d6da959f349b3816` (unchanged)
**Phase status:** **PARTIALLY COMPLETE — Phase 8 is NOT complete.**

Documentation-only phase: this report consolidates existing evidence. No application source,
tests, migrations or configuration were modified, and nothing was committed, pushed, reset,
checked out, cleaned or deployed.

Status labels: **IMPLEMENTED**, **TESTED**, **RUNTIME VERIFIED**, **NOT TESTED**, **BLOCKED**,
**KNOWN LIMITATION**.

---

## 1. Verdict

All six Phase 8 workstreams have implementation and automated tests. P8-06 is complete and
verified, including before/after measurement. P8-01 through P8-05 are **partially complete**:

* their required documentation was missing until this documentation phase (now written), and
* two mandatory runtime verifications remain **NOT TESTED**:
  1. PostgreSQL migration/runtime compatibility — **BLOCKED** on credentials,
  2. elevated Windows Security-channel collection — **NOT TESTED** (no elevation used).

In addition, two evidence artifacts were never persisted (memory-stress output; the original
populated-migration console output — the latter has since been re-run and captured), and the
frontend error states beyond Dashboard/Alerts/Alert-details have only shared-component tests.

## 2. Workstream status

| Workstream | Verdict | Implementation | Tests | Runtime | Report |
|---|---|---|---|---|---|
| P8-01 Agent status normalization | **PARTIALLY COMPLETE** | canonical enum + tolerant `TypeDecorator` + data migration, head `a8e2d5c41f77` | 6 tests | live agent reported `online`; populated migration normalises upper/lower/stale/unknown | `AGENT_STATUS_NORMALIZATION.md` |
| P8-02 Bounded buffering, memory, backpressure | **PARTIALLY COMPLETE** | dual bounds, drop-oldest counters, chunked flush, saturation backpressure | 9 buffering + 5 transport tests | real-agent recovery delivered 350 records, 0 dropped; stub measurement; memory-stress output not persisted | `AGENT_BUFFERING_AND_BACKPRESSURE.md` |
| P8-03 Persistent/reset-aware health metrics | **PARTIALLY COMPLETE** | session vs lifetime counters, atomic JSON store, heartbeat block | 13 tests | persisted artifact shows lifetime totals and `restart_count: 1` | `AGENT_HEALTH_METRICS.md` |
| P8-04 PostgreSQL and migration verification | **PARTIALLY COMPLETE** | migration chain, status migration, PG schema compilation | backend suite (migration consistency) | SQLite fresh + populated verified (exit 0); **PostgreSQL NOT TESTED** | `POSTGRESQL_COMPATIBILITY_REPORT.md`, `DATABASE_MIGRATION_VERIFICATION.md` |
| P8-05 Final operational readiness | **PARTIALLY COMPLETE** | shared API states, tenant scoping, E2E flow | 3 tenant + 7 ApiState tests | E2E passed (tenants 0/404/0, auth 401/401, alert lifecycle 200s); **elevated Security log NOT TESTED** | `MULTI_TENANT_ISOLATION_REPORT.md`, `WINDOWS_SECURITY_LOG_VERIFICATION.md`, `FINAL_FRONTEND_ERROR_STATE_MATRIX.md` |
| P8-06 Circuit-breaker recovery | **COMPLETE AND VERIFIED** | configurable bounded probe, recovery signal, breaker state-machine fixes, bounded flush backoff | 19 tests | 60.25 s → 15.58 s first accepted batch; real-agent E2E delivery | `PHASE_8_P8_06_CIRCUIT_BREAKER_RECOVERY_REPORT.md` |

## 3. Test results (actual, with sources)

| Suite | Result | Source |
|---|---|---|
| Agent (`cd agent && .venv/Scripts/python.exe -m pytest -q`) | **180 passed** in 10.24 s | P8-06 report §6 (2026-11-28) |
| Backend (`cd backend && python -m pytest tests -q`) | **428 passed** in 2 m 13 s | P8-06 report §6 (2026-11-28) |
| Frontend (`npm run typecheck`, `npm run test:run`, `npm run build`) | typecheck clean, **42 passed**, build succeeded | P8-06 report §6 (2026-11-28) |
| Phase 8 agent tests | 46 collected: buffering 9, metrics 13, transport 5, recovery 19 | test files |
| Phase 8 backend tests | 9: agent status 6, tenant isolation 3 | test files |
| Migration verification (SQLite, re-run this phase) | exit 0, `status: passed`, fresh metadata diff 0, populated normalisation + reversible | `%TEMP%/p8docs_migration_verify.json` |
| E2E (`python scripts/phase8_e2e_verification.py`) | `status: passed` | `%TEMP%/sw_phase8_e2e_x7hwe7ni/evidence.json` |
| Recovery measurement (stub) | legacy 60 250 ms vs current 15 578 ms; 40/40 delivered; 0 duplicates | `%TEMP%/phase8_p8_06_recovery_measurements.json` |

Caveat on the suite results: they were executed in the P8-06 session against the current source and
were **not re-run** during this documentation-only phase. The working tree has changed since only
by added documentation files, which are not imported by any suite.

## 4. Runtime evidence index

| Artifact | What it proves |
|---|---|
| `%TEMP%/sw_phase8_e2e_x7hwe7ni/evidence.json` | Full E2E: bootstrap, ingestion validation (accept/duplicate/reject), tenant isolation, real-agent registration (`online`), backend-outage recovery (`records_acknowledged` 350, dropped 0), alert triage/resolve/history, audit |
| `%TEMP%/sw_phase8_e2e_x7hwe7ni/agent-data/health_metrics.json` | Durable lifetime counters (`batches_sent 13`, `records_acknowledged 552`, `records_dropped 0`, `restart_count 1`) |
| `%TEMP%/sw_phase8_e2e_x7hwe7ni/agent.log` | Event-log channel errors (Security 1314 repeated), collection summaries, post-restart `batch_sent` |
| `%TEMP%/phase8_p8_06_recovery_measurements.json` | Controlled recovery-time comparison |
| `%TEMP%/p8docs_migration_verify.json` | Fresh/populated SQLite migration results and the PostgreSQL NOT TESTED reason |
| `agent/tests/test_phase8_*.py`, `backend/tests/test_phase8_*.py` | Executable test definitions for the claims above |

## 5. Operational evidence: what a running system did

From the Phase 8 E2E run (2026-11-28T10:29:33Z → 10:30:26Z, backend on `127.0.0.1:25675`,
temporary SQLite database, real Windows agent, 5 s probe floor):

* **Ingestion:** valid process record accepted, alerts created; the same record replayed counted as
  a duplicate (dedup working); invalid PID and non-ISO timestamp rejected with field-level reasons;
  service, startup and event-log payloads accepted.
* **Agent presence:** real agent registered, reported `online`, heartbeat carried the
  `health_metrics` block.
* **Outage:** backend stopped and observed down; agent kept running.
* **Recovery:** after backend restart, backend-acknowledged lifetime counters moved from all zeros
  to `batches_sent 8`, `records_acknowledged 350`, `records_dropped 0`; agent log shows
  `batch_sent` after the restart.
* **Alert lifecycle:** triage 200, resolve 200, history 200, 2 audit entries.
* **Tenant/auth:** second tenant sees 0 agents, 0 alerts, foreign detail 404; unauthenticated and
  invalid-token requests 401.

## 6. Outstanding blockers

1. **PostgreSQL runtime — BLOCKED.** A server listens on 127.0.0.1:5432 but no credential candidate
   connects, no `psql` client is installed, and `SW_PHASE8_POSTGRES_URL` is unset. Until an isolated
   test database is provided, no PostgreSQL migration, JSONB, timestamptz, index or FK behaviour can
   be claimed.
2. **Elevated Windows Security-channel collection — NOT TESTED.** The agent ran unelevated and
   logged `(1314, 'OpenEventLogW', 'A required privilege is not held by the client.')` on every
   poll. Verification needs `Event Log Readers` membership or administrative execution; it was not
   performed and no successful elevated collection is claimed.

## 7. Outstanding limitations (not blockers)

1. **No persisted memory-stress artifact.** `scripts/phase8_memory_stress.py` exists; its earlier
   session output was not saved. The measured bounds are recorded in
   `AGENT_BUFFERING_AND_BACKPRESSURE.md` as session observations only.
2. **Page-level frontend error states.** Only Dashboard, Alerts and Alert details were runtime
   checked (Phase 7 build). Twelve data-driven pages rely on shared-component tests; there is no
   page-level test harness and no automated guard that `placeholderData` stays removed.
3. **Recovery measurement is stub-based.** No TLS/auth/latency; one run per scenario. The real-agent
   E2E corroborates direction at ~10 s granularity.
4. **Tenant isolation coverage is partial** (agents/alerts/bulk triage). Telemetry, rules, reports,
   audit and enrollment tokens have no dedicated cross-tenant test.
5. **Migration scale/lock behaviour untested.** The populated fixture has four agents; no timing or
   concurrency measurement.
6. **Process-snapshot counter (pre-existing).** `/api/v1/telemetry/processes` reported `total: 0`
   once the newest snapshot aged, despite 201 persisted rows. Recorded informationally in the E2E;
   not investigated in Phase 8.
7. **Frontend data defect residual.** The Phase 7 dashboard "Online Endpoints"/"Endpoint Health"
   cards were not visually re-verified after the status normalisation.
8. **Orphan component.** `frontend/src/pages/RulesPage.tsx` is unrouted and does not use `ApiState`.

## 8. Cross-workstream dependencies

* P8-01's status migration is the Alembic head that P8-04 verifies.
* P8-02's bounded buffers are drained by P8-06's flush loop; P8-03 counts what that loop does.
* P8-06's lifetime counters are the delivery proof used by P8-05's E2E recovery assertion.
* P8-03's heartbeat block is consumed by the agents API/dashboard surface in P8-05.

## 9. What must still happen before Phase 8 can be declared complete

| Item | Type |
|---|---|
| Run the full Alembic chain + populated-data checks on PostgreSQL | Blocked (credentials) |
| Verify elevated Security-channel read and bookmark behaviour | Not tested (privileges) |
| Persist a memory-stress run to a file and reference it | Easy follow-up |
| Exercise each data page's error/empty/loading state against a stopped backend, or add page tests | Follow-up |
| Re-run the three suites and record fresh results in the final report | Follow-up (results above are from the P8-06 session) |
| Visually confirm dashboard presence cards after normalisation | Follow-up |

## 10. Recommendation

Do not start Phase 9 or new features. The highest-value next step is **P8-04 PostgreSQL runtime
verification**, which needs an isolated database URL from the operator and unlocks both P8-04
documents from "NOT TESTED" to verified. The second is the **elevated Security-channel run**, which
needs administrator approval. Both are environment-gated, not code-gated; no source change is
expected for either.

## 11. Document index

| Document | Contents |
|---|---|
| `PHASE_8_PROGRESS_AND_EVIDENCE_MATRIX.md` | Read-only progress review before documentation |
| `PHASE_8_P8_06_CIRCUIT_BREAKER_RECOVERY_REPORT.md` | P8-06 root cause, fixes, 19 tests, measurement, git snapshot |
| `AGENT_STATUS_NORMALIZATION.md` | Canonical statuses, migration, head, tests, runtime evidence |
| `AGENT_BUFFERING_AND_BACKPRESSURE.md` | Limits, backpressure, outage/recovery, P8-06 settings, measurements |
| `AGENT_HEALTH_METRICS.md` | Session/lifetime counters, persistence, artifact values, tests |
| `POSTGRESQL_COMPATIBILITY_REPORT.md` | SQLite results; PostgreSQL NOT TESTED and why |
| `DATABASE_MIGRATION_VERIFICATION.md` | Fresh vs populated SQLite evidence; PostgreSQL gap |
| `MULTI_TENANT_ISOLATION_REPORT.md` | 3 tests + E2E isolation/auth evidence and limits |
| `WINDOWS_SECURITY_LOG_VERIFICATION.md` | Error 1314, Security channel NOT TESTED |
| `FINAL_FRONTEND_ERROR_STATE_MATRIX.md` | Per-page states, shared-component vs runtime evidence |
| `PHASE_8_DOCUMENTATION_COMPLETION_REPORT.md` | Documentation phase record and git preservation |
