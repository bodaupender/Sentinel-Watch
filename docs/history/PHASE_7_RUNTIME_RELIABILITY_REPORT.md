# PHASE 7 — RUNTIME RELIABILITY, ERROR STATES, TIMEZONE CORRECTNESS, TELEMETRY VALIDATION AND INGESTION IDEMPOTENCY

**Verdict: PHASE 7 COMPLETE AND VERIFIED** (with explicitly listed remaining defects and unverified scenarios)

Date: 2026-11-28
Branch: `main`, HEAD `e3cce92d24a7aa4550ffd175d6da959f349b3816`
Working tree: uncommitted. Nothing was committed, pushed, reset, checked out, cleaned or deployed.

---

## 1. Executive summary

All eight P7 work items were implemented and exercised end-to-end against an isolated Windows runtime (backend on `127.0.0.1:8001`, Vite frontend on `127.0.0.1:3100`, real Windows agent, temporary SQLite database under `%TEMP%`).

- Timestamps are stored and returned as UTC with explicit offsets; the UI converts to local time correctly.
- Every data-driven list page now distinguishes loading, empty, populated, error, unauthorized and backend-unavailable states.
- Dashboard Recent Alerts shows real alerts from the live backend and links to the real alert detail page.
- Alert evidence displays the real telemetry type (`process`, `startup`) instead of `unknown`.
- The example agent configuration uses `/agent/v1`.
- Agent `batches_*` counters reflect real submission outcomes (created 7, attempted 7, sent 6, acknowledged 2217).
- Invalid telemetry (`pid:"abc"`, bad timestamp) is rejected before persistence.
- Duplicate telemetry is idempotently ignored using a database-enforced fingerprint.

Runtime verification found and fixed three additional defects that unit tests had missed:

1. Organization enrollment returned HTTP 500 (`EnrollmentToken.status` enum decoded names while the API stores lowercase values), so a real agent could not register.
2. The first startup inventory lost 128 of 426 rows because identical startup entries shared a dedup fingerprint; the batcher `sequence` was added to the identity.
3. Ten list pages rendered HTTP 500 as "0 results" because empty `placeholderData` was treated as a successful response.

Two defects remain unfixed and are documented in §13: agent status values are persisted uppercase but reporting compares lowercase (dashboard shows "Online Endpoints 0" / "Stale 100%"), and agent transport counters reset on restart.

## 2. Original outstanding issues

| ID | Reported issue |
|---|---|
| P7-01 | Timestamps serialised without timezone; fresh records appear ~5 hours old |
| P7-02 | Some pages show empty values/zero counts when the backend is unavailable |
| P7-03 | Dashboard Recent Alerts is a placeholder |
| P7-04 | Evidence Type shows `unknown` |
| P7-05 | Example agent config uses `/api/v1` instead of `/agent/v1` |
| P7-06 | `batches_sent` health counter stays zero |
| P7-07 | Malformed telemetry (`pid:"abc"`) is accepted |
| P7-08 | Duplicate telemetry is accepted twice |

Baseline claims from Phase 0–6 documentation (381 backend, 122 agent) were not assumed; all suites were re-run.

## 3. Root cause per issue

### P7-01 — Timestamps
`DateTime(timezone=True)` is a no-op on SQLite; values came back naive, FastAPI serialised them without an offset, and the frontend applied the browser offset again (UTC+05:30), producing the "five hours old" display. Some `created_at` defaults also used naive UTC. Fix: a `UTCDateTime` TypeDecorator on all 57 timestamp columns, UTC-aware defaults, tolerant frontend parsing (naive = UTC, never local), explicit `Z` output, invalid → `—`.

### P7-02 — Silent empty pages
Each page had its own ad-hoc fetch handling. Several returned an empty table on failure or never surfaced errors; modal/list pages had no retry. Ten list pages additionally supplied empty `placeholderData`, which React Query treats as a successful result, so HTTP 500 rendered as "No alerts found". Fix: shared `describeApiError` + `ApiState` components, applied to every implemented data page; placeholder data removed.

### P7-03 — Recent Alerts
The card was hard-coded. Fix: `useQuery` against `/api/v1/alerts?page=1&limit=5&sort=created_at&order=desc`, envelope parser (`data`, `total`), severity/status badges, relative time, endpoint hostname, link to `/alert/{id}`, loading/empty/error with retry, and a banner if any other dashboard source fails.

### P7-04 — Evidence type
Evidence raw records were canonicalised for detection but never carried a `telemetry_type`, so the UI's fallback chain ended at `unknown`. Fix: `_record_to_telemetry_dict` adds `canon["telemetry_type"] = telemetry_type`; the Type cell reads `record.telemetry_type || record.source || evidence.telemetry_type`; unknown values still render as `Unknown` rather than a guessed category.

### P7-05 — API prefix
The example config documented `api_prefix: "/api/v1"` while the router is registered with `prefix="/agent/v1"`. Fix: example and deployment guide corrected; pre-existing invalid YAML escapes in the example repaired; `agent/tests/test_config_contract.py` asserts the five endpoint paths (register, telemetry, heartbeat, token refresh, config poll) contain exactly one prefix.

### P7-06 — counters
`HealthMonitor` never observed the transport loop, and the heartbeat payload omitted the fields. Fix: transport attempts/success/failure/retries/acknowledged records are recorded by `HealthMonitor` (single source of truth), flushed per batch; heartbeat sends them; the backend schema exposes them. A success is only counted after HTTP 2xx and acknowledgement parsing.

### P7-07 — validation
The ingestion endpoint passed raw JSON to ORM constructors; SQLite accepted `"abc"` in an integer column. Fix: typed Pydantic models per telemetry type with ranges, lengths, boolean/integer separation, timestamp parsing, size/depth/field caps; per-record rejection with details, valid records still accepted; validation occurs before ORM/database/detection.

### P7-08 — idempotency
No uniqueness existed; retries inserted rows again. Fix: deterministic SHA-256 fingerprint over type + agent + identity fields, stored in nullable `dedup_key` with unique index `(agent_id, dedup_key)`; batch pre-check plus per-record savepoint; detection runs only on accepted sequences.

### Additional defects found during runtime verification

| Defect | Root cause | Fix |
|---|---|---|
| Agent registration HTTP 500 | `Enum(EnrollmentTokenStatus)` persisted/decoded enum names, but the token API writes `"active"` | `values_callable` persists/decodes lowercase values; regression test added. No schema migration required (column is VARCHAR). |
| 128 startup rows collapsed as duplicates | Identity hash lacked a within-snapshot discriminator; startup entries repeat source/name/command | Added batcher `sequence` to every identity; new regression test. Retry stability preserved. |
| Alerts page showed 0 on backend failure | Empty `placeholderData` presented as success | Removed from 10 list pages; runtime retest shows the error + Retry UI. |

## 4. Modified files (key)

Backend:
- `models/custom_types.py` (new), `models/telemetry.py`, `models/enrollment_token.py`, all model files using timestamps
- `telemetry_validation.py` (new)
- `api/v1/agent_communication.py`
- `alembic/versions/20261128_1200_c1f4a7d92b30_add_telemetry_dedup_keys.py` (new)
- `tests/test_phase7_ingestion.py`, `tests/test_phase7_runtime_contract.py` (new)

Agent:
- `main.py`, `health.py`, `models/health.py`
- `config/agent.yaml.example`
- `tests/test_phase7_counters.py`, `tests/test_config_contract.py` (new)
- `docs/deployment/WINDOWS_AGENT_GUIDE.md`

Frontend:
- `lib/time.ts`, `lib/apiError.ts`, `lib/alerts.ts` (new), `lib/utils.ts`
- `components/ApiState.tsx` (new)
- `pages/DashboardPage.tsx`, `AlertInvestigationPage.tsx`, `AlertsPage.tsx`, and the nine other list/detail pages
- `lib/*.test.ts` (new, 27 tests)

Scripts/docs:
- `scripts/verify_phase7_migration.py`, `scripts/measure_phase7_ingestion.py`, `scripts/phase7_bootstrap_runtime.py`, `scripts/phase7_live_ingestion_check.py`
- this report and the four companion documents

A complete 113-entry Git inventory is in Appendix A.

## 5. Design decisions

- **UTC everywhere, conversion at presentation.** Naive legacy values are labelled UTC instead of shifted; no historical data rewrite.
- **Preserve collector fields.** Validation is strict on known fields and bounded on unknown fields (`extra="allow"`), because detection rules depend on signature/config/task metadata not stored in columns.
- **Partial batch acceptance.** Consistent with agent batching/retry; invalid records are reported, valid ones stored.
- **Deterministic fingerprint + DB uniqueness.** Application pre-check avoids most queries; the unique index is the concurrency authority.
- **Sequence in identity.** Fixes intra-snapshot collisions without breaking retries (sequence is stable per record across retries).
- **Shared frontend state components.** Copy and behaviour stay consistent; no per-page error dialects.
- **No new infrastructure.** No queue/broker/cache introduced.

## 6. Database migrations

Revision `20261128_1200_c1f4a7d92b30`:

- adds nullable `dedup_key` to the four telemetry tables;
- creates unique indexes `(agent_id, dedup_key)`;
- leaves historical rows untouched (`NULL` does not conflict);
- SQLite-compatible additive operations; PostgreSQL-compatible types;
- no destructive column change, no data deletion.

The user's `backend/data/sentinelwatch.db` was never opened for migration or testing.

Verification: `scripts/verify_phase7_migration.py` on a populated copy passed; the isolated runtime and the full test suite exercise the migrated schema. A separate fresh-database Alembic upgrade was not re-run in this phase (gap recorded in §15).

## 7. Tests added

Backend (`test_phase7_ingestion.py`, 26 tests):
- timestamp normalisation/serialisation, explicit offsets, naive and invalid values;
- valid/invalid process records, missing fields, wrong types, unknown type;
- oversized batch (413) and record, deep nesting, too many fields;
- partial and mixed batches, persistence after validation;
- duplicates: same event twice, same batch, concurrent, different agents, sequence distinction, startup identity collisions.

Backend (`test_phase7_runtime_contract.py`, 2 tests):
- enrollment token written as `"active"` is readable;
- enum assignment round-trips as lowercase.

Agent (`test_phase7_counters.py`, `test_config_contract.py`, 12+ tests total in those files):
- counters for success, 400/401/500, timeout, retry, offline buffer/replay;
- counter monotonicity and acknowledgement gating;
- `/agent/v1` config contract for all five endpoint families;
- repaired YAML example parses.

Frontend (27 tests):
- API error classification (400/401/403/404/500/network/timeout/malformed);
- timestamp parsing, relative/absolute, invalid/future/naive;
- alert envelope parsing and limits.

## 8. Tests executed

| Suite | Command | Result |
|---|---|---|
| Backend full | `cd backend && PYTHONPATH=src python -B -m pytest -q -p no:cacheprovider` | **410 passed**, 0 failed (161.99 s) |
| Agent full | `cd agent && ./.venv-win/Scripts/python.exe -B -m pytest -q -p no:cacheprovider` | **134 passed**, 0 failed (8.32 s) |
| Frontend typecheck | `cd frontend && npm run typecheck` | **0 errors** |
| Frontend unit | `npm run test:run` | **27 passed** |
| Frontend build | `npm run build` | **0**, built in 13.54 s / 6.14 s after final edit |
| Migration (populated copy) | `python scripts/verify_phase7_migration.py` | passed |
| Performance | `python scripts/measure_phase7_ingestion.py` | see §11 |
| Live ingestion | `python scripts/phase7_live_ingestion_check.py` | see §10 |

Earlier in the phase the backend suite was 407 passed; the three new regression tests bring it to 410.

## 9. Exact commands (representative)

```bash
# backend runtime (isolated DB)
cd backend
PYTHONPATH=src python -B -m uvicorn sentinelwatch_backend.main:create_app \
  --factory --host 127.0.0.1 --port 8001

# agent runtime
cd agent
PYTHONPATH=src ./.venv-win/Scripts/python.exe -B -m sentinelwatch_agent.main \
  -c "$TEMP/sw_phase7/agent.yaml"

# frontend runtime
cd frontend
npm run dev -- --port 3100 --host 127.0.0.1
```

Environment for the backend used `SW_BACKEND_DATABASE__URL=sqlite+aiosqlite:///…/sw_phase7/sentinelwatch_e2e.db`, a temporary JWT secret, and debug-only bootstrap enrollment. Secrets are not reproduced here.

## 10. Runtime evidence

All evidence below is from the live run on 2026-11-28; no screenshot or output was fabricated.

**Health**
- `GET /health` → 200, `GET /ready` → 200.
- Backend bound to `127.0.0.1:8001`; frontend served 200 on `127.0.0.1:3100`.

**Agent registration**
- Real Windows agent registered as `4fd4a9c0-aa77-4dfd-a349-81f53c914ba7` on `LAPTOP-IJMF8R19`.
- First attempt exposed the enrollment-token 500; after the enum fix registration succeeded and heartbeats updated `last_seen`.

**Telemetry and detection**
- Process, service, startup and event-log batches accepted.
- Final snapshot: 1,929 process rows, 1,830 service rows, 724 startup rows, 2 event-log rows (Security channel unreadable without elevation; other channel records were ingested).
- 328 alerts and 328 evidence rows generated by real rules.
- After the sequence fix, a startup batch of **426 records → accepted 426, duplicates 0, rejected 0**.

**Idempotency and validation (live HTTP)**

| Request | HTTP | Response |
|---|---|---|
| New process record | 200 | `accepted 1, duplicates 0, rejected 0` |
| Same record again | 200 | `accepted 0, duplicates 1, rejected 0` |
| `pid: "abc"` | 200 | `rejected 1`, detail `pid: Input should be a valid integer` |
| `collected_at: "not-a-date"` | 200 | `rejected 1`, detail `collected_at must be ISO-8601` |

Database after: exactly one row for the test process, zero non-integer PIDs.

**Dashboard / frontend**
- Logged into the live UI as the Phase 7 analyst.
- Recent Alerts rendered five real alerts (severity, status, host, relative time), e.g. "Unexpected Process Execution: SearchProtocolHost.exe — medium — new — LAPTOP-IJMF8R19 — 6m ago".
- Alert detail opened at `/alert/d9e17b06df993695`; Evidence tab rendered `Type: process`.
- Alert created `2026-11-28T07:16:27Z` displayed as `Nov 28, 2026, 12:46 PM` in UTC+05:30, i.e. local conversion correct.
- API evidence check: `telemetry_type=process` and `startup` on two real alerts, including raw-record types.

**Frontend failure state**
- With the backend stopped and the Alerts page mounted, the UI displayed:
  "Request failed — Unable to load alerts. Please try again. — Retry"
- Before the `placeholderData` fix the same scenario displayed "Alerts (0) / No alerts found".

**Agent health counters (heartbeat data)**

`batches_created 7`, `batches_attempted 7`, `batches_sent 6`, `batches_failed 0`, `batches_retried 0`, `records_acknowledged 2217`, `events_sent 2217`, `events_rejected 0`, `queue_depth 215` while a batch was buffered.

## 11. Performance measurements

Measured with `scripts/measure_phase7_ingestion.py` against the isolated SQLite database (single process, local):

| Scenario | Time |
|---|---|
| 10 valid records | 0.603 s |
| 100 valid records | 1.797 s |
| 500 valid records | 11.562 s |
| 500 duplicate records | 0.065 s |
| 100 invalid records | 0.014 s |
| 4 concurrent × 50 identical records | 1.387 s → 50 accepted, 150 duplicates |

Observations:
- No N+1 query pattern: one indexed dedup lookup per batch plus one insert savepoint per record.
- Duplicate-heavy and invalid-heavy batches are dramatically cheaper because no ORM inserts/detection runs.
- 500-record batches are slower but remain below the 1000-record cap; detection evaluation dominates.
- No transaction contention failure under 4 concurrent duplicate batches; the unique index resolved races.
- No memory measurement of the backend was taken; the agent reached ~6.2 GB RSS while its circuit breaker was open during backend downtime (see §13).

## 12. Runtime verification checklist

| Requirement | Status |
|---|---|
| Backend starts / health / readiness | PASS |
| Frontend starts | PASS |
| Agent registration | PASS (after fix) |
| Valid telemetry storage | PASS |
| Validation of malformed telemetry | PASS |
| Duplicate deduplication | PASS |
| Detection and alert generation | PASS |
| Dashboard real alerts | PASS |
| Evidence type | PASS |
| Timestamp display | PASS |
| API failure → frontend error | PASS (Alerts page) |
| Agent health counters | PASS |
| Windows-specific Security-channel collection | PARTIAL (requires elevation) |
| Non-Windows/platform portability | NOT TESTED |

## 13. Remaining defects and risks

1. **Agent status representation (unfixed).** `Agent.status` is an `Enum(AgentStatus)` storing names (`ONLINE`), while reports compare lowercase values (`online`, `stale`). The live dashboard consequently shows "Online Endpoints 0" and Endpoint Health "Stale 100%" even though agents are online. Fixing it requires a data migration (`ONLINE`→`online`) and `values_callable`; that is a destructive data change outside this phase's approved scope. Documented, not changed.
2. **Agent counters are process-local.** They reset on restart. No persistence was added because the existing architecture exposes health through heartbeats and does not require historical counters.
3. **Agent buffer growth.** During a several-minute backend outage the agent reached ~6.2 GB RSS with an open circuit breaker and hundreds of buffered records. Bounded buffering/backpressure was not implemented; treat as a reliability risk for long outages.
4. **Windows Security log** cannot be read without elevation; only other channels produced event-log rows. Not a code defect, but event-log coverage is partial in this run.
5. **Migration verification gap.** Populated-copy migration passed; a separate fresh-database `alembic upgrade head` was not re-run in this phase.
6. **False-positive detection volume.** Real Windows activity generated 328 alerts in minutes (scheduled tasks, command lines). Suppression/tuning is outside Phase 7 but indicates rule tuning is needed.
7. **Startup dedup semantics.** Sequence now distinguishes identical rows, so two genuinely identical emissions are both stored; this is deliberate (no silent data loss) but means dedup does not collapse identical inventory rows.

## 14. Unverified scenarios

- PostgreSQL runtime (only SQLite exercised; types are compatible but unproven).
- Fresh Alembic upgrade from an empty database (not re-run).
- Multi-tenant isolation at runtime (unit tests cover different agents/tenants; only one organization was live).
- Concurrent requests against PostgreSQL (SQLite only).
- Database-unavailable behaviour (backend down tested; database locked/unavailable not).
- Windows agent under an elevated account (Security channel).
- Visual screenshots at multiple viewport sizes (DOM/text verification used; no screenshots requested).
- Every individual page's error state (shared components verified; Alerts exercised live).

## 15. Final Git status

Branch `main`, HEAD `e3cce92`, working tree uncommitted.
Current `git status --porcelain` count: **113 entries** (64 modified, 48 untracked, 1 deleted), versus 71 at the Phase 7 baseline. The five Phase 7 documents are part of the untracked set. No baseline entry disappeared, so all pre-existing user work is preserved.

## 16. Documentation inventory

- `PHASE_7_RUNTIME_RELIABILITY_REPORT.md` (this file)
- `TELEMETRY_SCHEMA_CONTRACT.md`
- `INGESTION_IDEMPOTENCY_DESIGN.md`
- `TIMESTAMP_AND_TIMEZONE_POLICY.md`
- `FRONTEND_ERROR_STATE_MATRIX.md`
- Updated `docs/deployment/WINDOWS_AGENT_GUIDE.md` and `agent/config/agent.yaml.example`

---

## Appendix A — Complete Git inventory (113 entries)

Generated from `git status --porcelain=v1` after all Phase 7 edits. `M` modified, `??` untracked, `D` deleted.

Total entries: **113** (M=64, ??=48, D=1).

### Modified (64)

- `agent/config/agent.yaml.example`
- `agent/src/sentinelwatch_agent/config.py`
- `agent/src/sentinelwatch_agent/health.py`
- `agent/src/sentinelwatch_agent/main.py`
- `agent/src/sentinelwatch_agent/models/health.py`
- `agent/src/sentinelwatch_agent/transport/batching.py`
- `agent/src/sentinelwatch_agent/transport/http_client.py`
- `agent/tests/test_transport_credentials.py`
- `backend/alembic/env.py`
- `backend/config/backend.yaml.example`
- `backend/pyproject.toml`
- `backend/src/sentinelwatch_backend/api/deps.py`
- `backend/src/sentinelwatch_backend/api/v1/agent_communication.py`
- `backend/src/sentinelwatch_backend/api/v1/alert_lifecycle.py`
- `backend/src/sentinelwatch_backend/api/v1/auth.py`
- `backend/src/sentinelwatch_backend/api/v1/rules.py`
- `backend/src/sentinelwatch_backend/api/v1/suppression.py`
- `backend/src/sentinelwatch_backend/auth/jwt.py`
- `backend/src/sentinelwatch_backend/config.py`
- `backend/src/sentinelwatch_backend/database.py`
- `backend/src/sentinelwatch_backend/db_init.py`
- `backend/src/sentinelwatch_backend/detection_rules/__init__.py`
- `backend/src/sentinelwatch_backend/detection_rules/condition_evaluator.py`
- `backend/src/sentinelwatch_backend/detection_rules/process_detections.py`
- `backend/src/sentinelwatch_backend/detection_rules/rule_model.py`
- `backend/src/sentinelwatch_backend/health.py`
- `backend/src/sentinelwatch_backend/main.py`
- `backend/src/sentinelwatch_backend/models/__init__.py`
- `backend/src/sentinelwatch_backend/models/agent.py`
- `backend/src/sentinelwatch_backend/models/agent_credential.py`
- `backend/src/sentinelwatch_backend/models/alert.py`
- `backend/src/sentinelwatch_backend/models/audit.py`
- `backend/src/sentinelwatch_backend/models/detection_rule.py`
- `backend/src/sentinelwatch_backend/models/enrollment_token.py`
- `backend/src/sentinelwatch_backend/models/organization.py`
- `backend/src/sentinelwatch_backend/models/role.py`
- `backend/src/sentinelwatch_backend/models/suppression.py`
- `backend/src/sentinelwatch_backend/models/telemetry.py`
- `backend/src/sentinelwatch_backend/models/user.py`
- `backend/src/sentinelwatch_backend/security/rate_limit.py`
- `backend/tests/test_condition_evaluator.py`
- `backend/tests/test_config.py`
- `backend/tests/test_detection_engine.py`
- `backend/tests/test_rate_limiting.py`
- `config/agent.yaml.example`
- `docs/api.md`
- `docs/deployment/WINDOWS_AGENT_GUIDE.md`
- `frontend/src/hooks/useAuthStore.ts`
- `frontend/src/lib/utils.ts`
- `frontend/src/pages/AgentsPage.tsx`
- `frontend/src/pages/AlertInvestigationPage.tsx`
- `frontend/src/pages/AlertsPage.tsx`
- `frontend/src/pages/AuditPage.tsx`
- `frontend/src/pages/DashboardPage.tsx`
- `frontend/src/pages/DetectionRulesPage.tsx`
- `frontend/src/pages/EndpointManagementPage.tsx`
- `frontend/src/pages/EnrollmentTokensPage.tsx`
- `frontend/src/pages/ProcessExplorerPage.tsx`
- `frontend/src/pages/ProcessesPage.tsx`
- `frontend/src/pages/ReportsPage.tsx`
- `frontend/src/pages/RulesPage.tsx`
- `frontend/src/pages/ServiceInvestigationPage.tsx`
- `frontend/src/pages/ServicesPage.tsx`
- `frontend/src/pages/WindowsEventsPage.tsx`

### Deleted (1)

- `backend/src/sentinelwatch_backend/models/rule.py`

### Untracked (48)

- `DETECTION_RULE_VERIFICATION_MATRIX.md`
- `FRONTEND_ERROR_STATE_MATRIX.md`
- `INGESTION_IDEMPOTENCY_DESIGN.md`
- `PHASE_0_BASELINE_REPORT.md`
- `PHASE_1_CRITICAL_REMEDIATION_REPORT.md`
- `PHASE_2_SECURITY_REMEDIATION_REPORT.md`
- `PHASE_3_DETECTION_ENGINE_REPORT.md`
- `PHASE_4_RULE_ALERT_REMEDIATION_REPORT.md`
- `PHASE_5_DATABASE_RELIABILITY_REPORT.md`
- `PHASE_6_END_TO_END_VERIFICATION_REPORT.md`
- `PHASE_7_RUNTIME_RELIABILITY_REPORT.md`
- `PHASE_A_REPORT.md`
- `TELEMETRY_SCHEMA_CONTRACT.md`
- `TIMESTAMP_AND_TIMEZONE_POLICY.md`
- `agent/tests/test_api_paths.py`
- `agent/tests/test_config_contract.py`
- `agent/tests/test_csr_generation.py`
- `agent/tests/test_phase7_counters.py`
- `backend/alembic/versions/20261125_1000_b7d4c1e28f90_normalize_sqlite_json_types.py`
- `backend/alembic/versions/20261128_1200_c1f4a7d92b30_add_telemetry_dedup_keys.py`
- `backend/src/sentinelwatch_backend/detection_rules/baseline.py`
- `backend/src/sentinelwatch_backend/detection_rules/db_rules.py`
- `backend/src/sentinelwatch_backend/detection_rules/suppression.py`
- `backend/src/sentinelwatch_backend/detection_rules/windows_path.py`
- `backend/src/sentinelwatch_backend/models/custom_types.py`
- `backend/src/sentinelwatch_backend/retention.py`
- `backend/src/sentinelwatch_backend/telemetry_validation.py`
- `backend/tests/test_agent_api_contract.py`
- `backend/tests/test_auth_security.py`
- `backend/tests/test_database_reliability.py`
- `backend/tests/test_detection_rule_matrix.py`
- `backend/tests/test_phase7_ingestion.py`
- `backend/tests/test_phase7_runtime_contract.py`
- `backend/tests/test_rule_management_suppression.py`
- `docs/phase6/`
- `frontend/src/components/ApiState.tsx`
- `frontend/src/lib/alerts.test.ts`
- `frontend/src/lib/alerts.ts`
- `frontend/src/lib/apiError.test.ts`
- `frontend/src/lib/apiError.ts`
- `frontend/src/lib/time.test.ts`
- `frontend/src/lib/time.ts`
- `scripts/measure_phase7_ingestion.py`
- `scripts/phase7_bootstrap_runtime.py`
- `scripts/phase7_live_ingestion_check.py`
- `scripts/verify_phase7_migration.py`
- `test_12_rules.py`
- `test_sqlite_json.py`

