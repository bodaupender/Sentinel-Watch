# SENTINELWATCH — MASTER DEFECT REGISTER

**Compiled:** 2026-11-30 · **Repository:** `main` @ `e3cce92d24a7aa4550ffd175d6da959f349b3816`
**Scope:** every defect, risk and verification gap recorded from Phase 0 to Phase 8, re-checked
where the current code or evidence allows it.
**Companion documents:** `PHASE_8_P8_09_DEFECT_TRIAGE_REPORT.md` (analysis and severity reasoning),
`SENTINELWATCH_REMEDIATION_ROADMAP.md` (work packages).

Status vocabulary

| Status | Meaning |
|---|---|
| **CONFIRMED** | Reproduced in the current build with recorded evidence |
| **SUSPECTED** | Code/evidence suggests a defect; not reproduced |
| **FIXED / VERIFIED** | Fixed earlier and evidence exists that the fix holds |
| **FIXED / NOT RE-VERIFIED** | Fix present in code; no current runtime check |
| **OPEN** | Recorded earlier, still true in the current build |
| **ACCEPTED RISK** | Known limitation accepted by design |
| **UNTESTED** | Capability never exercised |
| **BLOCKED** | Cannot be tested in this environment |
| **SUPERSEDED** | Replaced by another design/ID |

---

## 1. Register summary

### 1.1 Current confirmed defects (new IDs)

| ID | Title | Sev | Status | Old IDs |
|---|---|---|---|---|
| **SW-001** | `/services` Rules-of-Hooks crash blanks the app | HIGH | **FIXED AND VERIFIED** (WP-02, 2026-11-30) | P8-08-DEF-01 |
| **SW-002** | `/service/:id` crashes on `null` `dependencies` | HIGH | CONFIRMED | P8-08-DEF-02 |
| **SW-003** | Unguarded `.data` crash on paused query (`/agents`, `/alerts`, `/audit`) | MEDIUM | **FIXED AND VERIFIED** (WP-01, 2026-11-30) | P8-08-DEF-03 |
| **SW-004** | No route-level error boundary | MEDIUM | **FIXED AND VERIFIED** (WP-01, 2026-11-30) | — |
| **SW-005** | `events_rejected` conflates retries with permanent rejections | MEDIUM | **FIXED AND VERIFIED** (WP-05, 2026-12-01) | P8-07 counter question |
| **SW-006** | Stale `selectedOrganizationId` survives re-login | MEDIUM | **FIXED AND VERIFIED** (WP-04, 2026-11-30) | — (observed in P8-08) |
| **SW-007** | Background tab shows empty state for a failed request | LOW | **FIXED AND VERIFIED** (WP-07, 2026-12-01) | residual of P8-08-DEF-04/06 |
| **SW-008** | `batching.compress: true` is inert | LOW | **FIXED AND VERIFIED** (WP-08, 2026-12-01 — truthful configuration; wire compression not implemented) | P8-07 §14 |
| **SW-215** | Reports CSV export and investigation report return HTTP 500 | MEDIUM | **CONFIRMED** (WP-06, 2026-12-01) | — (found by WP-06) |

> **Status update 2026-11-30 (WP-01):** SW-003 and SW-004 are fixed and verified — see
> `WP_01_REMEDIATION_REPORT.md`.
> **Status update 2026-11-30 (WP-02):** SW-001 is fixed and verified — see `WP_02_REMEDIATION_REPORT.md`.
> The SW-003 pending-state guard was additionally applied to `/services` inside WP-02 (disclosed
> there, awaiting approval); the remaining entries are unchanged and still open.
> **Status update 2026-12-01 (WP-05):** SW-005 is fixed and verified — see `WP_05_REMEDIATION_REPORT.md`.
> `events_rejected` is **deprecated**: it remains an aggregate for one release
> (`records_attempt_failed + records_rejected_validation + records_dropped`); new consumers must use
> the specific counters.
>
> **Status update 2026-12-01 (WP-06, test-only):** SW-101 **not a defect** (lost-ack retry is
> idempotent); SW-102/SW-212 **verified isolated** on every surface that answers; SW-203
> **CONFIRMED DEFECT** (measured: cross-worker SSE invalidation absent, same-worker control
> delivered); SW-213 and SW-214 **closed**; SW-201/SW-202 remain **BLOCKED** with probe evidence;
> **SW-215 added** (reports 500s). Full suite 506 passed, 7 warnings (as of 2026-12-12). See
> `WP_06_REMEDIATION_REPORT.md` and `docs/phase8/wp-06-verification/`.

> **Status update 2026-12-01 (WP-07):** SW-007 is fixed and verified — a shared `isQueryPaused()`
> helper plus explicit paused branches on 11 data-driven pages (Dashboard, Processes, Process
> Explorer, Endpoints, Windows Events, Detection Rules, Enrollment Tokens, Reports, AI
> Investigation, Service Investigation, Alert Investigation). A paused query now renders "Waiting
> to retry", never an empty table/zeroed cards, and a paused detail request is no longer reported as
> an error. Query defaults untouched. 26 new tests; full frontend suite 137 passed, `tsc --noEmit`
> and `npm run build` clean. See `WP_07_REMEDIATION_REPORT.md` and
> `docs/phase8/wp-07-background-tab/`.
>
> **Status update 2026-12-01 (WP-08):** SW-008 is fixed as **truthful configuration (Option A,
> user-approved)** — genuine compression was not implemented because the backend has no request
> decompression and no `zstandard` dependency; that would have required a backend change. The agent
> now defaults `batching.compress` to `false`, **rejects `compress: true` at load time** with an
> actionable message, and the transport no longer accepts the ignored `compress` argument. The
> latent `Content-Encoding: zstd` default for non-raw bodies was removed. Wire payload unchanged
> (UTF-8 JSON, `Content-Type: application/json`, no `Content-Encoding`, `compressed: false`); the
> captured agent bytes were replayed through the real ingestion endpoint (3 accepted; replay →
> 3 duplicates; 1 000-record batch accepted). 19 new agent tests + 4 backend wire tests; full agent
> suite 212 passed, backend ingestion/wire 31 passed. Residual, **not fixed**: backend default
> agent-config still advertises `compress: true` (no runtime effect) and the backend's
> `request.compressed` branch is unreachable. See `WP_08_REMEDIATION_REPORT.md` and
> `docs/phase8/wp-08-compression/`.
>
> **Status update 2026-12-02 (WP-09):** SW-401 is fixed and verified. The application had **no**
> Content-Security-Policy: the only occurrence in the repository was an nginx sample in
> `docs/deployment/FRONTEND_DEPLOYMENT.md` that no code path serves, and it allowed
> `script-src 'unsafe-inline'` plus `img-src https:`. WP-09 implemented one authoritative policy
> (`frontend/src/lib/securityHeaders.ts`) delivered as an **HTTP header** by the Vite dev server
> (development policy) and `vite preview`/nginx (production policy: `script-src 'self'`, no
> `unsafe-eval`, explicit font/style/connect allow-lists, `object-src`/`frame-src` `'none'`,
> `base-uri`/`form-action` restricted, `frame-ancestors 'none'`, `upgrade-insecure-requests`), and
> an API policy (`default-src 'none'`) on every JSON response. This is **enforced, not
> report-only**: Chromium blocked a cross-origin `fetch` and an injected cross-origin script in a
> real browser, while the SPA rendered with no violations. The backend header set was completed
> (`Permissions-Policy`, `Cache-Control: no-store` on `/api/` and `/agent/`), the obsolete
> `X-XSS-Protection` was removed, and HSTS remains tied to `tls.enabled`. SW-402 is **partially**
> fixed: `/metrics` previously exported only default Python/process collectors; WP-09 added
> `sentinelwatch_http_requests_total` and `sentinelwatch_http_request_duration_seconds` (labelled
> by route **template**) and one correlated `http_request` log line per request — traced by
> `request_id` and proved not to log credentials. OpenTelemetry tracing was **not** added. 38 new
> backend tests and 30 new frontend tests; full backend 506 passed, full frontend 182 (as of 2026-12-12)
> passed, `tsc` + production build clean. Residual, **not fixed**: dead duplicate middleware in
> `backend/src/sentinelwatch_backend/__init__.py` (WP-09-F1), `/ready` echoing raw dependency
> errors (F2), `/docs` CSP exemption (F3), production-build sourcemaps (F4), `/metrics` trailing
> slash 307 (F5). See `WP_09_REMEDIATION_REPORT.md` and
> `docs/phase8/wp-09-security-observability/`.
>
> **Status update 2026-11-30 (WP-04):** SW-006 fixed — tenant resolved from memberships at login,
> cleared on every session end, and reconciled (with refetch) by the header. Backend authorization
> unchanged; foreign-tenant header still returns 403. See `WP_04_REMEDIATION_REPORT.md`.
> **Status update 2026-11-30 (WP-03):** regression protection added — 101 frontend tests across 9
> files, including direct guards for SW-001, SW-003 and SW-004 (see
> `docs/phase8/wp-03-frontend-regression/COVERAGE_MATRIX.md`). Untested routes and the missing
> coverage provider are recorded there; no coverage percentage is claimed.

### 1.2 Potential defects

| ID | Title | Sev | Status |
|---|---|---|---|
| **SW-101** | Duplicate ingestion when an acknowledgement is lost | MEDIUM | **NOT A DEFECT — VERIFIED** (WP-06: 4 tests, retries store each record once and report `duplicates`) |
| **SW-102** | Cross-tenant isolation beyond agents/alerts unproven | MEDIUM | **VERIFIED** (WP-06 matrix, real logins, 6 resources). Two report endpoints return 500 before filtering → SW-215 |

### 1.3 Untested capability

| ID | Title | Status |
|---|---|---|
| SW-201 | PostgreSQL runtime and migration execution | **BLOCKED** (WP-06 probe: no URL, `asyncpg` absent) |
| SW-202 | Elevated Windows Security-channel collection | **BLOCKED** (WP-06 probe: not elevated, `wevtutil` exit 5 "Access is denied") |
| SW-203 | Realtime/SSE with multiple API workers | **CONFIRMED DEFECT** (WP-06: cross-worker `invalidate` absent, same-worker control delivered) |
| SW-204 | Agent TLS/mTLS | UNTESTED |
| SW-205 | Outage > 60 s, multi-hour soak, memory pressure | UNTESTED |
| SW-206 | All four telemetry types concurrently | UNTESTED |
| SW-207 | Settings / Login failure toasts | UNTESTED |
| SW-208 | Malformed-response UI on a live page | UNTESTED (unit only) |
| SW-209 | Partial dashboard failure | UNTESTED |
| SW-210 | Empty state of `/service/:id`, `/alert/:id` | UNTESTED |
| SW-211 | Page-level frontend tests | UNTESTED (absent) |
| SW-212 | Cross-tenant coverage for the remaining resources | **VERIFIED** (WP-06 matrix: telemetry, rules, reports, audit, tokens, org surface) |
| SW-213 | Refresh-token revocation in CI | **CLOSED** (WP-06: logout/rotation/restart/disabled account, 4 tests) |
| SW-214 | SQLite FK enforcement in CI | **FIXED / VERIFIED** (WP-06: pragma on the shared test engine; 448 passed after one fixture order fix) |

### 1.4 Debt, hardening and documentation

| ID | Title | Sev | Status |
|---|---|---|---|
| **SW-401** | No Content-Security-Policy | MEDIUM | **FIXED AND VERIFIED** (WP-09, 2026-12-02 — enforced header, not report-only) | TD-19 |
| **SW-402** | No metrics/tracing export | MEDIUM | **PARTIALLY FIXED** (WP-09, 2026-12-02 — HTTP request/latency metrics and access logging added; OpenTelemetry tracing **not** added) | TD-28, TD-16 |
| SW-403 | Rate limiting is process-local | LOW | ACCEPTED RISK (documented) |
| SW-404 | `RulesPage.tsx` dead code | LOW | OPEN |
| SW-405 | No page-level frontend tests | MEDIUM | **PARTIALLY RESOLVED (WP-03)** — 101 tests / 9 files covering 9 routes; 7 routes still untested |
| SW-406 | Documentation sprawl / contradictions | INFO | OPEN (TD-27, TD-26) |
| SW-501 | No backup/restore runbook | MEDIUM | OPEN |
| SW-502 | P8-08 report needs an erratum for DEF-04/05/06 | LOW | OPEN (this register + triage report are the erratum) |
| SW-503 | No health-counter contract in the schema doc | LOW | **FIXED** (WP-05, 2026-12-01) — `TELEMETRY_SCHEMA_CONTRACT.md` §6 + `COUNTER_SEMANTICS.md` |
| SW-504 | `AGENT_HEALTH_METRICS.md` misdescribes `events_rejected` | LOW | **FIXED** (WP-05, 2026-12-01) |

---

## 2. Historical findings — current status

### 2.1 Phase 6 security review (`FINAL_SECURITY_REVIEW.md`)

| Old ID | Finding | Then | Now | Evidence |
|---|---|---|---|---|
| F-001 | Default JWT secret | CRITICAL → FIXED | **FIXED / NOT RE-VERIFIED** | `config.py` contains the production-mode rejection of the placeholder; P8-08/P8-09 always supplied an explicit secret, so the rejection path itself was not re-exercised |
| F-002 | No token revocation | HIGH → PARTIAL | **ACCEPTED RISK** (access tokens valid ≤15 min; refresh rotation implemented). Refresh revocation still **UNTESTED in CI** → SW-213 | `TOKEN_SECURITY_ARCHITECTURE.md`, `useAuthStore` refresh flow exercised in P8-08 (401 → refresh → retry) |
| F-003 | No FK constraints | MEDIUM → PARTIAL | **FIXED / NOT RE-VERIFIED** (SQLite `PRAGMA foreign_keys=ON` present in code; CI gap remains → SW-214) | `database.py` (code read only) |
| F-004 | Default configuration | INFO → MITIGATED | **ACCEPTED RISK** | config warnings |

### 2.2 Technical debt register (`TECHNICAL_DEBT.md`)

| Old ID | Finding | Re-checked 2026-11-30 | New ID |
|---|---|---|---|
| TD-01 | Compilation error blocks startup | **FIXED / VERIFIED** — backend boots and serves (P8-08 isolated stack) | — |
| TD-02 | Role/permission PK collision | **FIXED / VERIFIED** — seeding creates roles and users repeatedly without IntegrityError | — |
| TD-03 | Detection engine never fires alerts | **FIXED / VERIFIED** — the isolated seed produced 6 rule-generated alerts from ingest | — |
| TD-04 | Alert resolution malformed response | **FIXED / NOT RE-VERIFIED** — resolve/triage endpoints answer in P8-08 seeding/probes; the specific malformed-body path was not re-tested | — |
| TD-05 | GET handler with POST body logic | **FIXED / NOT RE-VERIFIED** — no such path in current `auth.py` route list | — |
| TD-06 | Hardcoded JWT secret fallback | **FIXED / NOT RE-VERIFIED** — same code path as F-001; the rejection was not re-exercised | — |
| TD-07 | No migrations | **FIXED / NOT RE-VERIFIED** — `alembic/` chain present and exercised on SQLite only (`DATABASE_MIGRATION_VERIFICATION.md`); PostgreSQL execution is SW-201 | SW-201 |
| TD-08 | Alert creation stubbed at zero | **FIXED / VERIFIED** — ingest creates alerts | — |
| TD-09 | Config signature always "placeholder" | **FIXED / NOT RE-VERIFIED** | — |
| TD-10 | RulesRouter module-level bare function | Fixed in later phase (router registered) — **FIXED / NOT RE-VERIFIED** | — |
| TD-11 | SuppressionRouter double definition | **FIXED / NOT RE-VERIFIED** — module imports cleanly | — |
| TD-12 | Sync session in async report handler | **FIXED / NOT RE-VERIFIED** — report endpoints answer async in P8-08 | — |
| TD-13 | `AIInvestigationPage` 27-line stub | **FIXED / VERIFIED** — page renders workspace, AI status, alert list (P8-08 A) | — |
| TD-14 | Process tree API always empty | **PARTIAL** — endpoint exists (`telemetry.py:281`) and the alert page has a Process Tree tab; content not asserted → add to SW-210-style gaps | — |
| TD-15 | WebSocket live-alert stream unimplemented | **SUPERSEDED** — SSE `/api/v1/events/stream` + `LiveUpdatesBridge`; multi-worker behaviour untested | SW-203 |
| TD-16 | Prometheus metrics uninstrumented | **FIXED / VERIFIED (WP-09)** — `sentinelwatch_http_requests_total` and `sentinelwatch_http_request_duration_seconds` are exported by `observability/metrics.py` and asserted against a live `/metrics` response | SW-402 |
| TD-17 | Rate-limiting config unused | **FIXED / VERIFIED (code)** — `RateLimitMiddleware` wired in `main.py`; limits are process-local | SW-403 |
| TD-18 | Audit log without append-only enforcement | **OPEN / UNVERIFIED** — no DB constraint found; application-level only | SW-505 (add) |
| TD-19 | CSP header missing | **FIXED / VERIFIED (WP-09)** — enforced `Content-Security-Policy` on SPA documents (dev + production policy) and on every API response; violations confirmed blocked in Chromium | SW-401 |
| TD-20 | Retention cleanup scheduler absent | **FIXED / NOT RE-VERIFIED** — `retention.py` exists and is configured; scheduling under load untested | — |
| TD-21 | Agent health model inconsistency | **FIXED / VERIFIED** — counters mirror into a durable store (`MetricsStore`), P8-07 restart tests | SW-005 (semantics issue, fixed in WP-05) |
| TD-22 | No loading skeletons | **FIXED / VERIFIED** — skeleton/spinner states observed on all data pages | — |
| TD-23 | No Dockerfile / compose | **OPEN** — none in the repository | SW-506 (add) |
| TD-24 | No frontend unit tests | **PARTIAL** — 4 test files (`ApiState`, `apiError`, `time`, `alerts`); no page render tests | SW-405 |
| TD-25 | No E2E suite | **PARTIAL** — backend E2E exists (API-level), no browser E2E | SW-405 |
| TD-26 | README phase status outdated | **OPEN** | SW-406 |
| TD-27 | Documentation gaps | **OPEN** | SW-406, SW-501…SW-504 |
| TD-28 | Missing OpenTelemetry tracing | **OPEN** — WP-09 did not add a tracing dependency by design | SW-402 |

### 2.3 Phase 8 P8-08 findings — re-triaged

| Old ID | Original claim | New verdict |
|---|---|---|
| P8-08-DEF-01 | `/services` hooks crash | **CONFIRMED** → SW-001 |
| P8-08-DEF-02 | `/service/:id` null dependencies | **CONFIRMED** → SW-002 |
| P8-08-DEF-03 | `.data` crash on `/agents`, `/alerts`, `/audit` | **CONFIRMED** (trigger = paused/undefined query) → SW-003 |
| P8-08-DEF-04 | 7 pages render failure as empty | **RETRACTED** — artifact of an unfocused browser tab; focused re-tests show correct error cards. Residual LOW → SW-007 |
| P8-08-DEF-05 | 401/403 not surfaced | **RETRACTED** — focused 401 → "Session expired", 403 → "Access denied", both without Retry |
| P8-08-DEF-06 | Dashboard banner inconsistent / Retry inert | **RETRACTED** — focus explains both; banner + Retry all and recovery verified |
| (narrative) | "`EndpointsPage` imports no error UI" | **CORRECTED** — the page is `EndpointManagementPage.tsx`; it does render `ApiErrorState` |

### 2.4 Phase 8 P8-07 telemetry finding

| Old reference | Finding | New verdict |
|---|---|---|
| P8-07 §14 / counter question | `events_rejected` counts failed-but-retried records that are later delivered; `records_dropped` stays 0 | **CONFIRMED** → SW-005; **FIXED (WP-05)**. Not data loss; a metric-contract defect. Now split into `records_attempt_failed` (attempt-level), `records_rejected_validation` and `records_dropped` (local eviction — the sketch's `records_dropped_overflow` was not duplicated). `events_rejected` kept one release as a documented deprecated aggregate |

### 2.5 Phase 8 operational findings (reports)

| Source | Item | Verdict |
|---|---|---|
| `PHASE_8_OPERATIONAL_RELIABILITY_REPORT.md` | PostgreSQL runtime verification | **BLOCKED** → SW-201 (not a defect) |
| same | Elevated Security-channel collection | **UNTESTED** → SW-202 (not a defect) |
| same | Fresh-database migration verification | **VERIFIED on SQLite**; PostgreSQL unexecuted → SW-201 |
| `PHASE_8_P8_07_STRESS_VERIFICATION_REPORT.md` | Persisted stress evidence | **VERIFIED for its scope**; limitations: stubs only, one telemetry type, ≤60 s outage, ≤180 s soak, compression never on the wire (SW-008), memory includes harness |
| `AGENT_HEALTH_METRICS.md` | Agent health counters durable across restart | **VERIFIED** (P8-07 restart runs) |
| same | `events_rejected` described as validation-only | **INCORRECT** vs code → SW-504; **corrected in WP-05** |
| `MULTI_TENANT_ISOLATION_REPORT.md` | Isolation for agents and alert triage | **VERIFIED** (3 tests + live two-tenant E2E) |
| same | Other resources | **UNTESTED** → SW-212 / SW-102 |
| `POSTGRESQL_COMPATIBILITY_REPORT.md` | Compile-time PG schema compatibility | **VERIFIED (compile only)**; runtime blocked |
| `WINDOWS_SECURITY_LOG_VERIFICATION.md` | Unelevated Security channel read fails with 1314 | **VERIFIED behaviour**, not a defect → SW-302 |

---

## 3. Detailed entries

Fields per entry: **ID · Title · Severity · Component · Reproduction · Evidence · Root cause ·
Impact · Likelihood · Dependencies · Remediation · Regression tests · Verification status.**
The full text of SW-001 … SW-008, SW-101, SW-102 and the untested/blocked tables is in
`PHASE_8_P8_09_DEFECT_TRIAGE_REPORT.md` §4-§9; the register keeps the same IDs and adds the
historical mapping above. Entries added here that are not in the triage report:

### SW-505 — audit log has no append-only enforcement (carried from TD-18)
* **Severity:** LOW
* **Component:** `backend/src/sentinelwatch_backend/models/` (audit model), DB grants
* **Evidence:** no database-level trigger/constraint and no role separation were found; audit rows
  are ordinary table rows writable by the application role.
* **Impact:** an attacker with DB write access (or an application bug) can alter history. No
  tamper-evidence for a SOC audit trail.
* **Status:** OPEN / UNVERIFIED (no attempt was made to tamper in any phase).
* **Remediation:** append-only DB grant, hash-chained rows or a WORM sink.
* **Regression tests:** attempt to UPDATE/DELETE an audit row and assert failure.

### SW-506 — no container/deployment artefact (carried from TD-23)
* **Severity:** LOW (operational)
* **Evidence:** no `Dockerfile`, `docker-compose.yml` or IaC in the repository; deployment is
  documented in `docs/deployment/` only.
* **Impact:** slower, less reproducible deployment; no pinned runtime.
* **Status:** OPEN.
* **Remediation:** image + compose for backend/frontend; document env vars.
* **Regression tests:** CI builds the images and starts the stack.

### SW-215 — reports export and investigation report return HTTP 500
* **Severity:** MEDIUM
* **Component:** `backend/src/sentinelwatch_backend/api/v1/reports.py` — `get_investigation_report`
  (line 172) and `export_alerts_csv` (line 242)
* **Reproduction:** as any authenticated user, `GET /api/v1/reports/alerts/export` or
  `GET /api/v1/reports/investigation/{alert_id}` → 500; the log shows
  `AttributeError: 'AsyncSession' object has no attribute 'query'`.
* **Evidence:** `docs/phase8/wp-06-verification/logs/wp06-tests.log`; re-run with `--runxfail`
  gives the tracebacks at `reports.py:172` and `reports.py:242`.
* **Root cause:** the handlers use the synchronous `Session.query()` API on the async session
  yielded by `get_db()`.
* **Impact:** two read-only report surfaces are unusable for every tenant. No data exposure; the
  endpoints fail before any tenant filter, so their scoping is unverified rather than proven
  unscoped.
* **Status:** CONFIRMED (WP-06, 2026-12-01).
* **Remediation:** convert both queries to `select(...)` + `await db.execute(...)`.
* **Regression tests:** `test_wp06_cross_tenant_matrix.py::test_alerts_csv_export_is_tenant_scoped`
  and `::test_investigation_report_is_tenant_scoped` — strict `xfail`, so they fail loudly once
  the endpoints are fixed.

---

## 4. ID cross-reference

```
Phase 6 security      Phase 7/8 debt      P8-08             Master register
F-001 ──────────────  TD-06 ────────────  —                 (FIXED, verified)
F-002 ──────────────  — ────────────────  —                 SW-213 (CI gap)
F-003 ──────────────  — ────────────────  —                 SW-214 (CI gap)
—                     TD-17 ────────────  —                 SW-403
—                     TD-18 ────────────  —                 SW-505
—                     TD-19 ────────────  —                 SW-401
—                     TD-23 ────────────  —                 SW-506
—                     TD-24/25 ─────────  —                 SW-405
—                     TD-16/28 ─────────  —                 SW-402
—                     — ────────────────  DEF-01            SW-001
—                     — ────────────────  DEF-02            SW-002
—                     — ────────────────  DEF-03            SW-003
—                     — ────────────────  DEF-04            SW-007 (residual, retracted)
—                     — ────────────────  DEF-05            (retracted — no defect)
—                     — ────────────────  DEF-06            (retracted — explained)
P8-07 counter question ──────────────────  —                 SW-005
```

---

## 5. Counts

| Bucket | Count |
|---|---|
| Confirmed defects (SW-0xx table) | 9 — adds SW-215 (MEDIUM, WP-06); 0 CRITICAL, 2 HIGH, 5 MEDIUM, 2 LOW (1 HIGH resolved by WP-02; 3 MEDIUM by WP-01/WP-04) |
| Confirmed capability defect outside the SW-0xx block | 1 — SW-203 (MEDIUM, WP-06, measured) |
| Potential defects (SW-1xx) | **0** — SW-101 not reproduced, SW-102 verified (WP-06) |
| Untested (SW-2xx) | **8** — SW-204…SW-211 |
| Verified/closed by WP-06 | 3 — SW-212, SW-213, SW-214 |
| Blocked (SW-201, SW-202) | 2 (PostgreSQL, elevation) — unchanged prerequisites, now with probe evidence |
| Debt/hardening (SW-4xx) | 6 |
| Documentation (SW-5xx) | 4 + SW-505/SW-506 carried from TD |
| Historical findings re-checked | 4 (Phase 6) + 28 (TD) + 6 (P8-08) + 1 (P8-07) |

No finding in this register claims a resolution without the evidence column naming the code path,
test or run that supports it. Items whose fix exists in code but was not re-exercised are marked
**FIXED / NOT RE-VERIFIED**, never merely "fixed".
