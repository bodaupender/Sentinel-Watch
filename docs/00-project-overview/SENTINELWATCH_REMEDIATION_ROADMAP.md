# SENTINELWATCH — REMEDIATION ROADMAP

**Compiled:** 2026-11-30 · **Baseline:** `main` @ `e3cce92d24a7aa4550ffd175d6da959f349b3816`
**Companion:** `PHASE_8_P8_09_DEFECT_TRIAGE_REPORT.md`, `SENTINELWATCH_MASTER_DEFECT_REGISTER.md`

This roadmap turns the confirmed findings into **independent, testable work packages**. Nothing in
it has been implemented. Each package can be merged on its own, has its own regression tests, and
states what it must not touch.

---

## 1. Sequencing

```
WP-01 (error boundary + safe data)  ─┬─► WP-03 (page render tests) ──► WP-07 (background-tab state)
WP-02 (Services hooks) ──────────────┘

WP-04 (organisation hygiene)      independent
WP-05 (telemetry counters)        independent (agent + backend + docs)
WP-06 (verification package)      independent, test-only, may add findings
WP-08 (compression decision)      independent
WP-09 (CSP + observability + rate-limit note)   after WP-01 lands
WP-10 (documentation)             can start immediately, must follow WP-05
```

Rules

* **No package may be combined with another.** They touch different components and different
  risk profiles; combining them makes a regression impossible to attribute.
* WP-01 must land first because it stops a single page error from destroying the shell, which is
  what makes every later browser test unreliable.
* WP-03 is the quality gate for WP-01 and WP-02. It must encode the very scenarios that failed.
* Nothing depends on the blocked PostgreSQL (SW-201) or elevation (SW-202) work.

---

## 2. Work packages

### WP-01 — Error boundary and safe data access
**Findings:** SW-002, SW-003, SW-004 (partial: crash containment)
**Severity addressed:** HIGH + MEDIUM

| Item | Detail |
|---|---|
| Goal | A page-level exception can never unmount the application; optional API arrays never crash a render |
| Files | `frontend/src/App.tsx` or a new `components/RouteErrorBoundary.tsx`; `pages/ServiceInvestigationPage.tsx`; `pages/AgentsPage.tsx`; `pages/AlertsPage.tsx`; `pages/AuditPage.tsx` |
| Change sketch | Wrap the routed `<Outlet>` in an error boundary with a fallback offering "Back to dashboard" and "Reload"; replace `x.data` on possibly-undefined responses with `x?.data ?? []`; guard `service.dependencies ?? []` |
| Must not touch | Query configuration, `ApiState`, axios interceptors |
| Tests | Render test: a child throwing shows the fallback and the sidebar stays; `/service/:id` with `dependencies: null` renders an empty state; `/agents`, `/alerts`, `/audit` render with `{status:'pending', fetchStatus:'paused', data:undefined}` without throwing |
| Exit criteria | The four crash scenarios from P8-08 produce a contained error/empty state; no `#root === 0` |
| Regression risk | Low — additive boundary; the null-guards only widen accepted input |
| Batching | One commit per page + one for the boundary |

### WP-02 — Services hook order
**Findings:** SW-001
**Severity addressed:** HIGH

| Item | Detail |
|---|---|
| Goal | `/services` renders in loading, success, empty and error states |
| Files | `frontend/src/pages/ServicesPage.tsx` only |
| Change sketch | Move the agent-filter `useQuery` (currently after the early returns) above them; derive loading/error branches afterwards |
| Must not touch | Other pages, shared components |
| Tests | Page render test across the four states; ESLint `react-hooks/rules-of-hooks` enabled for `frontend/src/pages` |
| Exit criteria | No hook-order console warning; a screenshot of the populated services table with the agent filter working |
| Regression risk | Low; the filter previously could never run in success state |
| Notes | This is the smallest package and the best first "prove the pipeline" change |

### WP-03 — Page-level frontend test harness
**Findings:** SW-405 (TD-24/TD-25)
**Severity addressed:** MEDIUM

| Item | Detail |
|---|---|
| Goal | Every routed page has one render test per state, with a fake API client, so the P8-08 crash classes cannot return |
| Files | `frontend/src/test/` helpers, `*.test.tsx` next to each page, Vitest setup |
| Change sketch | Introduce a `renderWithProviders({ api })` helper (QueryClient with retries disabled, MemoryRouter, auth store stub); generate the state matrix from `docs/phase8/p8-08-frontend-evidence/route-matrix.json` so tests mirror the verified scenarios |
| Must not touch | Page behaviour; this package only adds tests |
| Tests | loading / success / empty / error(500) / 401 / 403 → for every data page; paused-state test for the three `.data` pages |
| Exit criteria | Suite fails if SW-001/002/003 are reintroduced; runtime under a few seconds |
| Regression risk | None (test-only) |
| Depends on | WP-01, WP-02 (tests must pass) |

### WP-04 — Organisation state hygiene
**Findings:** SW-006
**Severity addressed:** MEDIUM

| Item | Detail |
|---|---|
| Goal | An organisation selection can never outlive the identity it was chosen for |
| Files | `frontend/src/hooks/useAuthStore.ts`, `frontend/src/lib/api.ts`, organisation picker component |
| Change sketch | Clear `selectedOrganizationId` at the start of `login()` and whenever `user.id` changes; validate the stored id against `/organizations` after auth; render an explicit "no access to this organisation" state instead of silent 403 |
| Must not touch | Token storage rules (tokens stay in memory), backend scoping |
| Tests | Store test: login A → logout → login B ⇒ org null; stale localStorage id discarded for a non-member; axios test: no `X-Organization-ID` header when the id is invalid |
| Exit criteria | Two-account scenario on one browser yields no 403 storm; user sees a clear recovery path |
| Regression risk | Medium — careful with the initial hydration path to avoid a request storm before memberships load |
| Note | Server-side scoping already prevents cross-tenant data leakage; this is a client-state and UX defect |

### WP-05 — Telemetry counter contract
**Findings:** SW-005 (SW-503, SW-504)
**Severity addressed:** MEDIUM

| Item | Detail |
|---|---|
| Goal | Counters cannot be read as data loss when nothing was lost |
| Files | `agent/src/sentinelwatch_agent/health.py`, `main.py`, `metrics_store.py`, `models/health.py`; `backend/src/sentinelwatch_backend/models/health.py`; `TELEMETRY_SCHEMA_CONTRACT.md`, `AGENT_HEALTH_METRICS.md`, agent/backend tests |
| Change sketch | Add `records_attempt_failed` (attempts, not records), `records_rejected_validation`, `records_dropped_overflow`; keep `records_acknowledged`; keep `events_rejected` for one release as a deprecated alias documented as `= attempt_failed_records + validation_rejections + overflow_drops` |
| Invariant to enforce | `acknowledged + dropped_overflow + rejected_validation == produced` (per telemetry type) |
| Must not touch | Queue bounds, retry policy, dedupe |
| Tests | Failed-then-delivered batch ⇒ `dropped==0`, `attempt_failed>0`; backend rejection ⇒ only `rejected_validation`; overflow ⇒ only `dropped_overflow`; restart persistence of the new fields; heartbeat schema test |
| Exit criteria | P8-07 scenario D reproduces with a counter set that cannot be misread; dashboards updated |
| Regression risk | Medium — the heartbeat is a public contract; version the payload |
| Depends on | none; WP-10 must document the mapping |

### WP-06 — Verification package (test-only)
**Findings:** SW-101, SW-102, SW-201, SW-202, SW-203, SW-212, SW-213, SW-214
**Severity addressed:** converts unknowns into evidence (may create new defects)

| Item | Detail |
|---|---|
| Goal | Replace "expected" with "measured" for the highest-risk unknowns, without changing product code |
| Sub-tasks | 1) Duplicate-ingestion test: proxy that drops responses after the backend commits; assert row count and `duplicates`; 2) Cross-tenant matrix over telemetry/rules/reports/audit/tokens/settings; 3) Multi-worker SSE test (two uvicorn workers, client subscribed to worker A, ingest via B) — expected to fail today, documenting SW-203; 4) Refresh-token revocation test harness (cookie client) to close SW-213; 5) SQLite FK test isolation strategy for SW-214; 6) PostgreSQL: run the Alembic chain when a URL is available (SW-201), and elevated Security-channel run when elevation is granted (SW-202) |
| Must not touch | Product code |
| Exit criteria | Each sub-task produces a pass/fail artefact under a new `docs/phase8/...` evidence directory; any failure is registered with a new SW ID |
| Regression risk | None |
| Notes | Sub-tasks 3-6 may be blocked in this environment; they must be recorded as blocked with the exact missing prerequisite, never as failures of the product |

### WP-07 — Background-tab state
**Findings:** SW-007
**Severity addressed:** LOW

| Item | Detail |
|---|---|
| Goal | A stale background tab never looks like a successful empty result |
| Files | a small `useQueryState` helper or the pages' shared render helper; `ApiState.tsx` |
| Change sketch | Render "Reconnecting — data may be stale" whenever `isPending && fetchStatus === 'paused'`; keep the empty state only for `status === 'success'` |
| Must not touch | Query retry defaults |
| Tests | Render test for the paused state on one list page and the dashboard |
| Exit criteria | Manual: background tab + stopped backend shows the strip, and it clears on focus |
| Regression risk | Low |
| Depends on | WP-01 (shares the render refactor) |

### WP-08 — Transport compression decision
**Findings:** SW-008
**Severity addressed:** LOW

| Item | Detail |
|---|---|
| Goal | Configuration cannot promise something the transport does not do |
| Option A (preferred short term) | Remove `compress`/`compression_level` from the agent config and document JSON-only transport |
| Option B | Implement gzip/zstd `Content-Encoding` with backend decoding and a capability handshake |
| Files | `agent/src/.../transport/http_client.py`, `config/agent.yaml.example`, backend ingest, `docs/api.md` |
| Tests | Option A: config schema rejects the removed keys with a clear message. Option B: transport sets the header; backend decodes; E2E ingest equality |
| Exit criteria | Documentation and behaviour agree |
| Regression risk | Low (A) / Medium (B) |

### WP-09 — Hardening and observability
**Findings:** SW-401, SW-402, SW-403
**Severity addressed:** MEDIUM (defence-in-depth / operability)

| Item | Detail |
|---|---|
| Goal | Deployable security headers and actionable telemetry |
| Files | backend security middleware; a reverse-proxy sample config; OpenTelemetry/Prometheus wiring |
| Change sketch | Add a CSP (`default-src 'self'`, explicit connect-src for the API, `frame-ancestors 'none'`) with report-only rollout; expose `/metrics` with request, ingest, queue and error counters; document the gateway rate-limit requirement in `docs/deployment/` |
| Must not touch | Auth flows |
| Tests | Header assertion in an API test; `/metrics` smoke test; a browser check that the SPA still loads under the enforced policy |
| Exit criteria | Report-only violations collected with no functional regression before enforcement |
| Regression risk | Medium — CSP can break inline styles/fonts; roll out report-only first |
| Note | Presence of a reverse proxy is unknown; the repo has no proxy config, so the header must be emitted by the app or the (to-be-created) deployment artefact |

**Status 2026-12-02 — COMPLETE (enforced, not report-only).** Implemented as
`frontend/src/lib/securityHeaders.ts` (one policy, two modes) delivered as an HTTP header by
the Vite dev server and `vite preview`, mirrored in the nginx sample, plus an API-level
`Content-Security-Policy: default-src 'none'` on every JSON response. Chromium blocked a
cross-origin `fetch` and an injected cross-origin script while the SPA loaded with zero
violations, so the exit criterion was met by enforcement rather than by a report-only run;
the WP's "report-only first" guidance was written before the policy existed and assumed a
live user population to collect reports from. `/metrics` now exports request and latency
series and each request emits one correlated `http_request` log line. OpenTelemetry tracing
was deliberately **not** added (new dependency). Details and residuals: see
`WP_09_REMEDIATION_REPORT.md` and `docs/phase8/wp-09-security-observability/`.

### WP-10 — Documentation consolidation
**Findings:** SW-406, SW-501, SW-502, SW-503, SW-504, SW-505, SW-506

| Item | Detail |
|---|---|
| Goal | One authoritative source per subject |
| Work | Backup/restore runbook (SW-501); mark P8-08 DEF-04/05/06 as retracted and point to this triage (SW-502); health-counter contract (SW-503/504, after WP-05); audit append-only status (SW-505); container/deployment artefact (SW-506); retire or index the 40+ phase reports (SW-406) |
| Tests | n/a (review checklist: every claim links to evidence) |
| Exit criteria | A newcomer can find the current status of any subsystem in one document |
| Regression risk | None |

---

## 3. Do not "fix" these (retracted findings)

| Item | Why |
|---|---|
| P8-08-DEF-04 "7 pages hide API failures" | Focused re-test shows correct error cards on every one of them. The empty state came from TanStack pausing retries in an unfocused tab |
| P8-08-DEF-05 "401/403 not surfaced" | Focused 401 → "Session expired", 403 → "Access denied", both correctly without Retry |
| P8-08-DEF-06 "dashboard banner inconsistent / Retry inert" | Same focus cause; banner, per-card errors, "Retry all" and recovery all verified |
| "`EndpointsPage` has no error UI" | Wrong file name; `EndpointManagementPage.tsx` has and renders it |

Implementing changes for these would risk breaking working error handling.

---

## 4. Verification gates for every package

1. `cd frontend && npm run typecheck` and `npm test` (page tests from WP-03 once available).
2. `cd backend && python -m pytest` (backend suite: 506 tests as of 2026-12-12).
3. `cd agent && python -m pytest` (agent suite as last recorded).
4. Browser re-run of the P8-08 harness with **focus forced** (the harness should expose a
   `--focus` mode so results are not contaminated by the window state again):
   `python scripts/phase8_p8_08_frontend_verify.py serve` then per route in modes
   `live | empty | http500 | unavailable | unauthorized | forbidden | auth_expired`.
5. For any page touched: success, empty, 500, 401, 403 screenshots plus the DOM text record.
6. Re-run the P8-07 stress scenarios for WP-05 and compare the counter invariant.
7. Update `FINAL_FRONTEND_ERROR_STATE_MATRIX.md` and the master register status column.

---

## 5. Suggested milestones

| Milestone | Packages | Outcome |
|---|---|---|
| **M1 — No blank screens** | WP-01, WP-02, WP-03 | The two HIGH defects closed; regressions impossible to reintroduce silently |
| **M2 — Truthful state** | WP-04, WP-07 | Org switching and background tabs never mislead |
| **M3 — Truthful metrics** | WP-05, WP-10 (partial) | Operators can trust the counters; documentation matches code |
| **M4 — Unknowns removed** | WP-06 | Duplicate ingestion, tenant matrix, multi-worker realtime answered; blocked items documented |
| **M5 — Hardening** | WP-08, WP-09, WP-10 | CSP, metrics/tracing, compression decision, consolidated documentation |

No milestone requires PostgreSQL or elevation; those remain tracked as SW-201/SW-202 and must not
block M1-M3.
