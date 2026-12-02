# PHASE 8 · P8-09 — DEFECT TRIAGE AND REMEDIATION PLANNING REPORT

**Date:** 2026-11-30
**Branch / HEAD:** `main` @ `e3cce92d24a7aa4550ffd175d6da959f349b3816`
**Phase type:** READ-ONLY triage. No application source, test, migration, configuration or
existing document was modified. No defect was fixed. No commit, push, deploy or submission.

**Companion documents**

* `SENTINELWATCH_MASTER_DEFECT_REGISTER.md` — every finding, historical ID preserved.
* `SENTINELWATCH_REMEDIATION_ROADMAP.md` — independent, testable work packages and order.

---

## 1. Method

1. Recorded branch, HEAD and complete `git status` before inspection (§11).
2. Read the P8-08 report, its raw browser records, console traces and `proxy.log`.
3. Re-ran the failing scenarios against the same isolated stack (temp SQLite backend `:8121`,
   fault proxy `:8120`, Vite `:3000`) rather than trusting the earlier observation.
4. Inspected the underlying components for each defect (React Query configuration, the axios
   interceptor, `ApiState`, the agent health/transport code).
5. Read the earlier phase reports for outstanding findings and separated defects from unverified
   capabilities and environment blockers.
6. Classified each item and wrote the register and roadmap.

### 1.1 The finding that changed the triage

The P8-08 browser tab was reported by the browser as `document.visibilityState === "hidden"`
(the Freebuff window was occluded for most of that run). TanStack Query v5.107.1 pauses retries
when it is not focused:

```js
// @tanstack/query-core 5.107.1, retryer.js
const canContinue = () => focusManager.isFocused()
  && (config.networkMode === "always" || onlineManager.isOnline())
  && config.canRun()
```

A failed request in that state leaves the query as `status: "pending"`, `fetchStatus: "paused"`,
`error: null`, `data: undefined`. Verified live in the browser:

```json
{"queryKey":["agents",1,50,"last_seen","desc","all"],
 "status":"pending","fetchStatus":"paused","fetchError":null,
 "fetchFailureCount":1,"dataUpdatedAt":0,"errorUpdatedAt":0}
```

Pages then render their normal table with zero rows instead of an error — and any page that
dereferences `.data` on the undefined result throws and unmounts the app.

Forcing `focusManager.setFocused(true)` and refetching in the same tab produced the correct
states immediately (§3). This means **three of the six headline P8-08 findings were artifacts of
the occluded browser window, not page defects**, and they are retracted here. The crash findings
and the counter finding survive and are strengthened.

---

## 2. Executive summary

| Category | Count | Notes |
|---|---|---|
| Confirmed software defects | **8** | 0 CRITICAL, 2 HIGH, 4 MEDIUM, 2 LOW |
| Potential defects needing investigation | **2** | one agent duplicate-ingestion risk, one tenant-switch escalation |
| Untested functionality | **14** | incl. PostgreSQL runtime, elevated Security log, multi-worker realtime |
| Environmentally blocked | **2** | PostgreSQL credentials, Windows elevation |
| Technical debt / improvements | **6** | CSP, observability, per-process rate limits, page tests, dead code |
| Documentation gaps | **4** | backup/restore, P8-08 errata, counter contract, deployment hardening |

Highest risk: **SW-001** (`/services` blankes the whole app in normal use) and **SW-002**
(`/service/:id` blankes the whole app on real data) — both HIGH, both confirmed, both independent
of the P8-08 artifact.

---

## 3. Re-verification of the P8-08 findings

All re-tests used the same isolated stack and modes. "Focused" means the query was allowed to
retry by calling `focusManager.setFocused(true)` in the live page, which is the normal condition
of a foreground tab.

| Historical claim | Re-test result (2026-11-30) | Now |
|---|---|---|
| **DEF-01** `/services` hooks crash | Reproduced: hooks error, blank app | **CONFIRMED** (SW-001) |
| **DEF-02** `/service/:id` null `dependencies` | Reproduced: blank app on live data | **CONFIRMED** (SW-002) |
| **DEF-03** unguarded `.data` on `/agents`, `/alerts`, `/audit` | Stack traces real; crash occurs in the paused/undefined state. Focused load of `/agents` rendered the error card instead | **CONFIRMED as a robustness defect** (SW-003), trigger is narrower than claimed |
| **DEF-04** failures render as empty/success on 7 pages | **NOT REPRODUCED.** Focused: `/endpoints` "Unable to load enrolled endpoints", `/processes` "Unable to load processes", `/process-explorer` "Unable to load processes", `/windows-events` "Unable to load Windows events", `/rules` "Unable to load detection rules", `/reports` "Unable to load the alert report", `/enrollment-tokens` "Unable to load enrollment tokens", `/ai-investigation` two explicit error cards | **RETRACTED**; replaced by LOW SW-007 |
| **DEF-05** 401/403 not surfaced | **NOT REPRODUCED.** Focused 401 → "Session expired — Your session has expired. Please sign in again." with **no** Retry. Focused 403 → "Access denied — You do not have permission to access this resource." with **no** Retry | **RETRACTED** |
| **DEF-06** dashboard banner inconsistent / Retry inert | **Explained, not a defect.** Focused dashboard shows the banner, five card-level error states and "Retry all" + per-card Retry. After the proxy returned to `live`, the banner cleared and real data (1 endpoint) rendered. The earlier "inert" Retry was a paused refetch in an unfocused tab | **RETRACTED** |
| P8-08 statement "`EndpointsPage` imports no `ApiState` at all" | **Wrong file.** The page is `EndpointManagementPage.tsx`; it imports `ApiErrorState` (line 13) and renders it in an `if (error)` branch (lines 113-122) | **CORRECTED** |

The retractions are recorded so nobody implements a fix for a defect that does not exist. The
P8-08 report is left unmodified (documentation may not be changed in this phase); this section is
its authoritative erratum.

**Residual truth from DEF-04/06:** a foreground tab does surface failures correctly. A *background*
tab shows the empty state and recovers only when focused — recorded as SW-007 (LOW), because it is
real, user-visible, and cheap to mitigate, but not the systemic breakage previously reported.

---

## 4. Confirmed software defects

### SW-001 — `/services` violates the Rules of Hooks and blanks the app
* **Severity:** HIGH
* **Aliases:** P8-08-DEF-01
* **Component:** `frontend/src/pages/ServicesPage.tsx`
* **Reproduction:** open `/services` with a reachable backend (`live`), or with `empty`, or with a
  failing backend. Loading → settled changes the hook count.
* **Evidence:** `docs/phase8/p8-08-frontend-evidence/runs/20261130T005106Z-e3cce92/console/services-http500.txt`:

  ```
  Warning: React has detected a change in the order of Hooks called by ServicesPage
    13. useSyncExternalStore  →  13. useSyncExternalStore
    14. undefined             →  14. useContext
  Error: Rendered more hooks than during the previous render.
      at useQuery (…)
      at ServicesPage (…/ServicesPage.tsx:329:35)
  ```
  `#root.children.length === 0` afterwards; screenshot `A-success-services-CRASH-blank.png` (run 1).
* **Root cause (confirmed):** a `useQuery` for the agent filter sits below the early
  `isLoading` / `error` returns, so the early-return branch changes the number of hooks between
  renders.
* **Impact:** the Services page — and the whole application shell — is unusable in every state.
* **Likelihood:** 100 % (deterministic on first settle).
* **Dependencies:** none. Fixing it is a precondition for verifying Services and Service Detail.
* **Remediation:** move every hook above the early returns; compute the loading/error branches
  after all hooks are called.
* **Regression tests required:** render test that mounts the page with loading → success → empty →
  error and asserts no hook-order warning and a non-zero root; optionally an ESLint
  `react-hooks/rules-of-hooks` rule in CI.
* **Verification status:** CONFIRMED (browser, twice).

### SW-002 — `/service/:id` crashes on null `service.dependencies`
* **Severity:** HIGH
* **Aliases:** P8-08-DEF-02
* **Component:** `frontend/src/pages/ServiceInvestigationPage.tsx` (~lines 170, 214)
* **Reproduction:** open `/service/<seeded-id>` with the backend reachable; the seeded service has
  `dependencies: null`.
* **Evidence:** `Uncaught TypeError: Cannot read properties of null (reading 'map')`; root
  unmounted; screenshot `A-success-service-detail-CRASH-blank.png` (run 2) and
  `browser/*a-success-service-detail.json` (run 1).
* **Root cause (confirmed):** `service.dependencies.map(...)` without a null guard; the API
  legitimately returns `null` for a service without recorded dependencies.
* **Impact:** the investigation page never renders for such services; because there is no error
  boundary, the entire app unmounts.
* **Likelihood:** high — any service without dependency data.
* **Dependencies:** SW-004 (error boundary) limits blast radius but does not fix the crash.
* **Remediation:** `(service.dependencies ?? [])`, plus render an explicit "no dependency data"
  empty state; audit the other optional arrays in the same component.
* **Regression tests required:** component test with `dependencies: null` and `dependencies: []`;
  contract test asserting the API's nullability of `dependencies`.
* **Verification status:** CONFIRMED (browser, twice; plus code read).

### SW-003 — unguarded `.data` on an undefined query result unmounts the app
* **Severity:** MEDIUM
* **Aliases:** P8-08-DEF-03
* **Component:** `AgentsPage.tsx:233` (`agentsData.data`), `AlertsPage.tsx` (`data` deref),
  `AuditPage.tsx` (~568 built line)
* **Reproduction:** with a failing backend **and** a tab that React Query considers unfocused, the
  query sits `pending/paused` with `data === undefined`, `error === null`, `isLoading === false`.
  The page then renders the table branch and dereferences `.data`.
* **Evidence:** console traces `console/agents-http500.txt`, `console/alerts-http500.txt`,
  `console/audit-http500.txt`; `#root === 0`; screenshots `C-http500-agents-CRASH-blank.png`.
  Live query state dump showing the paused query is in §1.1.
* **Root cause (confirmed):** the pattern `const agentsData = agentsResponse as AgentListResponse`
  followed by `agentsData.data` assumes the response exists whenever `isLoading` is false. The
  paused state breaks that assumption. The retry/backoff window can produce the same shape.
* **Impact:** background-tab analytics windows blank out on a backend hiccup and do not recover
  without a reload (the crashed tree is not rebuilt).
* **Likelihood:** medium — requires a failed request while the tab is not focused, which is common
  for SOC dashboards left open on a second monitor.
* **Dependencies:** shares the fix pattern with SW-002; SW-004 reduces severity.
* **Remediation:** optional-chain the response (`agentsResponse?.data ?? []`) and treat
  `isPending && !isFetching` as a distinct "waiting to retry" state with an explicit message.
  Audit the same pattern anywhere a response object is cast and then dereferenced.
* **Regression tests required:** page render test with `status:'pending', fetchStatus:'paused'`;
  page render test with `error` set; assertion that no exception escapes.
* **Verification status:** CONFIRMED (crash observed); focused load renders the error card, so the
  trigger is the paused/undefined window rather than every failure.

### SW-004 — no route-level error boundary
* **Severity:** MEDIUM
* **Component:** `frontend/src/App.tsx`, `main.tsx`
* **Reproduction:** any render exception in a routed page (SW-001, SW-002, SW-003).
* **Evidence:** React's own console message in all four crash traces: "Consider adding an error
  boundary to your tree to customize error handling behavior." The shell disappears, navigation
  included. `ErrorBoundary` exists in the codebase? — no; grep finds none around routes.
* **Root cause (confirmed):** `ProtectedRoute` + `Layout` + `Routes` render without an error
  boundary, so a page exception unmounts the root.
* **Impact:** one page's bug takes down the whole application, including the ability to navigate
  away; recovery requires a reload.
* **Likelihood:** certain whenever a page throws.
* **Dependencies:** independent of SW-001/002/003 but greatly reduces their severity; should ship
  early.
* **Remediation:** add a boundary around the routed outlet with a "Reload / Back to dashboard"
  fallback that reports the error; keep the shell mounted.
* **Regression tests required:** test that a throwing child renders the fallback and the sidebar
  remains; E2E that navigates away from a crashing route.
* **Verification status:** CONFIRMED (absence verified by code search; effect observed in four
  crashes).

### SW-005 — `events_rejected` counts retried-and-delivered records
* **Severity:** MEDIUM
* **Aliases:** P8-07 telemetry-counter question
* **Component:** `agent/src/sentinelwatch_agent/health.py`, `main.py` (`_send_batch`)
* **Reproduction:** run the agent against a backend that refuses connections for a while, then
  restore it. The same records are requeued and later acknowledged.
* **Evidence:**
  * Code: `_send_batch` failure path calls
    `self.health_monitor.record_batch_failed(len(batch.records), retry=True)`, and
    `record_batch_failed` does `events_rejected += event_count`. On the later success it calls
    `record_batch_sent(accepted, rejected)` which adds the same records to `events_sent` and
    `records_acknowledged`.
  * Runtime: `docs/phase8/p8-07-stress-evidence/runs/20261129T023652Z-e3cce92/agent-data/
    scenario-d-restart/health_metrics.json` → `events_rejected: 100`, `records_dropped: 0`, with
    the records delivered after reconnect.
  * Documentation conflict: `AGENT_HEALTH_METRICS.md` §5 states "`events_rejected` (100) are
    server-side validation rejections … not buffer drops".
* **Root cause (confirmed):** one counter is used for three different events — backend validation
  rejection, upload attempt failure (retryable), and queue overflow. `records_dropped` correctly
  counts only permanent loss, so the pair is inconsistent under retry.
* **Impact:** operators read `events_rejected` as data loss or as validation failures; it inflates
  with every failed attempt (a 10-record batch retried 4 times adds 40). Alerting on it would page
  on transient outages. No data is lost, so this is a **metric contract** defect, not integrity.
* **Likelihood:** every outage with retry.
* **Dependencies:** none; changing the name/semantics touches the agent heartbeat contract, the
  backend `health.py` model and dashboards, so it must be versioned.
* **Remediation:** introduce explicit counters —
  `records_rejected_validation`, `records_attempt_failed` (per attempt, not per record),
  `records_dropped_overflow`; keep `records_acknowledged`; deprecate `events_rejected` with a
  documented mapping for one release.
* **Regression tests required:** unit test that a failed-then-delivered batch yields
  `dropped == 0` and `attempt_failed > 0`; property test that
  `acknowledged + dropped_overflow + rejected_validation == produced`.
* **Verification status:** CONFIRMED (code + persisted runtime counters). Requirement to not change
  the implementation is respected — nothing was modified.

### SW-006 — stale `selectedOrganizationId` survives a re-login
* **Severity:** MEDIUM
* **Component:** `frontend/src/hooks/useAuthStore.ts`, `frontend/src/lib/api.ts`
* **Reproduction:** sign in as user A with organization X selected, sign out, sign in as user B who
  is not a member of X (or whose membership differs).
* **Evidence:** `useAuthStore.login()` sets `user`, `accessToken`, `isAuthenticated` but never
  resets `selectedOrganizationId`, which is initialised from
  `localStorage['sentinelwatch-organization']`. `logout()` clears the state and the storage key, but
  a login that happens without `logout()` (session expiry) or a store rehydrated from a stale
  localStorage value keeps the old organisation. Observed in P8-08: every data request returned 403
  until the key was removed by hand; a reload only fixed it because the store was reconstructed.
* **Root cause (confirmed by code read + observed 403):** the organisation id is neither scoped to
  the user nor cleared when the authenticated identity changes.
* **Impact:** complete data outage for that session (403 on every tenant-scoped endpoint) with no
  in-app recovery, and a risk of *mis-display* if the new user also belongs to the stale org
  without intending to view it. Server-side scoping prevents cross-tenant leakage.
* **Likelihood:** medium (multi-user workstations, shared browsers, organisation switching).
* **Dependencies:** none; touches auth state only.
* **Remediation:** clear `selectedOrganizationId` whenever `user.id` changes or a login starts;
  validate the stored id against the user's memberships (`/organizations`) and drop it on mismatch;
  surface a visible "no organisation access" state instead of silent 403s.
* **Regression tests required:** store test: login as A, logout, login as B → org id null; test
  that a stale localStorage id is discarded for a non-member.
* **Verification status:** CONFIRMED (code + runtime 403 in P8-08; full two-user flow NOT TESTED).

### SW-007 — background tab shows a success/empty state while a request has failed
* **Severity:** LOW
* **Aliases:** residual of P8-08-DEF-04/DEF-06 (not the systemic defect originally claimed)
* **Component:** global React Query defaults (`main.tsx`), all data pages
* **Reproduction:** leave a data page open in an unfocused tab, stop the backend, wait.
* **Evidence:** query cache dumps showing `pending/paused`, `error:null`, and the page rendering
  "Showing 1 to 0 of 0 results"; on focus the error card appears.
* **Root cause (confirmed):** TanStack pauses retries when unfocused; the UI has no "waiting to
  retry" state, so an unresolved query is indistinguishable from empty data.
* **Impact:** an analyst glancing at a background dashboard sees zeros with no hint of failure
  until they focus the tab (at which point it self-corrects).
* **Likelihood:** high in daily use, low harm because it self-heals on focus.
* **Dependencies:** same rendering work as SW-003.
* **Remediation:** render a "Reconnecting — data may be stale" strip when
  `isPending && fetchStatus === 'paused'`.
* **Regression tests required:** render test for the paused state.
* **Verification status:** CONFIRMED (observed twice).

### SW-008 — `batching.compress: true` has no effect on the wire
* **Severity:** LOW
* **Component:** `agent/src/sentinelwatch_agent/transport/http_client.py`, `config/agent.yaml.example`
* **Reproduction:** inspect the outgoing request with `compress: true` (the default).
* **Evidence:** `http_client.py` lines 406-417 always send JSON and return
  `"compressed": False` with the comment that the backend contract accepts JSON; the shipped
  example config advertises `compress: true` and `compression_level: 3`. P8-07 §14 records
  "compression never happens on the wire" as NOT TESTED.
* **Root cause (confirmed):** the option is plumbed through the config and the batcher but the
  transport deliberately does not use it.
* **Impact:** misleading configuration; larger payloads on WAN links (bandwidth, not correctness).
* **Likelihood:** always.
* **Dependencies:** backend must accept the compressed content-encoding first.
* **Remediation:** either implement zstd/gzip with a negotiated `Content-Encoding` and matching
  backend support, or remove the option and document JSON-only transport.
* **Regression tests required:** transport test asserting the chosen encoding and a backend test
  decoding it; config-schema test that rejects the option if it is removed.
* **Verification status:** CONFIRMED (code read; no runtime bandwidth measurement).

---

## 5. Potential defects requiring investigation

### SW-101 — duplicate ingestion when an acknowledgement is lost
* **Severity:** MEDIUM (if real); **status: SUSPECTED**
* **Component:** `agent/.../transport/http_client.py` + backend ingestion
* **Basis:** P8-07 §14 explicitly lists "Partial or lost HTTP responses causing real duplicate
  ingestion — **NOT TESTED**". The agent requeues any batch whose response is missing, and the
  backend deduplicates by `(agent_id, sequence)`. Whether the sequence is assigned before requeue
  (it is) and whether the backend's idempotency window covers this exactly was not exercised.
* **What would confirm:** proxy that accepts the request but drops the response, then check the
  backend for duplicate rows and the duplicate counter in the response.
* **Why it is not a confirmed defect:** the design document
  (`INGESTION_IDEMPOTENCY_DESIGN.md`) describes the intended contract; no contradictory evidence
  exists.
* **Recommended action:** WP-06 test only; no code change until it fails.

### SW-102 — tenant switching and cross-tenant writes beyond alert triage
* **Severity:** MEDIUM (if real); **status: SUSPECTED**
* **Component:** backend authorisation filters
* **Basis:** `MULTI_TENANT_ISOLATION_REPORT.md` §5-6: only agents and alert triage are covered by
  cross-tenant tests; telemetry, rules, reports, audit, enrollment tokens and settings are
  "expected to be scoped the same way … expectation, not evidence".
* **Related:** SW-006 makes the client-side org selection state fragile, which increases the chance
  of hitting an unscoped endpoint with a foreign id.
* **What would confirm:** a matrix test creating two organisations and probing each endpoint with
  the other tenant's ids.

---

## 6. Untested functionality (not defects)

| ID | Item | Evidence of gap |
|---|---|---|
| SW-201 | PostgreSQL runtime and migration execution | `POSTGRESQL_COMPATIBILITY_REPORT.md` §4-6, `DATABASE_MIGRATION_VERIFICATION.md` §5 |
| SW-202 | Elevated Windows Security-channel collection | `WINDOWS_SECURITY_LOG_VERIFICATION.md` §6-7 (error 1314 unelevated) |
| SW-203 | Realtime/SSE with multiple API workers | `rate_limit.py` and the SSE design note; only single-process runs exist |
| SW-204 | Agent TLS/mTLS | P8-07 §14 |
| SW-205 | Outage > 60 s, multi-hour soak, memory pressure | P8-07 §14 |
| SW-206 | Concurrent use of all four telemetry types | P8-07 §14 (only `process` exercised) |
| SW-207 | Settings and Login failure toasts | P8-08 §8 |
| SW-208 | Malformed-response UI on a real page | P8-08 §8 (unit-tested only) |
| SW-209 | Partial dashboard failure (one source down) | P8-08 §8 (all-failure only) |
| SW-210 | Empty variants of `/service/:id` and `/alert/:id` | P8-08 §8 |
| SW-211 | Page-level frontend automated tests | 4 test files exist; none renders a page (`find frontend/src -name "*.test.ts*"` = 4) |
| SW-212 | Cross-tenant coverage for telemetry, rules, reports, audit, tokens | `MULTI_TENANT_ISOLATION_REPORT.md` §5 |
| SW-213 | Refresh-token revocation in CI | `FINAL_SECURITY_REVIEW.md` (cookie-handling limitation) |
| SW-214 | SQLite FK enforcement in CI | `FINAL_SECURITY_REVIEW.md` F-003 |

---

## 7. Environmentally blocked verification (not defects)

| ID | Item | Blocker | Why it is not a defect |
|---|---|---|---|
| SW-301 | PostgreSQL runtime compatibility | No credential candidate for the server on `127.0.0.1:5432`; no `psql` | Compile-time schema checks pass (`scripts/verify_phase8_migrations.py`); nothing indicates failure |
| SW-302 | Elevated Security-channel read | No elevation used; agent runs unelevated (error 1314) | Privilege requirement of Windows, not an application fault |

---

## 8. Technical debt and improvements

| ID | Item | Severity | Notes |
|---|---|---|---|
| SW-401 | No Content-Security-Policy anywhere | MEDIUM (defence-in-depth) | `grep -r Content-Security-Policy backend/src frontend/src frontend/index.html` → no match; no reverse-proxy config in the repo. Relevant to the AI/Ollama and token flows, but no exploit is demonstrated |
| SW-402 | No metrics/tracing export | MEDIUM (operability) | `structlog` JSON logging only; no OpenTelemetry/Prometheus endpoint. Incidents rely on log search |
| SW-403 | Rate limiting is per-process | LOW | `security/rate_limit.py` documents that each worker owns its buckets; needs gateway limits when scaled |
| SW-404 | `RulesPage.tsx` is dead code | LOW | Not routed (`/rules` renders `DetectionRulesPage`), no `ApiState`; delete or wire it |
| SW-405 | Four frontend test files, zero page tests | MEDIUM | The three crash classes would have been caught by one render test per page |
| SW-406 | Documentation sprawl | INFORMATIONAL | 40+ top-level phase reports; several contradict each other (e.g. P8-08 DEF-04/05/06 vs this report) |

---

## 9. Documentation gaps

| ID | Gap |
|---|---|
| SW-501 | No backup/restore runbook: `docs/operations/` contains only `MONITORING.md`; "backup" appears only in prose |
| SW-502 | No erratum in `PHASE_8_P8_08_FRONTEND_VERIFICATION_REPORT.md` for DEF-04/05/06 (not edited in this phase by instruction; this report is the erratum) |
| SW-503 | `TELEMETRY_SCHEMA_CONTRACT.md` does not define the health counter contract, which allowed SW-005 |
| SW-504 | `AGENT_HEALTH_METRICS.md` documents `events_rejected` as validation-only, contradicting the code |

---

## 10. Risk and priority matrix

| ID | Severity | Exploitability | Operational impact | Data integrity | User impact | Priority |
|---|---|---|---|---|---|---|
| SW-001 | HIGH | n/a | Services page and app shell unusable | none | total for that page | **P1** |
| SW-002 | HIGH | n/a | Service investigation unusable | none | total for that page | **P1** |
| SW-004 | MEDIUM | n/a | One bug takes down the shell | none | high (amplifier) | **P1** |
| SW-003 | MEDIUM | n/a | Background tabs blank on backend hiccup | none | medium | **P2** |
| SW-006 | MEDIUM | low (needs same browser, two accounts) | Full data outage with no in-app recovery | none (server-scoped) | medium | **P2** |
| SW-005 | MEDIUM | n/a | Misleading health metric; bad alerting | none (no loss) | ops only | **P2** |
| SW-007 | LOW | n/a | Stale/empty-looking background tab | none | low | **P3** |
| SW-008 | LOW | n/a | Bandwidth only | none | none | **P4** |
| SW-401 (CSP) | MEDIUM | unknown, no demonstrated exploit | Defence-in-depth | — | — | **P2** (hardening) |
| SW-402 | MEDIUM | n/a | Slower incident response | — | — | **P3** |
| SW-405 | MEDIUM | n/a | Regressions ship undetected | — | — | **P2** |

### Safe fix order (see the roadmap for work packages)

1. **WP-01** error boundary + safe data access (SW-002, SW-003, SW-004) — smallest, removes the
   blank-screen class, and makes later work safe to test.
2. **WP-02** Services hooks (SW-001) — single-file fix, depends on nothing, unblocks Services
   verification.
3. **WP-03** frontend page render tests (SW-405) — locks in WP-01/02; must land before further
   page edits.
4. **WP-04** organisation state hygiene (SW-006) — independent of the rendering work.
5. **WP-05** telemetry counter contract (SW-005) — agent + backend + docs, versioned; independent
   of the frontend track.
6. **WP-06** adversarial/verification package (SW-101, SW-102, SW-201, SW-202, SW-203) — test-only,
   can run in parallel with 1-5; its results may add defects.
7. **WP-07** background-tab state (SW-007) — depends on WP-01's render changes.
8. **WP-08** transport compression decision (SW-008).
9. **WP-09** hardening/observability (SW-401, SW-402, SW-403).
10. **WP-10** documentation (SW-501…SW-504, SW-406).

**Dependency summary:** WP-03 depends on WP-01 and WP-02 (it should encode their regression tests);
WP-07 depends on WP-01; WP-06 is independent but its outcomes feed WP-11+; WP-05 and WP-09 touch
different services and can proceed in parallel. Nothing depends on PostgreSQL or elevation, so the
blocked verification items do not hold up any fix.

---

## 11. Preservation and final verification

| Check | Result |
|---|---|
| Branch / HEAD before and after | `main` @ `e3cce92d24a7aa4550ffd175d6da959f349b3816` (unchanged) |
| `git status --porcelain` before inspection | 153 entries: 70 modified, 82 untracked, 1 deleted |
| Application source / tests / migrations / config | **Not modified** — no file under `frontend/src`, `backend/src`, `agent/src`, `*/tests`, `alembic/`, `config/` was written |
| Existing reports | **Not overwritten** — the P8-08 report was read only; corrections are stated in §3 |
| Existing evidence | **Read only, with one disclosed exception:** the isolated stack was restarted against the existing P8-08 run directory to reuse its seeded database, which re-wrote `runs/20261130T005106Z-e3cce92/runtime.json` (it gained `restarted_at` and `reused_run_dir`; ports, database path, seeded ids, notes and git head are unchanged) and **appended** to that run's `proxy.log`. No `browser/`, `console/`, `screenshots/`, `seed.json` or `mode-history.json` file was touched. New re-verification observations are in `docs/phase8/p8-09-reverification/observations.json` |
| Git reset/clean/checkout/restore | Not run |
| Commit / push / deploy / submit | Not run |
| New files created | This report, the master register, the roadmap, and `docs/phase8/p8-09-reverification/` (re-verification notes) |
| Isolated stack | Started only to re-test; stopped afterwards (§11.1) |

### 11.1 Teardown

The harness backend (`:8121`), fault proxy (`:8120`) and Vite (`:3000`) were stopped after the
re-tests; the ports are free. The developer's own backend on `127.0.0.1:8001` was not touched.

---

## 12. Final output

**Confirmed defects by severity**

| Severity | Count | IDs |
|---|---|---|
| CRITICAL | 0 | — |
| HIGH | 2 | SW-001, SW-002 |
| MEDIUM | 4 | SW-003, SW-004, SW-005, SW-006 |
| LOW | 2 | SW-007, SW-008 |

**Potential defects by severity:** 2 MEDIUM (SW-101 duplicate ingestion, SW-102 cross-tenant
coverage), both SUSPECTED / not reproduced.

**Untested and blocked:** 14 untested items (SW-201…SW-214) and 2 blocked (SW-301 PostgreSQL,
SW-302 elevation). None is classified as a defect.

**Highest-risk issues:** SW-001 and SW-002 (deterministic blank-screen failures in normal use),
amplified by SW-004 (no error boundary).

**Recommended remediation order:** WP-01 → WP-02 → WP-03 → WP-04 → WP-05 → WP-06 → WP-07 → WP-08 →
WP-09 → WP-10, as detailed in `SENTINELWATCH_REMEDIATION_ROADMAP.md`.

**Dependencies between packages:** WP-03 ⇐ WP-01, WP-02; WP-07 ⇐ WP-01; WP-06 independent;
WP-05/WP-09 parallel. No package depends on the blocked PostgreSQL or elevation work.

**Git preservation comparison:** 153 entries before; the same 70 modified, 82 untracked and 1
deleted entry are still present, plus only the new triage documents. No tracked source file
differs from the pre-triage state.

STOP — no defect was fixed, no P8-10 work was started. Awaiting explicit approval before any
remediation.
