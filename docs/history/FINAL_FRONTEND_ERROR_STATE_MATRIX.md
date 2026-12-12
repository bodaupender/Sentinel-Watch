# FINAL FRONTEND ERROR STATE MATRIX (Phase 8, WS5)

**Date:** 2026-11-30 (page-by-page browser verification; component tests and build from 2026-11-28)
**Scope:** every routed frontend page and the API loading / empty / error / retry states it renders.
**Documentation-only phase:** no source or test file was changed.

> **2026-11-30 update (P8-08):** every routed page was driven in a real browser against an
> isolated backend under success, empty, HTTP 500, network-down, 401, 403 and dead-session
> conditions. Results are in `PHASE_8_P8_08_FRONTEND_VERIFICATION_REPORT.md` and
> `docs/phase8/p8-08-frontend-evidence/`. Headline: the shared layer is sound, but seven pages
> render a failure as their normal empty state, three crash on an undefined `.data`, `/services`
> violates the Rules of Hooks, and `/service/:id` crashes on null `dependencies`.

Status labels: **IMPLEMENTED**, **TESTED**, **RUNTIME VERIFIED**, **NOT TESTED**, **BLOCKED**,
**KNOWN LIMITATION**.

> **2026-12-01 update (WP-07, SW-007 — background-tab query state):** TanStack Query v5 pauses
> fetches/retries in an unfocused tab or offline browser and reports `status: 'pending'`,
> `fetchStatus: 'paused'`, `error: null`, `data: undefined` with **`isLoading === false`**. Before
> WP-07, pages branching only on `isLoading`/`error` fell through to their success markup in that
> state — the same artefact that made P8-08-DEF-04 look like "failure renders as empty".
>
> A shared `isQueryPaused()` helper (`frontend/src/lib/queryState.ts`) plus an explicit paused
> branch now cover **Dashboard, Processes, Process Explorer, Endpoints, Windows Events, Detection
> Rules, Enrollment Tokens, Reports, AI Investigation, Service Investigation and Alert
> Investigation**. Agents/Alerts/Audit (WP-01) and Services (WP-02) were already correct; Settings
> and Login have no query. A paused query never renders an empty table or zeroed cards, a query
> with cached data keeps rendering it, and a paused detail request is no longer shown as an error
> or "not found". Query defaults, retry semantics and the route error boundary are unchanged.
> Verified by 26 new tests (`frontend/src/pages/__tests__/wp07-background-tab.test.tsx`; full suite
> 137 passed, `tsc --noEmit` and `npm run build` clean). The paused state was **not** captured in a
> real browser (a focused automated tab cannot be blurred/offlined); it is driven through TanStack's
> own `focusManager`/`onlineManager`. See `WP_07_REMEDIATION_REPORT.md`,
> `docs/phase8/wp-07-background-tab/ROUTE_MATRIX.md` and `BROWSER_EVIDENCE.md`.
> The rows below remain the 2026-11-30 P8-08 record and are not rewritten.

---

## 1. Shared mechanism — IMPLEMENTED

* `frontend/src/components/ApiState.tsx`: `ApiLoadingState`, `ApiEmptyState`, `ApiErrorState`,
  `ApiErrorBanner`.
* `frontend/src/lib/apiError.ts`: `describeApiError`, `MalformedResponseError` — classifies
  401/403/404/5xx/network/timeout/malformed response into user-facing copy.
* Rule enforced: a failed request must never render as a successful empty result. Retry is
  user-triggered (buttons call the query's `refetch`).
* Phase 7 removed `placeholderData: { data: [], total: 0, … }` from ten list pages because React
  Query treats placeholder data as success even when the request failed.

### States

| State | UI |
|---|---|
| LOADING | Skeleton or `ApiLoadingState`; never an empty table during the first request |
| SUCCESS_WITH_DATA | Rows/cards |
| SUCCESS_EMPTY | Explicit resource-specific empty message |
| ERROR | `ApiErrorState` / `ApiErrorBanner` with Retry |
| UNAUTHORIZED | Session-expired copy; the axios interceptor attempts one refresh, then `/login` |
| FORBIDDEN | Permission message, no retry loop |
| BACKEND_UNAVAILABLE | "Unable to connect…" / "Unable to load <resource>" with Retry |
| MALFORMED_RESPONSE | Explicit "unexpected response", never an empty list |

## 2. Page inventory (routes from `frontend/src/App.tsx`)

Seventeen routes: sixteen application pages plus `/login`. Fifteen import `ApiState`
components; `SettingsPage` and `LoginPage` are form-only.

| Page (route) | Component | `ApiState` uses | Data-driven |
|---|---|---|---|
| `/` | `DashboardPage` | 9 | yes (stats, inventory, reports, rules, recent alerts) |
| `/agents` | `AgentsPage` | 2 | yes |
| `/endpoints` | `EndpointManagementPage` | 2 | yes |
| `/processes` | `ProcessesPage` | 2 | yes |
| `/process-explorer` | `ProcessExplorerPage` | 2 | yes |
| `/services` | `ServicesPage` | 2 | yes |
| `/service/:id` | `ServiceInvestigationPage` | 2 | yes |
| `/alerts` | `AlertsPage` | 2 | yes |
| `/ai-investigation` | `AIInvestigationPage` | 3 | yes (report fetch) |
| `/alert/:id` | `AlertInvestigationPage` | 3 | yes (alert, evidence, history, notes) |
| `/windows-events` | `WindowsEventsPage` | 2 | yes |
| `/rules` | `DetectionRulesPage` | 2 | yes |
| `/reports` | `ReportsPage` | 3 | yes |
| `/audit` | `AuditPage` | 2 | yes |
| `/enrollment-tokens` | `EnrollmentTokensPage` | 2 | yes |
| `/settings` | `SettingsPage` | 0 | forms only (profile, MFA, password) with toast errors |
| `/login` | `LoginPage` | 0 | auth form with inline/toast errors |

`RulesPage.tsx` exists and has 4 `useQuery` calls but is **not routed** (`/rules` renders
`DetectionRulesPage`) and does not import `ApiState`. It is an orphan component; its error handling
is toast-only for mutations and its queries do not render an error state. **KNOWN LIMITATION** —
dead code, not user-visible.

## 3. Per-page state matrix

Evidence levels: **RV** = runtime verified against a live backend (Phase 7, recorded in
`FRONTEND_ERROR_STATE_MATRIX.md`); **SC** = shared-component/unit tests only; **NE** = not
individually exercised at all.

Runtime results (2026-11-30). **PASS** = correct UI for that condition, **FAIL** = failure shows as
an empty/zero state, **CRASH** = unhandled exception blanks the app, **N/T** = not tested.

| Page | Success | Empty | HTTP 500 | 401 / 403 | Retry | Runtime evidence |
|---|---|---|---|---|---|---|
| Dashboard | PASS | PASS | PASS (banner + "Retry all", "Unavailable" stats) — unreliable, see below | N/T | banner refetches all (not clicked) | **RV** |
| Alerts | PASS | PASS | **CRASH** (`AlertsPage.tsx:548`) | **CRASH** (401) | none reachable | **RV** |
| Alert details | PASS | n/a | PASS (error card + Retry) | N/T | PASS (500→live→Retry, fresh tab) | **RV** |
| Agents | PASS | PASS | **CRASH** (`AgentsPage.tsx:555`) | N/T | none reachable | **RV** |
| Detection Rules | PASS | PASS | **FAIL** (empty table) | N/T | none | **RV** |
| AI Investigation | PASS | PASS | PARTIAL (alerts failure reads as "No alerts to investigate yet") | N/T | none | **RV** |
| Audit logs | PASS | PASS | **CRASH** (`AuditPage.tsx:568`) | N/T | none reachable | **RV** |
| Processes | PASS | PASS | **FAIL** ("No processes found") | N/T | none | **RV** |
| Process Explorer | PASS | PASS | **FAIL** (empty grid) | N/T | none | **RV** |
| Services | **CRASH** | **CRASH** | **CRASH** (Rules of Hooks) | N/T | none reachable | **RV** |
| Windows Events | PASS | PASS | **FAIL** (empty table) | N/T | none | **RV** |
| Endpoint Management | PASS | PASS | **FAIL** (empty table; page imports no error UI) | **FAIL** (401 and 403 → empty) | none | **RV** |
| Enrollment Tokens | PASS | PASS | **FAIL** (empty table) | N/T | none | **RV** |
| Reports | PASS | PASS | **FAIL** (all totals 0) | N/T | none | **RV** |
| Service Investigation | **CRASH** (null `dependencies`) | N/T | PASS (error card) | PARTIAL (generic "Request failed") | Retry inert in long-lived tab; reload crashes | **RV** |
| Settings | PASS | n/a | PASS (profile via live `/auth/me`) | N/T | manual | **RV** (success only) |
| Login | PASS | n/a | n/a | dead session → redirect to `/login` PASS | manual | **RV** (sign-in + dead session) |

Notes: no authorization retry loop was observed (3 requests per failing page, then stop). The
dashboard rendered its failure banner in one load and plain zeros in a later load under the same
fault mode, so its error surface is not reliable. `/login` and `/settings` failure toasts were not
exercised. Full detail, logs and per-route records: `docs/phase8/p8-08-frontend-evidence/`.

## 4. Automated tests — TESTED

`frontend/src/components/ApiState.test.tsx` (7 tests):

| Test | Asserts |
|---|---|
| `shows retry only for retryable failures and calls onRetry` | Retry affordance and callback for 5xx/network |
| `does not offer retry for authorization failures` | 401/403 do not render a Retry loop |
| `names the resource so empty data is not confused with a failure` | Resource-specific copy |
| `renders an explicit empty state` | Empty is visually distinct from error |
| `renders a loading label` | Loading state |
| `summarises partial dashboard failures and retries all queries` | `ApiErrorBanner` aggregates and retries every failed query |
| `renders nothing when there are no failures` | Banner stays hidden on success |

Related suites from the same frontend test run: `apiError.test.ts` (classification of
400/401/403/404/500, timeouts, malformed responses), `time.test.ts`, `alerts.test.ts`.

Results: frontend suite recorded as **42 passed**, `npm run typecheck` clean, `npm run build`
succeeded (`PHASE_8_P8_06_CIRCUIT_BREAKER_RECOVERY_REPORT.md` §6, 2026-11-28). Not re-run during
this documentation phase.

## 5. Runtime evidence — scope

* Phase 8 E2E (`%TEMP%/sw_phase8_e2e_x7hwe7ni/evidence.json`) is **API-only**: it exercises the
  backend with HTTP clients and a real agent. **It does not render the frontend.**
* P8-08 (2026-11-30) added the missing browser evidence: 17 routes driven against an isolated
  backend through a fault-injecting proxy, with DOM text, console traces, screenshots and the full
  proxy request log stored under `docs/phase8/p8-08-frontend-evidence/`.
* The only page-level runtime observations are the Phase 7 ones recorded in
  `FRONTEND_ERROR_STATE_MATRIX.md`: Dashboard with real alerts, Alerts with the backend stopped
  ("Unable to load alerts. Please try again." + Retry), and Alert details evidence tab. Those were
  performed in the previous phase against that phase's build.

## 6. Known gaps and limitations — KNOWN LIMITATION

1. **No page-level test harness.** Success/empty/error rendering per page is not snapshot-tested or
   component-tested; the shared primitives are.
2. **No automated guard that `placeholderData` stays removed.** The Phase 7 regression is
   documented, not enforced by a test.
3. **RulesPage** is an unrouted component without `ApiState` (dead code).
4. **Settings/Login** are form-driven; only their failure toasts exist, with no automated test.
5. **Partial dashboard failure** is unit-tested, not exercised live (e.g. one endpoint down, others
   up).
6. **Malformed-response UI** is unit-tested via `MalformedResponseError`; no page was driven with a
   malformed live payload.
7. **401 refresh flow** (single refresh attempt, redirect to `/login`) is implemented in the axios
   interceptor but not exercised in a browser during Phase 8.
8. **Known backend data defect visible in the UI:** the dashboard's Online Endpoints / Endpoint
   Health cards were wrong in Phase 7 because of the status-enum representation defect. Phase 8's
   normalisation addresses the data source, but the cards were not visually re-verified in this
   phase.
9. **Defects confirmed by P8-08 runtime verification (no fix applied, approval requested):**
   `/services` Rules-of-Hooks crash; `/service/:id` null-`dependencies` crash; unguarded `.data`
   crashes on `/agents`, `/alerts`, `/audit`; failure-renders-as-empty on `/endpoints`,
   `/processes`, `/process-explorer`, `/windows-events`, `/rules`, `/reports`,
   `/enrollment-tokens` and the alerts list of `/ai-investigation`; 401/403 copy never surfaced
   (`Session expired` / `Access denied` exist in `apiError.ts` but are unused by pages); no error
   boundary above the routed pages.

## 7. Status summary

| Aspect | Status |
|---|---|
| Shared loading/empty/error/retry components and classification | IMPLEMENTED, TESTED (7 + related suites) |
| All routed data pages use the shared states | IMPLEMENTED (15/16; Settings is form-only) |
| Typecheck, unit tests, production build | TESTED |
| Success + empty rendering, all 17 routes | RUNTIME VERIFIED 2026-11-30 (2 crashes) |
| HTTP 500 handling, all data routes | RUNTIME VERIFIED 2026-11-30 (4 crashes, 7 silent empties) |
| 401 / 403 / dead-session handling | RUNTIME VERIFIED 2026-11-30 (dead session PASS; 401/403 not surfaced) |
| Recovery without app restart | RUNTIME VERIFIED 2026-11-30 (alert detail PASS; service detail FAIL) |
| Settings / Login failure toasts | NOT TESTED |
| Malformed response, partial dashboard failure | NOT TESTED (unit tests only) |
| Page-level automated tests | NOT TESTED (none exist) |
| Page-level runtime evidence | `docs/phase8/p8-08-frontend-evidence/` + `PHASE_8_P8_08_FRONTEND_VERIFICATION_REPORT.md` |
