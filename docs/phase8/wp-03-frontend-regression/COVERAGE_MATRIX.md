# WP-03 — FRONTEND REGRESSION COVERAGE MATRIX

**Date:** 2026-11-30 · **Commit:** `e3cce92` · **Runner:** Vitest 2.1.9, jsdom

Logs in this directory: `vitest-run.log`, `vitest-run-repeat.log` (second consecutive run),
`tsc.log`, `build.log`, `coverage-attempt.log`.

---

## 1. Suite totals

| Test file | Tests | Scope |
|---|---|---|
| `src/lib/time.test.ts` | 12 | relative/absolute time formatting |
| `src/lib/alerts.test.ts` | 6 | alert-list envelope parsing (malformed payloads) |
| `src/lib/apiError.test.ts` | 9 | error classification |
| `src/components/ApiState.test.tsx` | 15 | error/empty/loading/banner components, retry visibility |
| `src/components/RouteErrorBoundary.test.tsx` | 3 | containment, Try again, Back to dashboard |
| `src/pages/__tests__/wp01-safe-data.test.tsx` | 19 | agents/alerts/audit query states + auth/shell (WP-01) |
| `src/pages/__tests__/wp02-services-hooks.test.tsx` | 12 | Services hooks + states/filters/sort (WP-02) |
| `src/pages/__tests__/api-states.test.tsx` | 21 | HTTP 400/401/403/404/500/network, null/undefined data, retry bounds |
| `src/pages/__tests__/soc-workflows.test.tsx` | 4 | dashboard→alerts, alert detail, rules, processes |
| **Total** | **101** | 9 files |

Two consecutive full runs: **101 passed / 0 failed** both times.

---

## 2. API query-state matrix

| State | /agents | /alerts | /audit | /services |
|---|---|---|---|---|
| Initial loading (skeleton) | ✔ | ✔ | ✔ | ✔ |
| Populated | ✔ | ✔ | ✔ | ✔ |
| Valid empty | ✔ | ✔ | ✔ | ✔ |
| HTTP 400 | ✔ | ✔ | ✔ | — |
| HTTP 401 "Session expired", no Retry | — | ✔ | — | — |
| HTTP 403 "Access denied", no Retry | — | — | ✔ | — |
| HTTP 404 "Not found", no Retry | ✔ | ✔ | ✔ | — |
| HTTP 500 | ✔ | ✔ | ✔ | ✔ |
| Network failure | ✔ | ✔ | ✔ | ✔ |
| Paused (unfocused / offline) | ✔ | ✔ | ✔ | ✔ |
| Recovery on focus | ✔ | ✔ | ✔ | ✔ |
| Retry action recovers | ✔ | — | — | ✔ |
| Retry count bounded (no loop) | ✔ | — | — | — |
| `data: null` | ✔ | ✔ | ✔ | — |
| `data: undefined` (rejected by TanStack) | ✔ | ✔ | ✔ | — |

`—` = not implemented in this work package (the shared components and three-page matrix make the
behaviour identical; marked as a gap rather than claimed covered).

---

## 3. Route coverage

| Route | Page | Covered | Notes |
|---|---|---|---|
| `/` | Dashboard | ✔ | summary cards, recent alerts, View all navigation |
| `/agents` | AgentsPage | ✔ | all states, paused, null/undefined |
| `/alerts` | AlertsPage | ✔ | all states, 401/403, navigation target |
| `/alert/:id` | AlertInvestigationPage | ✔ | detail, history, notes, AI status |
| `/audit` | AuditPage | ✔ | states, 403, null/undefined |
| `/rules` | DetectionRulesPage | ✔ | list rendering |
| `/processes` | ProcessesPage | ✔ | list rendering + endpoint filter source |
| `/services` | ServicesPage | ✔ | hooks regression, states, search, sort, clear, paused |
| `/login` | LoginPage | ✔ (redirect only) | redirect asserted; form submission not tested |
| `/service/:id` | ServiceInvestigationPage | ✘ | crashes on `null` dependencies (SW-002, open); covered only as boundary containment |
| `/endpoints` | EndpointManagementPage | ✘ | not covered in WP-03 |
| `/process-explorer` | ProcessExplorerPage | ✘ | not covered |
| `/windows-events` | WindowsEventsPage | ✘ | not covered |
| `/reports` | ReportsPage | ✘ | not covered |
| `/settings` | SettingsPage | ✘ | not covered |
| `/enrollment-tokens` | EnrollmentTokensPage | ✘ | not covered |
| `/ai-investigation` | AIInvestigationPage | ✘ | not covered |

Independently verified in P8-09 by browser (not automated): `/endpoints`, `/reports`,
`/process-explorer`, `/windows-events`, `/enrollment-tokens`, `/ai-investigation` all render their
error states correctly. The 401 and 403 page assertions were exercised on `/alerts` and `/audit`
respectively (and on `/endpoints` in the WP-01 browser run), not on every page.

---

## 4. Workflows

| Journey | Covered | What is asserted |
|---|---|---|
| Dashboard → View all → Alerts | ✔ | dashboard summary renders, link navigates, alerts route loads and requests its data |
| Alert detail investigation | ✔ | summary, rule name, MITRE technique, history/notes/AI endpoints called |
| Agent list triage surface | ✔ | list, empty, error, paused |
| Detection rules | ✔ | custom rule listed, no error |
| Audit records | ✔ | list, 403, null data |
| Service inventory | ✔ | list, search, sort, filters reset, error/recovery |
| Process inventory | ✔ | list rendering with endpoint filter data |
| Login redirect | ✔ | unauthenticated `/agents` → login, no protected heading |
| Route crash containment | ✔ | fallback, shell, Try again, Back to dashboard |

---

## 5. Defects protected by regression tests

| Defect | Test | Detection mechanism |
|---|---|---|
| **SW-001** `/services` hook order | `wp02… > loads, then renders the populated state…` | Loading → success transition; proven to fail with "Rendered more hooks than during the previous render" when the hook is moved back |
| **SW-003** undefined `.data` crash | `wp01…` (3 pages) + `api-states…` (paused/null/undefined) | Page must render a status/error state, never throw; no empty-success text |
| **SW-004** no error boundary | `RouteErrorBoundary.test.tsx` (3) | Throwing child → fallback + shell; without the boundary React unmounts the root and no `alert` exists |
| Pending-state regression | `api-states…`, `wp01…`, `wp02…` | `role="status"` with "Waiting to retry" instead of empty table |

---

## 6. Not covered (documented gaps)

1. `/endpoints`, `/process-explorer`, `/windows-events`, `/reports`, `/settings`,
   `/enrollment-tokens`, `/ai-investigation` — no automated tests yet.
2. `/service/:id` — blocked by SW-002; only boundary containment is tested.
3. Login form submission, registration, MFA, logout.
4. Axios 401 → refresh → retry interceptor (`src/lib/api.ts`) — no unit tests.
5. Organisation switching / stale organisation state (SW-006 is open; asserting current
   behaviour would encode the defect).
6. SSE `LiveUpdatesBridge`, theme persistence, CSV export handlers, triage/resolve/note mutations.
7. Malformed payload rendering on a live page (unit-tested parser only).

---

## 7. Instrumentation

`npx vitest run --coverage` was attempted:
`MISSING DEPENDENCY  Cannot find dependency '@vitest/coverage-v8'` (logged in
`coverage-attempt.log`). No coverage provider is installed and none was added, so **no coverage
percentage is reported**. Figures above are counts of files, tests and explicitly enumerated
states, not line/branch coverage.

---

## 8. Stability

* Three consecutive full-suite executions in this session: 101/101 each time.
* One timing assertion exists (retry-bounds test waits 250 ms to prove the request count stops
  growing); everything else is state- or role-based via `findBy*`/`waitFor`.
* jsdom in this environment lacks `localStorage`, `matchMedia` and `ResizeObserver`; test files
  install stubs before importing the app. No application code depends on those stubs.
* Suite exits 0 with no open-handle warnings; no leaked intervals observed.
