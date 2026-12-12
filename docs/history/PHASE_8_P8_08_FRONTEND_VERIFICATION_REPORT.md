# PHASE 8 — P8-08 FRONTEND PAGE VERIFICATION REPORT

**Date:** 2026-11-30 (observations 2026-11-29T03:11Z – 2026-11-30T01:52Z UTC)
**Branch / HEAD:** `main` @ `e3cce92d24a7aa4550ffd175d6da959f349b3816`
**Scope:** individually verify every routed frontend page under success, empty, API-failure,
authentication-failure and recovery conditions using a real browser against an isolated backend.
**Change policy:** no application source or test file was modified. This report documents
findings and requests approval for fixes.

---

## 1. Constraints and what this report can claim

* All observations are browser runtime observations taken against a **real** backend, a real
  SQLite database and a fault-injecting proxy. They are not inferred from the shared
  `ApiState` unit tests.
* Verification ran on an isolated stack; the developer's own backend on `127.0.0.1:8001`
  (PID 24024) and `backend/data` were never touched.
* Screenshots are best-effort: the Freebuff window was partly occluded during the second run, so
  several captures are under-painted. **The authoritative evidence is the recorded DOM text,
  role/aria snapshot, and the proxy request log** stored next to each capture.
* Nothing was committed, pushed, deployed or submitted.

---

## 2. Isolated stack

| Piece | Address | Notes |
|---|---|---|
| Backend (real FastAPI app) | `127.0.0.1:8121` | temp SQLite DB, JWT secret `p8-08-isolated-verification-secret`, rate limiting and retention disabled |
| Fault-injecting proxy | `127.0.0.1:8120` | modes `live`, `empty`, `http500`, `unavailable`, `unauthorized`, `forbidden`, `auth_expired`; `/__control`, `/__evidence`, `/__state` |
| Frontend (Vite dev, real app) | `127.0.0.1:3000` | generated config proxies `/api` → `:8120` |
| Harness | `scripts/phase8_p8_08_frontend_verify.py` | boots backend, seeds, proxies, persists evidence |
| Evidence analysis | `scripts/phase8_p8_08_analyze_evidence.py` | builds `route-matrix.json/.csv` and `summary.json` |

Data seeded through the public HTTP API (registration, login, agent ingest, then ORM rows for
alerts/evidence/rules/audit): 1 agent, 2 processes, 2 services, 3 Windows events, 9 alerts,
1 custom rule, 23 built-in rules, 3 audit entries, 1 enrollment token, 2 evidence records.

Failure modes: `http500` returns `{"detail": …}` with HTTP 500 for every non-auth API path;
`unavailable` closes the socket; `unauthorized`/`forbidden` return 401/403; `auth_expired` rejects
**every** API call including refresh; `empty` forwards real responses and rewrites collections to
valid empties. `/api/v1/auth/*` stays live in the other fault modes so a page-level data failure
cannot destroy the session under test.

Two runs exist under `docs/phase8/p8-08-frontend-evidence/runs/`:

* `20261129T031121Z-e3cce92` — scenario A/B baseline (also contains invalid early sweeps, see §7).
* `20261130T005106Z-e3cce92` — scenarios C/D/E plus confirmation of A/B defects.
* `20261129T031011Z-e3cce92-failed-bootstrap` — retained failed seed attempt (audit only).

---

## 3. Route inventory (from `frontend/src/App.tsx`)

Seventeen routes, not the "17 pages" assumed earlier: `/login` plus sixteen protected routes.

| # | Route | Component | Data-driven |
|---|---|---|---|
| 1 | `/login` | `LoginPage` | form only |
| 2 | `/` | `DashboardPage` | yes (7 queries) |
| 3 | `/agents` | `AgentsPage` | yes |
| 4 | `/endpoints` | `EndpointManagementPage` | yes |
| 5 | `/processes` | `ProcessesPage` | yes |
| 6 | `/process-explorer` | `ProcessExplorerPage` | yes |
| 7 | `/services` | `ServicesPage` | yes |
| 8 | `/service/:id` | `ServiceInvestigationPage` | yes |
| 9 | `/alerts` | `AlertsPage` | yes |
| 10 | `/ai-investigation` | `AIInvestigationPage` | yes |
| 11 | `/alert/:id` | `AlertInvestigationPage` | yes |
| 12 | `/windows-events` | `WindowsEventsPage` | yes |
| 13 | `/rules` | `DetectionRulesPage` | yes |
| 14 | `/reports` | `ReportsPage` | yes |
| 15 | `/audit` | `AuditPage` | yes |
| 16 | `/settings` | `SettingsPage` | profile via `/auth/me` |
| 17 | `/enrollment-tokens` | `EnrollmentTokensPage` | yes |

Reachability notes:

* **`RulesPage.tsx` is an orphan.** It is imported nowhere, `/rules` renders `DetectionRulesPage`,
  and the only textual match is the exported component name. Verified by inspecting `App.tsx`
  and every importer. No route renders it, so it was not tested as a page.
* **`/enrollment-tokens` has no sidebar link**; it is reachable by URL only (confirmed in the
  rendered navigation).
* A separate Vite server on `127.0.0.1:3100` and a pre-existing backend on `127.0.0.1:8001` were
  running on this machine; both were left untouched and are not part of this evidence.

---

## 4. Method

1. Recorded branch, HEAD and full `git status` before touching anything.
2. Booted the isolated stack, seeded data, and confirmed every endpoint returned 200.
3. For each route and scenario: full page load (`http://127.0.0.1:3000<route>?p808=<nonce>`),
   settle, then capture `document.body.innerText`, all `[role=alert]` nodes, button labels,
   table row counts, `#root.children.length`, and the network activity in `proxy.log`.
4. Where a page appeared to swallow a failure, the observation was repeated with a 6-second
   settle so a slow retry/backoff could not be mistaken for a silent empty state.
5. Console exceptions were captured for every crash (`console/*.txt`) and request counts were
   checked for retry loops.

`#root.children.length === 0` is the crash signal: an uncaught render error unmounts the whole
React tree because there is no error boundary above the routed pages.

---

## 5. Scenario results

Legend: PASS = correct UI for that condition; FAIL = wrong UI (usually an empty state hiding a
failure); CRASH = page/app threw and the screen went blank; PARTIAL = an error is shown but the
copy/behaviour is wrong or unverifiable; N/T = not tested (stated why).

### 5.1 Success (A) and empty (B)

| Route | A success | B empty |
|---|---|---|
| `/login` | PASS (sign-in → dashboard) | n/a |
| `/` | PASS (real counts) | PASS (per-widget empty copy) |
| `/agents` | PASS | PASS |
| `/endpoints` | PASS | PASS |
| `/processes` | PASS | PASS |
| `/process-explorer` | PASS | PASS |
| `/services` | **CRASH** | **CRASH** |
| `/service/:id` | **CRASH** | n/a (no empty service detail in seed) |
| `/alerts` | PASS | PASS |
| `/ai-investigation` | PASS (no alerts to investigate) | PASS |
| `/alert/:id` | PASS (full detail, tabs) | n/a |
| `/windows-events` | PASS | PASS |
| `/rules` | PASS | PASS |
| `/reports` | PASS | PASS |
| `/audit` | PASS | PASS |
| `/enrollment-tokens` | PASS | PASS |
| `/settings` | PASS (real profile) | n/a |

Empty states are genuinely distinct from errors on these pages — the empty copy is explicit
("No alerts yet. Alerts generated by detection rules will appear here.", "Showing 1 to 0 of 0
results", chart placeholders).

### 5.2 API failure (C): HTTP 500 and network down

| Route | 500 (verified) | Network down |
|---|---|---|
| `/` | PASS (banner + per-source reasons + Retry all, stats "Unavailable") — but see DEF-06 | **FAIL** (zeros/"No alert data available", no banner) |
| `/agents` | **CRASH** | (crash class, not repeated) |
| `/endpoints` | **FAIL** (empty table, no error) | **FAIL** (same) |
| `/processes` | **FAIL** (empty table, no error, 6 s settle) | not repeated |
| `/process-explorer` | **FAIL** (empty grid, no error) | not repeated |
| `/services` | **CRASH** | not repeated |
| `/service/:id` | PARTIAL (error card + Retry; Retry inert in that tab) | PASS (error card) |
| `/alerts` | **CRASH** | not repeated |
| `/ai-investigation` | PARTIAL (alerts failure looks like "No alerts to investigate yet") | not repeated |
| `/alert/:id` | PASS (error card + Retry) | not repeated |
| `/windows-events` | **FAIL** (empty table, 6 s settle) | not repeated |
| `/rules` | **FAIL** (empty rule table, 6 s settle) | not repeated |
| `/reports` | **FAIL** (all totals 0, no error) | not repeated |
| `/audit` | **CRASH** | not repeated |
| `/enrollment-tokens` | **FAIL** (empty table, 6 s settle) | not repeated |
| `/settings` | PASS (profile renders; auth endpoints stay live in this mode, so "data failure" does not apply) | n/a |

### 5.3 Authentication (D)

| Case | Result |
|---|---|
| Data 401 with a working refresh (`unauthorized`) | `/alerts` **CRASH**; `/endpoints` **FAIL** (empty table, no "Session expired"); `/service/:id` PARTIAL (generic "Request failed") |
| Data 403 (`forbidden`) | `/endpoints` **FAIL** (empty table, no "Access denied"); `/service/:id` PARTIAL (generic "Request failed") |
| Dead session, every API 401 including refresh (`auth_expired`) | PASS — app redirects to `/login` |
| Infinite retry / loop | PASS — no loops. Each failing page issued 3 requests then stopped; the interceptor refreshed twice |

No retry button is offered for 401/403 on the pages that do show an error, so there is no
authorization retry loop. The problem is that most pages never show the authorization state at all.

### 5.4 Recovery (E)

| Case | Result |
|---|---|
| `/alert/:id`: 500 → error card → proxy `live` → click Retry | **PASS** — error cleared, full real alert rendered, no reload (fresh tab) |
| `/service/:id`: 500 → error card → `live` → click Retry | **FAIL** — no request was issued after the click; page stayed on the error card. A reload in `live` mode then **crashed** on the null-`dependencies` defect |
| `/` after proxy returns to `live` | data returns on the next query/focus cycle; no app restart needed |

---

## 6. Defects found (no code changed — approval requested)

### P8-08-DEF-01 — `/services` violates the Rules of Hooks (CRASH)
`ServicesPage.tsx` calls `useQuery` for agents (~line 186/329 in the built page) **after** early
`isLoading` / `error` returns (~121/167). Loading→settled changes the hook count.

Console proof (`runs/20261130T005106Z-e3cce92/console/services-http500.txt`):

```
Warning: React has detected a change in the order of Hooks called by ServicesPage
  ... 13. useSyncExternalStore  →  13. useSyncExternalStore
      14. undefined             →  14. useContext
Error: Rendered more hooks than during the previous render.
    at useQuery (…)
    at ServicesPage (…/ServicesPage.tsx:329:35)
```

Reproduced in A (real data), B (empty) and C (500). The whole app blanks
(`screenshots/A-success-services-CRASH-blank.png` in run 1).

### P8-08-DEF-02 — `/service/:id` crashes on real data
`ServiceInvestigationPage.tsx` dereferences `service.dependencies.map` (lines ~170 and ~214).
The seeded service has `dependencies: null`, so a successful response throws
`Uncaught TypeError: Cannot read properties of null (reading 'map')` and the root unmounts.
Reproduced in run 1 (`browser/*a-success-service-detail.json`) and again in run 2
(`screenshots/A-success-service-detail-CRASH-blank.png`). Effect: the service investigation page
is unusable in `live` mode; the 500 error card is the only state that renders.

### P8-08-DEF-03 — unguarded `.data` during the retry window unmounts the app
Three routes crash in the failure path with the same signature, because a query result is
`undefined` while the query is between attempts (`isLoading === false`, `error === null`):

| Route | Point of failure |
|---|---|
| `/agents` | `AgentsPage.tsx:555:68` `agentsData.data` |
| `/alerts` | `AlertsPage.tsx:548:68` |
| `/audit` | `AuditPage.tsx:568:67` |

Console proof in `console/agents-http500.txt`, `console/alerts-http500.txt`,
`console/audit-http500.txt`; screenshots `screenshots/C-http500-agents-CRASH-blank.png` and the
run-1 alerts capture. `/alerts` also crashes on 401, so the session-expiry message can never
appear there.

### P8-08-DEF-04 — failures render as successful empty state (the central acceptance failure)
Seven data pages show their normal empty UI when the request fails, with no banner, no
`role="alert"`, no retry, and identical copy to the genuine empty state:

`/endpoints`, `/processes`, `/process-explorer`, `/windows-events`, `/rules`, `/reports`,
`/enrollment-tokens` (plus the alerts list inside `/ai-investigation`).

Examples captured verbatim:

* `/endpoints` → "Enrolled Agents (0) … Showing 1 to 0 of 0 results" (no error)
* `/processes` → "No processes found" (no error, 6 s settle)
* `/reports` → "Total Alerts 0 … No alert data available" (no error)
* `/windows-events` → "Windows Events (0)" (no error, 6 s settle)

`EndpointsPage.tsx` imports **no** `ApiState` component at all; the other pages import
`ApiErrorState` but their error branch never renders under these conditions. A SOC analyst
cannot distinguish "no data" from "the backend is down" on seven pages.

This is the exact rule the shared layer documents ("a failed request must never render as a
successful empty result") and it is violated at page level.

### P8-08-DEF-05 — authorization failures are not surfaced
`frontend/src/lib/apiError.ts` already defines `Session expired` (401) and `Access denied` (403)
copy, but pages do not use it:

* `/endpoints` on 401 **and** 403 → empty table, no message.
* `/service/:id` on 401 **and** 403 → generic "Request failed / Unable to load this service"
  instead of "Session expired" / "Access denied".

Only the completely dead session (`auth_expired`) behaves correctly, by redirecting to `/login`.

### P8-08-DEF-06 — inconsistent error surfacing on the dashboard + inert Retry observation
Two observations that need a maintainer's judgement:

1. `DashboardPage` rendered the correct `ApiErrorBanner` ("Some dashboard data could not be
   loaded", per-source reasons, "Retry all", stats "Unavailable") —
   `screenshots/C-http500-dashboard-silent-empty.png`. A later load under the **same** `http500`
   mode rendered all zeros with **no** banner and **no** retry control
   (`browser/*c-http500-dashboard-longsettle.json`). The error surface is therefore not reliable.
2. On `/service/:id` and `/alert/:id`, clicking Retry inside the error card in the long-lived tab
   produced **no network request** (proxy log unchanged, two attempts each). In a **fresh tab**
   the identical Retry click worked (`alert-detail` recovery PASS). Root cause not established;
   recorded rather than asserted as a defect.

### Additional UX observations (not defects of this phase's scope)

* A stale `localStorage['sentinelwatch-organization']` from a previous user produced 403 on every
  data request and was never cleared automatically; recovery required manual removal. The
  in-memory `selectedOrganizationId` also survives a re-login within the same page session, so the
  stale org id can outlive `logout()`'s storage cleanup.
* `RulesPage.tsx` is dead code with no `ApiState` error handling.
* `/enrollment-tokens` is unreachable from the navigation.
* `auth_expired` initially did not fault auth endpoints because the harness exempted them before
  the mode branch; the harness was fixed (`AUTH_EXEMPT` no longer bypasses `auth_expired`) and the
  dead-session test was re-run and passed.

---

## 7. Records that were invalidated (kept, not deleted)

The first 500 sweep in run 1 was taken in the main window and a crash cascade left `#root` empty
for the rest of the sweep. Those records are preserved in
`runs/20261129T031121Z-e3cce92/browser/*c-http500-*.json` and are **not** used as evidence. The
same applies to twelve `0341xx–0343xx` dashboard records from a stuck iframe attempt (empty
heading, empty root). Only records captured per-route with a fresh page load are used, and every
one of them is referenced from `route-matrix.json` with its file name and timestamp.

An earlier attempt to test pages inside same-origin iframes was abandoned: the app keeps its
access token in memory, and the iframe harness also wedged the tab's main thread. Full page loads
re-authenticate through the HttpOnly refresh cookie and proved reliable.

---

## 8. Not tested / blocked

| Item | Status |
|---|---|
| `/login` failure toast (wrong password) and `/settings` save-failure toast | **NOT TESTED** — forms were exercised only for successful sign-in; no source was changed, and the phase budget ended after the page-level sweeps |
| Dashboard "Retry all" click behaviour | **NOT TESTED** (banner appeared; the button was not clicked) |
| Malformed-response UI on a real page | **NOT TESTED** (unit-tested only) |
| Partial dashboard failure (one source down, others up) | **NOT TESTED** (all-sources failure only) |
| `empty` mode on `/service/:id`, `/alert/:id` | **NOT TESTED** (no empty variant in the seed) |
| Network-down variant on every page | **PARTIAL** — `/` and `/endpoints` confirmed; the rest use the 500 equivalent |
| PostgreSQL runtime verification | **BLOCKED** (unchanged from earlier phases) |
| Elevated Windows Security-channel collection | **BLOCKED** (unchanged) |
| `RulesPage.tsx` (unrouted) | **N/A** — not a page |

---

## 9. Preservation and repository state

* HEAD unchanged: `e3cce92d24a7aa4550ffd175d6da959f349b3816` on `main`.
* `git status --porcelain`: **153 entries** = 70 modified, 82 untracked, 1 deleted
  (baseline at the start of P8-08 was 150 = 70 modified, 79 untracked, 1 deleted).
  The additional untracked entries are this phase's own artefacts:
  `PHASE_8_P8_08_FRONTEND_VERIFICATION_REPORT.md`,
  `scripts/phase8_p8_08_analyze_evidence.py` and `docs/phase8/p8-08-frontend-evidence/`.
  No pre-existing modified or deleted file was reverted, staged or committed.
* No commit, push, deploy or submission was performed.
* `git status` shows no modification to `frontend/**` or any test file.

---

## 10. Recommendation

The frontend does **not** currently meet P8-08's acceptance criterion that empty data must never be
confused with a failure. Three fixes are needed and each requires approval before implementation:

1. **Error boundary + safe data access** (DEF-02, DEF-03): add a route-level error boundary so a
   single page cannot blank the shell, and guard the `.data` dereferences.
2. **Wire `ApiErrorState`/`ApiErrorBanner` into the seven empty-on-failure pages** (DEF-04), using
   `describeApiError` so 401/403/5xx/network are distinguishable (DEF-05). `EndpointsPage` imports
   no error UI at all.
3. **Fix the hooks violation in `ServicesPage`** (DEF-01) by moving all hooks above the early
   returns.

No P8-09 work, no automatic defect fixes, and no source change was made.

---

## 11. Teardown

Backend (`:8121`), proxy (`:8120`) and Vite (`:3000`) of the isolated stack were stopped; all
three ports are free. The temp SQLite database is kept under `%TEMP%` and referenced by each run's
`runtime.json`. The developer's backend on `127.0.0.1:8001` and the unrelated Vite server on
`127.0.0.1:3100` were not touched.

## 12. Evidence index

```
docs/phase8/p8-08-frontend-evidence/
  route-matrix.json        # every reviewed row with its evidence file and timestamp
  route-matrix.csv         # same rows, spreadsheet form
  summary.json             # verdict counts, crashing routes, failure-as-empty routes
  README.md                # how the evidence was produced and how to reproduce it
  runs/20261129T031121Z-e3cce92/          # A/B baseline (plus invalidated early sweeps)
  runs/20261130T005106Z-e3cce92/          # C/D/E, console traces, screenshots, logs
  runs/20261129T031011Z-e3cce92-failed-bootstrap/   # failed seed attempt (audit only)
```
