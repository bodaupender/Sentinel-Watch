# WP-01 — ROUTE ERROR BOUNDARIES AND SAFE API DATA ACCESS

**Authorization:** APPROVED — WP-01 only
**Date:** 2026-11-30
**Branch / HEAD:** `main` @ `e3cce92d24a7aa4550ffd175d6da959f349b3816` (unchanged; nothing committed)
**Source of truth:** `SENTINELWATCH_MASTER_DEFECT_REGISTER.md` (SW-003, SW-004)

---

## 1. Findings addressed

| Finding | Severity | Status after WP-01 |
|---|---|---|
| **SW-003** — unguarded `.data` on an undefined query result (`/agents`, `/alerts`, `/audit`) | MEDIUM | **FIXED AND VERIFIED** |
| **SW-004** — no route-level error boundary (one page exception blanks the shell) | MEDIUM | **FIXED AND VERIFIED** |

Out of scope and untouched: SW-001, SW-002, SW-005 … SW-102, WP-02 … WP-10. See §8.

---

## 2. Root causes (confirmed before editing)

**SW-003.** Each page destructured the query and then assumed the response object existed
whenever `isLoading` was false:

```tsx
const { data: agentsResponse, isLoading, error } = useQuery<AgentListResponse, Error>({...})
if (isLoading) { ...skeleton... }
if (error) { ...ApiErrorState... }
const agentsData = agentsResponse as AgentListResponse   // ← undefined in the paused state
...
agentsData.data?.length === 0                             // ← TypeError
```

`isLoading` is `isPending && isFetching`. TanStack Query v5 pauses retries when the document is
not focused (`focusManager.isFocused()`), leaving `status: "pending"`, `fetchStatus: "paused"`,
`isFetching: false`, `error: null` and `data: undefined`. All three guards therefore miss, the cast
converts `undefined` to a truthy-typed object for the compiler, and the first property access
throws. The same shape occurs while an offline query waits, and during the retry back-off window.

**SW-004.** `App.tsx` nests `ProtectedRoute → Layout → Outlet`, and `Layout` rendered `<Outlet />`
directly. No `componentDidCatch`/`getDerivedStateFromError` existed anywhere, so React unmounted the
whole root on the first page exception (P8-08 evidence: `#root.children.length === 0`).

---

## 3. Files changed

| File | Change |
|---|---|
| `frontend/src/components/RouteErrorBoundary.tsx` | **new** — reusable boundary with fallback UI, "Try again", "Back to dashboard", console reporting |
| `frontend/src/components/layout/Layout.tsx` | wraps `<Outlet />` in the boundary, keyed by `location.pathname` |
| `frontend/src/components/ApiState.tsx` | adds `ApiPendingState` (`role="status"`) for the paused/pending query state |
| `frontend/src/pages/AgentsPage.tsx` | adds the pending branch before the table, removes the unsafe cast |
| `frontend/src/pages/AlertsPage.tsx` | same |
| `frontend/src/pages/AuditPage.tsx` | same |
| `frontend/src/components/RouteErrorBoundary.test.tsx` | **new** — containment + recovery tests |
| `frontend/src/pages/__tests__/wp01-safe-data.test.tsx` | **new** — 19 page-level tests (paused, failed, empty, populated, resume, auth, shell) |

No other frontend file was edited. Backend, agent, migrations and configuration were not touched.

---

## 4. Changes made

### 4.1 Boundary

`RouteErrorBoundary` is a class component (React only exposes `getDerivedStateFromError` there):

* renders `children` untouched when there is no error, so the normal path is byte-for-byte the
  previous tree;
* on error renders `role="alert"` with the title "This page could not be displayed", the exception
  message, **Try again** (clears the boundary error and re-renders the route) and **Back to
  dashboard** (SPA `Link`, no reload);
* calls `console.error('[RouteErrorBoundary] route render failed', error, componentStack)` — the
  failure is never swallowed, and page-level error UI is not replaced.

`Layout` mounts it around the outlet and keys it with `location.pathname`:

```tsx
<main className="min-w-0 flex-1 overflow-auto p-4 md:p-6">
  <RouteErrorBoundary key={location.pathname}>
    <Outlet />
  </RouteErrorBoundary>
</main>
```

Header, sidebar, authentication state and routing therefore stay mounted; navigating to another
route remounts the boundary (fresh state) and recovers without a reload.

### 4.2 Paused/pending state

`ApiPendingState` renders a neutral `role="status"` card — "Waiting to retry … the request is paused
and will resume when this window is active again" — with a **Retry now** button wired to the
existing `refetch()`.

Each page now has an explicit branch between the error branch and the table:

```tsx
if (!agentsResponse) {
  return (
    <Card>
      <CardContent className="py-6">
        <ApiPendingState resource="agents" onRetry={() => refetch()} />
      </CardContent>
    </Card>
  )
}
const agentsData = agentsResponse      // typed truth, no cast
```

* `isLoading` → existing skeleton (unchanged).
* `error` → existing `ApiErrorState` with Retry (unchanged).
* no data and no error → new pending card (previously: crash).
* `data` → table, with the existing "No agents found" branch for a valid empty result (unchanged).
* No retry policy, `staleTime`, `networkMode` or polling was added or changed.

The same three-branch structure was applied identically to alerts and audit so the states cannot
diverge between pages.

---

## 5. Tests executed and results

All commands run in `frontend/` on the machine, statuses captured explicitly.

| Command | Result |
|---|---|
| `npx vitest run` | **PASS** — 6 files, **63 tests** (42 pre-existing + 21 new: 19 page tests and 2 boundary tests) |
| `npx tsc --noEmit` | **PASS** — no output |
| `npm run build` (`tsc && vite build`) | **PASS** — `BUILD_EXIT=0`, `✓ built in 13.96s` |
| Browser: isolated stack (backend `:8121`, fault proxy `:8120`, Vite `:4310`) | **PASS** — see §5.2 |

New tests cover the eleven required scenarios:

| Required scenario | Where |
|---|---|
| 1-3. `/agents`, `/alerts`, `/audit` with API unavailable | `describe.each(pages)` → "shows a genuine failure as an error state, never as empty data" |
| 4. Query paused while unfocused, each route | "does not crash or show empty data while the query is paused" (focusManager) + "query paused while offline" |
| 5. Focus returns and retry succeeds | "resumes and renders data when the window becomes focused again"; "recovers with a manual retry once the browser is online" |
| 6. Valid empty data | "renders valid empty data as an empty table" (×3) |
| 7. Valid populated data | "renders valid populated data unchanged" (×3) |
| 8. Deliberate render exception | `RouteErrorBoundary.test.tsx` → "contains the exception and keeps the application shell mounted" |
| 9. Recovery without reload | "recovers a fixed route without a reload" (Try again renders the healed child) |
| 10. Authentication redirect | "still redirects unauthenticated visitors to the login route" |
| 11. Navigation and shell | "renders protected routes inside the shell and keeps navigation available" + shell assertions in both tests |

### 5.1 Test notes

* The page tests mock `@lib/api`; they assert on rendered text, not implementation details.
* `jsdom` in this environment exposes no `window.localStorage` and no `matchMedia`; the test file
  installs minimal stand-ins in a `vi.hoisted` block (test-only; application code unchanged).
* The failure test asserts the error card shows the resource name and a Retry button and that the
  empty-state string is absent — the exact regression that P8-08 mis-attributed.

### 5.2 Browser verification (real application, real backend, fault proxy)

After sign-in on the seeded database, with the window occluded (the same condition that produced the
P8-08 misdiagnosis):

| Scenario | Observed |
|---|---|
| `/agents` + proxy `http500` | `role="status"`: "Waiting to retry / Loading agents has not completed. The request is paused…" + **Retry now**; sidebar, header and navigation fully rendered. Previously: blank app, `#root === 0` |
| `/alerts` + `http500` | "Loading alerts has not completed…" pending card, shell intact |
| `/audit` + `http500` | "Loading the audit log has not completed…" pending card, shell intact |
| `/service/<real id>` in `live` mode (SW-002 still open, deliberately) | Boundary fallback: title "This page could not be displayed", message, `Cannot read properties of null (reading 'map')`, **Try again** + **Back to dashboard**; header/sidebar present |
| Click **Agents** from the crashed state | Navigated in place and rendered the live table (`p8-08-endpoint` visible) — recovery without reload |
| Console | `[RouteErrorBoundary] route render failed TypeError: …` logged; React's own "recover using the error boundary you provided, RouteErrorBoundary" message confirms containment |

Evidence files: `docs/phase8/p8-09-reverification/wp01-harness.log`,
`docs/phase8/p8-09-reverification/wp01-vite.log`. The stack was stopped afterwards; ports
`:8120`, `:8121`, `:4310` are free.

Disclosure: the harness was restarted against the existing P8-08 run directory to reuse its seeded
database, which again rewrote that run's `runtime.json` (`restarted_at`, `reused_run_dir`) and
appended to its `proxy.log`. No browser record, console trace, screenshot or seed file was touched.

---

## 6. Before / after

| Situation | Before | After |
|---|---|---|
| `/agents`, `/alerts`, `/audit` fail while the tab is unfocused | `TypeError`, whole app unmounted, blank page | Pending card, shell usable, auto-resume on focus |
| Same pages, request has failed in a focused tab | Error card (already correct) | Unchanged |
| Same pages, valid empty result | "No agents/alerts/audit entries found" | Unchanged |
| Same pages, populated | Table | Unchanged |
| Any routed page throws | Whole app unmounts; reload needed | Contained fallback inside the shell; navigate away or Try again; error logged |
| Authentication redirect / login | Protected → `/login` | Unchanged (regression-tested) |
| Navigation shell | Sidebar/header | Unchanged when a route crashes (previously gone) |

---

## 7. Remaining limitations

1. **SW-001 and SW-002 are still open by design.** `/services` and `/service/:id` still throw; the
   boundary now contains them instead of blanking the application. The fallback is therefore
   reachable on those two routes today — this is the intended containment, not a regression.
2. **Manual retry in an unfocused tab stays paused.** Clicking **Retry now** while the window is not
   focused performs one attempt; if it fails, TanStack pauses the remaining retry and the pending
   card returns. The error only replaces it once retries are exhausted or the window is focused.
   This is v5's documented behaviour; no retry policy was changed to work around it.
3. **No infinite retry/polling was introduced** — the pending card has a manual action only, and the
   focus event is what resumes the query.
4. The pending card is a rendering change on three list pages; the equivalent dashboard and other
   pages are covered by WP-07 in the roadmap and were deliberately not modified.
5. Tests use jsdom polyfills (localStorage, matchMedia, ResizeObserver) because of the Node/jsdom
   combination on this machine; the same tests would run unchanged under a normal setup.
6. Browser checks used the occluded window (which is what makes them meaningful for SW-003); the
   focused-tab error path was not re-photographed in this work package because WP-01 does not touch
   it and it was verified in P8-09.

---

## 8. Scope confirmation

* WP-02 … WP-10: **not implemented.** No change to ServicesPage hook order, ServiceInvestigation
  null guards, organisation state, telemetry counters, compression, CSP, observability or docs.
* Backend, agent, database, migrations and configuration: **not modified.**
* No commit, push, deploy or submit; no `git reset`, `clean`, `checkout` or `restore`.
* Pre-existing modified/untracked/deleted files were preserved untouched.

---

## 9. Git preservation comparison

| Snapshot | Entries | Breakdown |
|---|---|---|
| Before WP-01 (after P8-09) | 156 | 70 modified, 85 untracked, 1 deleted |
| After WP-01 | 161 | 71 modified, 89 untracked, 1 deleted |

Delta, all attributable to WP-01: `Layout.tsx` became modified (+1 M); four new untracked paths —
`RouteErrorBoundary.tsx`, `RouteErrorBoundary.test.tsx`, `pages/__tests__/` and this report (+4 ??).
`ApiState.tsx` and the three page files were already untracked/modified before this work package, so
their edits do not change the counts, and `SENTINELWATCH_MASTER_DEFECT_REGISTER.md` was already
untracked when its SW-003/SW-004 status cells were updated. HEAD is unchanged (`e3cce92`) and the
deletion is still the same pre-existing one.

**Fixes were not committed** — they are left in the working tree for review.

---

## 10. Classification

| Finding | Classification |
|---|---|
| SW-003 | **FIXED AND VERIFIED** — unit tests on all three routes (paused, failed, empty, populated, resume) plus live browser paused-state checks |
| SW-004 | **FIXED AND VERIFIED** — unit containment/recovery tests plus a real crash (`/service/:id`) contained at runtime |

STOP — WP-01 is complete. WP-02 has not been started and awaits approval.
