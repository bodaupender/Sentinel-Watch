# WP-02 — SERVICES PAGE RULES-OF-HOOKS VIOLATION (SW-001)

**Authorization:** APPROVED — WP-02 only
**Date:** 2026-11-30
**Branch / HEAD:** `main` @ `e3cce92d24a7aa4550ffd175d6da959f349b3816` (unchanged, nothing committed)

---

## 1. Finding addressed

| Finding | Severity | Status after WP-02 |
|---|---|---|
| **SW-001** — `/services` violates the Rules of Hooks ("Rendered more hooks than during the previous render") | HIGH | **FIXED AND VERIFIED** |

---

## 2. Exact root cause

`ServicesPage` called six hooks on the loading render and seven on the success render:

```
 5 × useState  (search, page, sort, order, filters)
 1 × useQuery  (services list)
 ── isLoading → skeleton (return)          6 hooks
 ── error     → ApiErrorState (return)     6 hooks
 1 × useQuery  (agents for the filter)     ← line 248, after the early returns
```

The agents query was declared *between* the early returns and the main `return`, so the moment the
services request settled, React saw one more hook than on the previous render and threw:

```
Warning: React has detected a change in the order of Hooks called by ServicesPage
Error: Rendered more hooks than during the previous render.
    at useQuery (…)
    at ServicesPage (…/ServicesPage.tsx:329:35)
```

With no error boundary at the time (SW-004), React unmounted the root — the blank page recorded in
P8-08 (`#root.children.length === 0`, `console/services-http500.txt`).

No hook was called inside a loop, callback or condition; no custom hook in the page was at fault.
The violation was purely the placement of one `useQuery` below conditional returns.

---

## 3. Files changed

| File | Change |
|---|---|
| `frontend/src/pages/ServicesPage.tsx` | agents filter query moved above every early return; unsafe `as ServiceListResponse` cast removed; explicit paused-state branch added |
| `frontend/src/pages/__tests__/wp02-services-hooks.test.tsx` | **new** — 9 regression tests, including the loading→success transition that used to throw |

No other file was touched. Backend, agent, migrations and configuration are untouched.

---

## 4. Code changes

1. **Hook order.** The agents filter query now sits immediately after the services query, before
   `handleSort`, `clearFilters` and the badge helpers — and therefore before `if (isLoading)` and
   `if (error)`:

```tsx
const { data: servicesResponse, isLoading, error, refetch } = useQuery<ServiceListResponse, Error>({ … })

// Declared with every other hook, above the loading/error returns: this query used to
// live below them, so the success render called one more hook than the loading render.
const { data: agentResponse } = useQuery<{ data: { id: string; hostname: string; status: string }[] }>({
  queryKey: ['agents', 'service-filter'],
  queryFn: async () => (await api.get('/api/v1/agents?limit=100')).data,
})
```

2. **Data safety on the same page.** The cast is gone and the page has an explicit branch for the
   paused/undefined query state, using the WP-01 component:

```tsx
if (!servicesResponse) {
  return (
    <Card>
      <CardContent className="py-6">
        <ApiPendingState resource="services" onRetry={() => refetch()} />
      </CardContent>
    </Card>
  )
}
const servicesData = servicesResponse
```

   **Scope disclosure:** this second change is the SW-003 pattern applied to `/services`. It was
   required to make required test 6 (background-tab paused query) meaningful — without it the page
   dereferences `undefined` in exactly the state the test exercises. It changes one page only and no
   other finding; flagged here for approval rather than folded in silently.

3. **Not changed:** loading skeleton, error card, filters, selects, search, sort, export, pagination,
   stale-telemetry banner, table, dropdown actions, responsive classes, `refetchInterval`, query keys
   and the `RouteErrorBoundary` wiring from WP-01. The React error is not suppressed; the hook was
   moved.

---

## 5. Proof that the test reproduces the original defect

The fixed code was temporarily reverted to the original ordering and the headline test was run:

```
npx vitest run src/pages/__tests__/wp02-services-hooks.test.tsx -t "loads, then renders the populated state"
  × ServicesPage hook order (SW-001) > loads, then renders the populated state …
  Error: Rendered more hooks than during the previous render.
  Tests  1 failed | 8 skipped (9)
```

The fix was then restored and the same test passed. This is the same error text recorded in the
P8-08 console trace, reproduced deterministically under Vitest.

---

## 6. Tests executed and results

All commands run in `frontend/`, exit statuses captured.

| Command | Result |
|---|---|
| `npx vitest run src/pages/__tests__/wp02-services-hooks.test.tsx` | **PASS** — 9/9 |
| `npx vitest run` | **PASS** — 7 files, **72 tests** (63 after WP-01 + 9 new) |
| `npx tsc --noEmit` | **PASS** — no output, `TSC_EXIT=0` |
| `npm run build` | **PASS** — `✓ built in 9.76s`, `BUILD_EXIT=0` |
| `npm run lint` | **COULD NOT RUN** — `ESLint couldn't find a configuration file` (`LINT_EXIT=2`). The repository contains no ESLint config; this is pre-existing, not caused by WP-02 |

New tests and the scenarios they cover:

| Required scenario | Test |
|---|---|
| 1. Initial loading | "loads, then renders the populated state without changing the hook count" (asserts the skeleton first) |
| 2. Populated response | same test, then `Spooler` and "Current Services (1)" |
| 3. Valid empty response | "renders a valid empty response with an explicit empty message" |
| 4. HTTP 500 | "renders an HTTP 500 response as an error state with a retry action" |
| 5. Retry and recovery | "recovers when Retry succeeds" |
| 6. Background-tab paused query | "does not crash or show empty data while the query is paused" |
| 7. Repeated rerenders | "survives repeated rerenders with a stable hook order" (3 rerenders) |
| 8. Filter / search interaction | "sends the search term and applies the filtered result" |
| 9. Navigation away and back | "navigates away and back without a hook-order error" |
| 10. No Rules-of-Hooks warning | every test asserts `console.error` contains no hook-order message |
| 11. Route error boundary still works | "keeps the route error boundary working around the page" |

---

## 7. Browser verification

Real application, seeded database, fault proxy (`:8120`), backend (`:8121`), Vite (`:4310`).

| Scenario | Observed |
|---|---|
| `/services`, mode `live` | Page renders: heading, **Export CSV**, search box, three filter selects, **Clear Filters**, "Current Services (0)", stale-telemetry banner, full table header, pagination. Previously: blank app, `#root === 0` |
| `/services`, mode `http500` after the paused retry surfaced | Error card: "Request failed / Unable to load services. Please try again." + **Retry**, inside the normal page |
| `/services`, mode `live` + **Retry** | Recovered to the rendered page with filters and table (no reload) |
| `/services`, hidden/occluded document with `http500` | `role="status"`: "Waiting to retry / Loading services has not completed…" — no crash, shell intact |
| Type `spooler` into the search box | Value applied, query re-issued, page re-rendered with the filtered empty message |
| Console | No "Rendered more hooks", no "change in the order of Hooks", no Rules-of-Hooks warning; only the expected 500s from the fault mode and pre-existing 503s from unrelated status polling |

The temporary database's service snapshot is stale, so the browser table had 0 rows ("Service data
is stale or unavailable."); populated-row rendering is covered by the unit test, which asserts the
actual row content. Evidence logs: `docs/phase8/p8-09-reverification/wp02-harness.log`,
`.../wp02-vite.log`. Stack stopped; ports `:8120`, `:8121`, `:4310` free.

---

## 8. Remaining limitations

1. **Populated browser state not observed live** — the reused temp database has no fresh service
   telemetry, so rows rendered only in tests. No code path differs between the two.
2. **Retry while the tab is hidden** keeps the paused card (TanStack pauses the remaining retry);
   the error card and recovery appear once the query is allowed to run — same behaviour documented
   in WP-01.
3. **SW-002 is still open**: `/service/:id` still throws and is now contained by the WP-01 boundary.
4. **Lint was not executed** — the project ships no ESLint configuration, so `npm run lint` cannot
   succeed independent of this change. Adding one is WP-03/WP-10 material.
5. The paused-state branch is a small extension of the SW-003 fix to this page (disclosed in §4.2);
   if that is considered out of scope, it can be reverted without touching the hooks fix.

---

## 9. Scope confirmation

WP-03 … WP-10 not started. SW-002, counters, organisation state, compression, CSP and observability
untouched. No backend, agent, migration or configuration edits. No commit/push/deploy; no
`git reset`, `clean`, `checkout` or `restore`. WP-01 changes and the `RouteErrorBoundary` are intact
and regression-tested.

---

## 10. Git preservation comparison

| Snapshot | Entries | Breakdown |
|---|---|---|
| Before WP-02 | 161 | 71 modified, 89 untracked, 1 deleted |
| After WP-02 (incl. this report) | 162 | 71 modified, 90 untracked, 1 deleted |

The working-tree counts are almost unchanged because `ServicesPage.tsx` was already modified before
this package, and the new test file sits inside `frontend/src/pages/__tests__/`, which git already
reported as one untracked directory. The only new entry is `WP_02_REMEDIATION_REPORT.md`. HEAD is
unchanged and all 156 pre-WP-01 files are still present with their content.

**Classification:** SW-001 **FIXED AND VERIFIED** — the original exception is reproduced by a test
that fails on the old ordering and passes on the new one, and the page renders in the browser where
it previously blanked the app.

STOP — WP-02 complete; WP-03 not started.
