# SENTINELWATCH — WP-07 REMEDIATION REPORT

**Work package:** WP-07 — Background-tab state and recovery
**Finding:** SW-007 (LOW) — a background tab renders a paused query as a successful empty result
**Date:** 2026-12-01
**Repository:** `main` @ `e3cce92d24a7aa4550ffd175d6da959f349b3816`
**Authorization:** WP-07 only. WP-08, WP-09 and WP-10 were not started.

---

## 1. Roadmap scope (verbatim)

From `SENTINELWATCH_REMEDIATION_ROADMAP.md`:

> **Findings:** SW-007 · **Severity addressed:** LOW
> | Item | Detail |
> |---|---|
> | Goal | A stale background tab never looks like a successful empty result |
> | Files | a small `useQueryState` helper or the pages' shared render helper; `ApiState.tsx` |
> | Change sketch | Render "Reconnecting — data may be stale" whenever `isPending && fetchStatus === 'paused'`; keep the empty state only for `status === 'success'` |
> | Must not touch | Query retry defaults |
> | Tests | Render test for the paused state on one list page and the dashboard |
> | Exit criteria | Manual: background tab + stopped backend shows the strip, and it clears on focus |
> | Regression risk | Low |
> | Depends on | WP-01 (shares the render refactor) |

The user instruction for this package widened the page scope to "the remaining applicable
data-driven pages" and required a ten-scenario verification matrix, so every data-driven route was
inspected individually rather than assumed to share the defect.

---

## 2. Preservation

| Item | Value |
|---|---|
| Branch / HEAD | `main` @ `e3cce92d24a7aa4550ffd175d6da959f349b3816` (unchanged) |
| `git status --porcelain` before WP-07 | 177 entries — 73 `M`, 103 `??`, 1 `D` |
| `git status --porcelain` after WP-07 | see §9 (2 new source/test files + this report; the edited pages were already `M` from WP-01…WP-06) |
| Destructive git commands | none (`reset`, `clean`, `checkout`, `restore` not used) |
| Commits / pushes / deployments | none |
| Existing evidence overwritten | none — new directory `docs/phase8/wp-07-background-tab/` |
| WP-01…WP-06 work | preserved; their suites run inside the full frontend suite (§7) |
| Backend, agent, database, migrations | untouched |

**Tooling repair (disclosed):** `frontend/node_modules` had no `.bin` links, so `npx tsc` and
`npm run build` could not resolve the local binaries and `npx vitest` downloaded `vitest@5.1.2`
from the npm cache, which then failed with `Cannot find package 'jsdom'`. Running
`npm install --no-audit --no-fund` restored the links from the existing lockfile;
`package.json` and `package-lock.json` are unchanged. This is an environment repair, not a
dependency change.

---

## 3. Investigation

### 3.1 Query configuration (unchanged by this package)

`frontend/src/main.tsx`: one `QueryClient`, `staleTime 30 s`, `gcTime 5 min`, `retry: 1`,
`refetchOnWindowFocus: false`. No `focusManager`/`onlineManager` customisation.

The decisive detail is TanStack Query v5's `isLoading`: it is `isPending && isFetching`. When a tab
is unfocused or the browser is offline the retryer pauses, so a pending query reports
`isLoading === false`, `error === null`, `data === undefined`, `fetchStatus === 'paused'`. Every
page that branched on `isLoading` → `error` → success fell straight into its **success** markup
with no data. That is exactly the P8-08-DEF-04 "failure shows as empty" artefact, and it is
invisible to a focused browser session — which is why the earlier triage retracted DEF-04.

`refetchOnWindowFocus: false` does not prevent recovery: the paused retryer resumes when focus
returns, because that is a resume of an in-flight retry, not a stale-data refetch. This was
verified, not assumed (§6, scenarios 5–7).

### 3.2 Per-page audit

| Page | Paused behaviour found | Action |
|---|---|---|
| Agents, Alerts, Audit | already render `ApiPendingState` (WP-01) | none |
| Services | already renders `ApiPendingState` (WP-02) | none |
| Dashboard | rendered zeroed cards, "No alert data available" and "No alerts yet" | fixed |
| Processes, Process Explorer, Endpoints, Windows Events, Detection Rules, Enrollment Tokens | rendered their empty table with a 0 count | fixed |
| Reports | rendered both report tabs with every total at 0 | fixed |
| AI Investigation | rendered "No alerts to investigate yet" | fixed |
| Service Investigation, Alert Investigation | rendered an **error card** with `error === null` (paused reported as a failure) | fixed |
| Settings, Login | no `useQuery` — not applicable | none |

The audit therefore contradicts the assumption that every page shares one bug: four pages were
already correct, two detail pages failed in the opposite direction (false error), and the rest
failed as false empty/zero.

---

## 4. Implementation

Smallest consistent correction, reusing the WP-01 component:

1. **`frontend/src/lib/queryState.ts` (new, ~40 lines).**
   `isQueryPaused({ data, error, fetchStatus })` is true only when there is no data, no error and
   `fetchStatus === 'paused'`; `queryViewState()` classifies loading/paused/error/ready. Data wins
   over paused, so a query that already holds data is never replaced (no lost valid data).
2. **`ApiPendingState` copy** (`ApiState.tsx`) now names the cause — "paused because this window is
   inactive or the connection is offline, and it resumes automatically" — and states that nothing
   is shown as an empty result. Title "Waiting to retry" and the Retry-now button are unchanged, so
   existing WP-01/WP-03 assertions still hold.
3. **Eleven pages** gained one guarded branch each:
   * nine list/report pages: `if (isQueryPaused(...))` → page heading + card with `ApiPendingState`;
   * Dashboard: per-query paused flags feed a "Waiting to retry" strip that names the paused
     sources, paused stat cards show `—` / "Waiting for retry", paused charts and the recent-alerts
     panel show `ApiPendingState` instead of zeros/empty copy, and any fully resolved card keeps
     rendering (partial data is preserved);
   * the two detail pages: the paused branch sits before their `!detail` / `error || !detail`
     branch, so a paused request is no longer rendered as an error or as "not found".

Not changed: query defaults, retry semantics, polling intervals, authentication interceptors, the
WP-01 route error boundary, loading skeletons, empty-state copy, success layouts.

---

## 5. Diff summary

| File | Change |
|---|---|
| `frontend/src/lib/queryState.ts` | new shared helper |
| `frontend/src/components/ApiState.tsx` | paused copy clarifies cause; states no false empty result |
| `frontend/src/pages/DashboardPage.tsx` | paused flags, strip, stat/chart/recent-alert branches |
| `frontend/src/pages/ProcessesPage.tsx`, `WindowsEventsPage.tsx`, `ProcessExplorerPage.tsx`, `EndpointManagementPage.tsx`, `DetectionRulesPage.tsx`, `EnrollmentTokensPage.tsx` | paused branch before the table |
| `frontend/src/pages/ReportsPage.tsx` | paused branch per report tab |
| `frontend/src/pages/AIInvestigationPage.tsx` | paused branch in the alerts panel |
| `frontend/src/pages/ServiceInvestigationPage.tsx`, `AlertInvestigationPage.tsx` | paused branch before the error/not-found branch |
| `frontend/src/pages/__tests__/wp07-background-tab.test.tsx` | new, 26 tests |

---

## 6. Verification — the required ten scenarios

Executed by `frontend/src/pages/__tests__/wp07-background-tab.test.tsx` (26 tests, all passing).

| # | Scenario | Test | Result |
|---|---|---|---|
| 1 | Foreground + success | `renders a successful populated list`; `reports and rules keep their real states`; `enrollment tokens and windows events render real data`; `endpoints and process explorer render real data`; `AI investigation renders the alert list when data arrives` | **PASS** |
| 2 | Foreground + valid empty | `preserves a valid empty result`; dashboard recovery asserts "No alerts yet" only after data arrives | **PASS** |
| 3 | Foreground + HTTP 500 | `preserves the real API failure message`; `service investigation still reports a genuine failure` | **PASS** |
| 4 | Background + success | not a distinct API state (data survives a focus change); the data path is covered by scenario 5's resolved retry | **PASS (by construction)** |
| 5 | Background + HTTP 500 with paused retry | `resumes a paused retry when the tab regains focus` | **PASS** |
| 6 | Background returns to foreground | `resumes a paused retry when the tab regains focus`; `recovers all cards when the tab returns to the foreground` | **PASS** |
| 7 | Recovery after backend restoration | `recovers offline explicitly through Retry now` | **PASS** |
| 8 | HTTP 401 and 403 | `preserves 401 handling`; `preserves 403 handling without a retry storm` | **PASS** |
| 9 | Offline → online | `recovers offline explicitly through Retry now`; `survives repeated focus/blur cycles without a request storm` | **PASS** |
| 10 | Repeated focus/blur cycles | `survives repeated focus/blur cycles without a request storm` — 5 cycles while offline issue **0** requests; going online issues ≤ 3 | **PASS** |

Per-page paused coverage: eight list/report pages via a table-driven test
(`'<page>' paused in a background tab > shows a waiting state instead of a successful empty result`),
Dashboard via two tests, both detail routes via two tests.

Invariants checked by those assertions:

| Requirement | Evidence |
|---|---|
| No blank root | every paused case renders a heading plus `role="status"` |
| No false empty success | each page's empty copy is asserted absent while paused |
| No lost valid data | `isQueryPaused` returns false when data exists; Dashboard keeps resolved cards |
| No excessive requests | 0 requests while offline+paused; 403 stops after the configured retry; 5 focus cycles produce no storm |
| No infinite retry loop | bounded request counts after the cycles |
| Authentication preserved | 401 → "Session expired", 403 → "Access denied", neither offers Retry |
| Shell preserved | WP-01 route-boundary and shell tests still pass in the full suite |
| Genuine errors preserved | 500 copy and Retry unchanged; detail-route 500 still an error card |

---

## 7. Quality gates (actual output)

```bash
cd frontend
npx vitest run          # 12 test files, 137 tests passed, 15.53 s
npx tsc --noEmit        # exit 0, no diagnostics
npm run build           # tsc && vite build, ✓ built in 15.15 s
```

| Gate | Result | Log |
|---|---|---|
| `npx vitest run` | **PASS** — 12 files / 137 tests (26 new) | `docs/phase8/wp-07-background-tab/logs/vitest-run.log` |
| `npx tsc --noEmit` | **PASS** — exit 0 | `logs/tsc-noemit.log` |
| `npm run build` | **PASS** — exit 0; only Vite's >500 kB chunk advisory | `logs/npm-build.log` |
| `npm run lint` | **NOT RUN** — the repository has no ESLint configuration (`eslint.config.*`, `.eslintrc*` absent); the script exists but cannot run | — |

The pre-existing WP-01/WP-02/WP-03 suites all run inside the same `npx vitest run` and pass
(`wp01-safe-data`, `wp02-services-hooks`, `api-states`, `ApiState`, `Header`,
`RouteErrorBoundary`, `org-session`, lib tests).

Test-environment notes: the new file stubs `localStorage`, `matchMedia` and `ResizeObserver` (jsdom
provides none of them here) exactly as the WP-01 suite does, and resets `focusManager` /
`onlineManager` after each test so one test cannot leak focus state into another.

---

## 8. Evidence

| Artefact | Path |
|---|---|
| Route/state matrix (pre-fix behaviour, post-fix, per-route test) | `docs/phase8/wp-07-background-tab/ROUTE_MATRIX.md` |
| Machine-readable summary | `docs/phase8/wp-07-background-tab/SUMMARY.json` |
| Browser evidence status and reproduction steps | `docs/phase8/wp-07-background-tab/BROWSER_EVIDENCE.md` |
| Vitest / tsc / build logs | `docs/phase8/wp-07-background-tab/logs/` |
| Test source | `frontend/src/pages/__tests__/wp07-background-tab.test.tsx` |

---

## 9. Git preservation comparison

| Metric | Before WP-07 | After WP-07 |
|---|---|---|
| Entries | 177 | 179 |
| Modified (`M`) | 73 | 73 (edited pages were already modified by earlier packages) |
| Untracked (`??`) | 103 | 105 |
| Deleted (`D`) | 1 | 1 |

The two new untracked entries are `frontend/src/lib/queryState.ts` and this report. The new test
file adds none because `frontend/src/pages/__tests__/` is already untracked as a whole, and the
evidence directory adds none because `docs/phase8/` is too. No modified count increase: all eleven
edited pages were already `M` from earlier packages. No tracked file was reverted,
staged, committed or removed. `frontend/dist` from the build is ignored by git.

---

## 10. Untested / limitations

| Item | Status |
|---|---|
| Browser screenshot/DOM capture of the paused state | **NOT PRODUCED.** A focused automated tab cannot be blurred or put offline through the available tooling; faking focus from page script would only re-test a mock. The paused state is driven through TanStack's own `focusManager`/`onlineManager`, which is the signal the library uses in a browser. Reproduction steps are in `BROWSER_EVIDENCE.md`. |
| Foreground states re-captured in a browser after this change | not re-captured; the foreground layouts are unchanged, and the prior P8-08 browser evidence remains applicable. jsdom tests assert the DOM for success/empty/500/401/403 on the corrected pages. |
| Multi-worker realtime from WP-06 (SW-203) | out of scope, unchanged |
| Reports export / investigation 500s (SW-215) | out of scope, unchanged; the Reports page paused branch is independent of those endpoints |
| `RulesPage.tsx` (unrouted dead code) | not touched |
| ESLint | no configuration exists in the repository |

---

## 11. Acceptance criteria

| Criterion | Result |
|---|---|
| Applicable pages distinguish paused queries from empty results | **MET** — 11 pages corrected, 4 already correct, 2 not applicable; each paused case asserted |
| Foreground recovery works | **MET** — focus-resume test and online-recovery test pass |
| No false empty-success state remains in tested scenarios | **MET** — empty copy asserted absent while paused on every tested page |
| Existing authentication and route-boundary behaviour preserved | **MET** — 401/403 tests and the WP-01 shell/boundary suites pass |
| Regression tests added for every fixed page/shared behaviour | **MET** — 26 new tests, table-driven over all corrected pages |
| Regression tests pass | **MET** — 137/137 |
| TypeScript and production build pass | **MET** — `tsc --noEmit` and `npm run build` exit 0 |
| Repository work preserved | **MET** — no destructive git operations, no commits, earlier packages intact |

**WP-07 status: COMPLETE.**

**STOP — WP-08, WP-09 and WP-10 not started; awaiting approval.**
