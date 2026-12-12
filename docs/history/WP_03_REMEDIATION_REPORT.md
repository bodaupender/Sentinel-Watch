# WP-03 — COMPREHENSIVE FRONTEND REGRESSION TEST COVERAGE

**Authorization:** APPROVED — WP-03 only
**Date:** 2026-11-30
**Branch / HEAD:** `main` @ `e3cce92d24a7aa4550ffd175d6da959f349b3816` (unchanged, nothing committed)

Deliverables: this report plus `docs/phase8/wp-03-frontend-regression/` (coverage matrix and raw
logs).

---

## 1. What was added

| File | Status | Tests | Purpose |
|---|---|---|---|
| `src/pages/__tests__/api-states.test.tsx` | **new** | 21 | HTTP 400/401/403/404/500, network failure, `null`/`undefined` payloads, retry bounds |
| `src/pages/__tests__/soc-workflows.test.tsx` | **new** | 4 | dashboard → alerts, alert detail, detection rules, process inventory |
| `src/pages/__tests__/wp02-services-hooks.test.tsx` | extended | 12 (was 9) | added focus-resume, column sort, Clear Filters |
| `src/components/RouteErrorBoundary.test.tsx` | extended | 3 (was 2) | added Back-to-dashboard navigation and shell/fallback after navigation |

Existing files left intact and unmodified: `src/lib/time.test.ts` (12), `src/lib/alerts.test.ts` (6),
`src/lib/apiError.test.ts` (9), `src/components/ApiState.test.tsx` (15),
`src/pages/__tests__/wp01-safe-data.test.tsx` (19). No production source file was changed in WP-03.

`docs/phase8/wp-03-frontend-regression/` contains:

```
COVERAGE_MATRIX.md
vitest-run.log            (final full run)
vitest-run-repeat.log     (immediately repeated run — stability)
tsc.log
build.log
coverage-attempt.log      (provider missing)
```

---

## 2. Coverage by requirement

### A. Route error boundaries
Containment, fallback copy, error message, **Try again** recovery, **Back to dashboard** navigation,
navigation after an exception (fallback cleared, shell intact) — all asserted, plus the existing test
that a throwing route keeps header/sidebar mounted and logs the error.

### B. API query states
Per-page matrix on `/agents`, `/alerts`, `/audit`:

* initial loading (skeleton), populated, valid empty;
* HTTP 400 → "Request failed"; 404 → "Not found" (no Retry, terminal); 500 → "Request failed";
* 401 → "Session expired" with no Retry; 403 → "Access denied" with no Retry;
* network failure → "Backend unavailable";
* paused/unfocused → `role="status"` "Waiting to retry", no crash, no empty-success;
* recovery on focus and on Retry;
* retry bounds: one attempt + configured retry, then the call count must not grow (250 ms window);
* `data: null` → unresolved state, never empty; `data: undefined` → TanStack rejects it and the page
  shows a failure, never the "no rows" message.

`/services` covers the same states except 400/401/403/404 (recorded as gaps in the matrix).

### C. Services page
Rules-of-Hooks regression (loading→success transition), loading, populated, empty, 500, retry
recovery, paused and focus-resume, repeated rerenders, search, sort, Clear Filters, navigation
away/back, boundary containment.

### D. Authentication and organisation
Login redirect and protected-shell behaviour are asserted. The axios 401→refresh→retry interceptor,
expired-session end-to-end behaviour, and organisation switching are **not** covered yet:
organisation state is currently defective (SW-006, stale id survives re-login), so a test would
either encode the bug or fail by design. Recorded as a gap for WP-04.

### E. SOC workflows
Dashboard summary + View all → Alerts, alert investigation (summary, rule, MITRE, history/notes/AI
endpoints), detection rules list, process inventory list, audit records, services inventory.
Service **detail** cannot be exercised as a workflow because it crashes on `null` dependencies
(SW-002, open, out of scope); the boundary containment test covers the crash path instead.

---

## 3. Test quality

* Deterministic fixtures; every `api.get` is a per-URL mock, so a missing fixture fails loudly.
* Role/text assertions (`getByRole('alert'|'status')`, `findByText`) instead of implementation
  details or snapshots.
* No arbitrary sleeps except one 250 ms window that exists specifically to prove the request count
  stops growing (retry-loop guard). All other waits are `findBy*`/`waitFor`.
* Each page test builds its own `QueryClient` with retries disabled (or explicit retry counts) and
  `gcTime` set per scenario, so cache does not leak across tests.
* `afterEach` runs `cleanup()` and restores focus/online managers and spies; the suite exits 0 with
  no open-handle warnings.
* No existing assertion was weakened; the only edits to existing files were added tests and one
  helper (`waitFor` import).

---

## 4. Results (actual)

| Command | Result |
|---|---|
| `npx vitest run` | **PASS** — 9 files, **101/101** tests |
| `npx vitest run` (immediate repeat) | **PASS** — 101/101 (stability check) |
| `npx tsc --noEmit` | **PASS** — `TSC_EXIT=0` |
| `npm run build` | **PASS** — `BUILD_EXIT=0`, `✓ built in 13.45s` |
| `npx vitest run --coverage` | **NOT AVAILABLE** — `MISSING DEPENDENCY  Cannot find dependency '@vitest/coverage-v8'` |
| `npm run lint` | **NOT AVAILABLE** — repository has no ESLint configuration (`LINT_EXIT=2` in WP-02, unchanged); no lint system was created |

No coverage percentage is claimed: no provider is installed and none was added.

---

## 5. Defects now protected

| Defect | Protected by | How it would fail if regressed |
|---|---|---|
| **SW-001** Services hook order | `wp02… > loads, then renders the populated state…` | Demonstrated: with the hook moved back below the early returns the test fails with "Rendered more hooks than during the previous render" |
| **SW-003** unguarded `.data` | `wp01…` (3 pages), `api-states…` (paused/null/undefined) | Page would throw → no `status`/`alert` and the empty-success text would appear |
| **SW-004** missing boundary | `RouteErrorBoundary.test.tsx` | Without the boundary the throwing child unmounts the root: no `role="alert"`, shell gone |
| Pending-state regression | `wp01…`, `wp02…`, `api-states…` | Empty table rendered for an unresolved query |

The WP-02 demonstration (temporarily restoring the old ordering → red test → restoring the fix →
green) is recorded in `WP_02_REMEDIATION_REPORT.md` §5.

---

## 6. Untested routes and scenarios

Routes with no automated test: `/endpoints`, `/process-explorer`, `/windows-events`, `/reports`,
`/settings`, `/enrollment-tokens`, `/ai-investigation`, and `/service/:id` (blocked by SW-002).
Scenarios not covered: login form submission, registration/MFA, logout, axios refresh interceptor,
SSE live updates, theme persistence, CSV export, triage/resolve/note mutations, malformed-payload
rendering on a live page, multi-worker behaviour.

All are listed in `COVERAGE_MATRIX.md` §6.

---

## 7. Flaky / environment-dependent tests

* No flakes observed across three consecutive full runs.
* Environment-dependent by design: jsdom lacks `localStorage`, `matchMedia`, `ResizeObserver`, so
  test files install stubs before importing the app; the app code is unchanged.
* The retry-bounds assertion depends on a 250 ms observation window; it asserts a maximum, so a slow
  machine cannot make it pass spuriously — only a polling loop could fail it.
* `document.hasFocus()` / visibility is not simulated in tests: paused behaviour is produced with
  `focusManager.setFocused(false)` and `onlineManager.setOnline(false)`, which is the same switch
  TanStack uses.

---

## 8. Scope confirmation

No production code changed in WP-03. SW-002 and WP-04…WP-10 untouched. No backend, agent, migration
or configuration edits. No commit, push, deploy or submission; no `git reset`, `clean`, `checkout` or
`restore`. WP-01/WP-02 source fixes remain in the working tree and their tests still pass.

---

## 9. Git preservation

| Snapshot | Entries | Breakdown |
|---|---|---|
| Before WP-03 | 162 | 71 modified, 90 untracked, 1 deleted |
| After WP-03 | 163 | 71 modified, 91 untracked, 1 deleted |

Additions: `WP_03_REMEDIATION_REPORT.md` is the only new top-level entry. The two new test files live
inside the already-untracked `src/pages/__tests__/` directory and the evidence directory sits inside
the already-untracked `docs/phase8/`, so neither adds an entry. No tracked file was modified in
WP-03.

STOP — WP-03 complete; WP-04 not started.
