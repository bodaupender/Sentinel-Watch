# WP-07 — Background-tab route matrix

**Date:** 2026-12-01 · **Baseline:** `main` @ `e3cce92`
**Scope:** every routed, data-driven page in `frontend/src/App.tsx`.

The state under test is the one TanStack Query v5 produces when fetches/retries are paused:
`status: 'pending'`, `fetchStatus: 'paused'`, `error: null`, `data: undefined`, `isLoading === false`.
Before WP-07, pages that branched only on `isLoading`/`error` fell through to their success markup
in that state. "Pre-fix behaviour" below was established by reading each render branch; the
"post-fix behaviour" column is executed by
`frontend/src/pages/__tests__/wp07-background-tab.test.tsx`.

| Route | Page | Pre-WP-07 paused render (code-inspected) | Post-WP-07 render | Executed test |
|---|---|---|---|---|
| `/` | DashboardPage | Zeroed stat cards, "No alert data available", "No alerts yet" — a full success layout with no request completed | "Waiting to retry" strip naming the paused sources; paused cards show `—` / "Waiting for retry"; charts show the paused state; cached data still renders | `dashboard in a background tab > never renders zeroed cards as a successful empty result` |
| `/agents` | AgentsPage | Already correct since WP-01 (`ApiPendingState`) | unchanged | WP-01 suite (`wp01-safe-data.test.tsx`) |
| `/endpoints` | EndpointManagementPage | "No agents found" table, count 0 | Paused card + "Waiting to retry" | `'endpoints' paused in a background tab` |
| `/processes` | ProcessesPage | "No processes found" table, count 0 | Paused card + "Waiting to retry" | `'processes' paused in a background tab` |
| `/process-explorer` | ProcessExplorerPage | "No processes match the current filters." | Paused card + "Waiting to retry" | `'process explorer' paused in a background tab` |
| `/services` | ServicesPage | Already correct since WP-02 | unchanged | WP-02 suite (`wp02-services-hooks.test.tsx`) |
| `/service/:id` | ServiceInvestigationPage | Error card (`ApiErrorState` with `error === null`) — a paused request reported as a failure | Paused card + "Waiting to retry" | `service investigation shows the paused state, not an error card` |
| `/alerts` | AlertsPage | Already correct since WP-01 | unchanged | WP-01 suite |
| `/ai-investigation` | AIInvestigationPage | "No alerts to investigate yet" while the request was unresolved | Paused card in the alerts panel | `'ai investigation' paused in a background tab` |
| `/alert/:id` | AlertInvestigationPage | Error card for a request that had not failed | Paused card + "Waiting to retry" | `alert investigation shows the paused state, not "not found"` |
| `/windows-events` | WindowsEventsPage | Empty event table | Paused card + "Waiting to retry" | `'windows events' paused in a background tab` |
| `/rules` | DetectionRulesPage | "No rules found", "Custom Rules (0)" | Paused card + "Waiting to retry" | `'detection rules' paused in a background tab` |
| `/reports` | ReportsPage | Alert/endpoint report rendered with every total at 0 | Per-tab paused state | `'reports' paused in a background tab` |
| `/audit` | AuditPage | Already correct since WP-01 | unchanged | WP-01 suite |
| `/enrollment-tokens` | EnrollmentTokensPage | Empty token table, count 0 | Paused card + "Waiting to retry" | `'enrollment tokens' paused in a background tab` |
| `/settings` | SettingsPage | No `useQuery`; form-only page | unchanged (not applicable) | n/a |
| `/login` | LoginPage | No `useQuery`; auth form | unchanged (not applicable) | n/a |

## Scenario matrix (all executed)

| Scenario | Coverage |
|---|---|
| 1. Foreground + success | `foreground behaviour is preserved > renders a successful populated list`; `reports and rules keep their real states` (5 tests) |
| 2. Foreground + valid empty | `preserves a valid empty result`; dashboard recovery test asserts "No alerts yet" only after data arrives |
| 3. Foreground + HTTP 500 | `preserves the real API failure message`; `service investigation still reports a genuine failure` |
| 4. Background + success | Not a distinct API state: a focused→background transition with data keeps rendering the data. Covered by `resumes a paused retry when the tab regains focus` (data path) |
| 5. Background + HTTP 500 + paused retry | `resumes a paused retry when the tab regains focus` (first attempt fails while unfocused) |
| 6. Background → foreground | `resumes a paused retry when the tab regains focus`; `recovers all cards when the tab returns to the foreground` |
| 7. Recovery after backend restoration | `recovers offline explicitly through Retry now` |
| 8. HTTP 401 / 403 | `preserves 403 handling without a retry storm`; `preserves 401 handling` |
| 9. Offline → online | `recovers offline explicitly through Retry now`; `survives repeated focus/blur cycles without a request storm` |
| 10. Repeated focus/blur cycles | `survives repeated focus/blur cycles without a request storm` (5 cycles, zero requests while paused, ≤ 3 after going online) |

## Invariants asserted

* No blank root: every paused page renders a heading plus a `role="status"` panel.
* No false empty success: the page-specific empty copy is asserted absent while paused.
* No lost data: a query that already has data is never replaced by the paused state
  (`isQueryPaused` returns false when `data !== undefined`); `ApiErrorBanner` and chart data are
  untouched for cached queries.
* No excessive requests / no infinite retry: 0 requests while offline+paused; a 403 stops after the
  configured retry; 5 focus/blur cycles produce no request storm.
* Authentication preserved: 401 → "Session expired", 403 → "Access denied", no Retry button.
* Shell preserved: the WP-01 route error boundary and `Layout` are untouched; WP-01 shell tests
  still pass in the full suite.
