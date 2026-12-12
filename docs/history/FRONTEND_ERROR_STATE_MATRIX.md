# FRONTEND ERROR STATE MATRIX

SentinelWatch Phase 7 — page-level API state handling.

Shared components: `frontend/src/components/ApiState.tsx` (`ApiErrorBanner`, `ApiErrorState`, `ApiEmptyState`, `ApiLoadingState`).
Shared classification: `frontend/src/lib/apiError.ts` (`describeApiError`, `MalformedResponseError`).

## 1. States

| State | UI |
|---|---|
| LOADING | Skeleton or `ApiLoadingState`; never an empty table while the first request is in flight |
| SUCCESS_WITH_DATA | Rows/cards |
| SUCCESS_EMPTY | Explicit empty message ("No alerts yet", etc.) |
| ERROR | `ApiErrorState` with resource-specific copy and a **Retry** button |
| UNAUTHORIZED | "Your session has expired. Please sign in again." (401 without a successful refresh redirects to `/login`) |
| FORBIDDEN | "You do not have permission to access this resource." (403) |
| BACKEND_UNAVAILABLE | "Unable to connect to SentinelWatch backend." (network error / 5xx) |
| MALFORMED_RESPONSE | "The server returned an unexpected response." (`MalformedResponseError`) |

No page renders a failed request as a successful empty result.

## 2. Page matrix

| Page | Data source(s) | Loading | Empty | Error | Retry | Runtime checked |
|---|---|---|---|---|---|---|
| Dashboard | alert stats, process/service inventory, endpoint/alert reports, rules, recent alerts | skeleton | per-card empty / "No alerts yet" | banner for any failed source; per-card `ApiErrorState`; stats show `—`/Unavailable | banner Retry refetches all | Yes (real alerts, error states via components) |
| Alerts | `/api/v1/alerts` | skeleton table | "No alerts found" | full-page `ApiErrorState` | Yes | Yes (backend stopped → "Unable to load alerts. Please try again. Retry") |
| Alert details | alert, evidence, history, notes | skeleton | tab-specific | `ApiErrorState` per tab (evidence/history) | Yes | Yes (evidence tab, correct type) |
| Agents | `/api/v1/agents` | skeleton | "No agents" | full-page error | Yes | Not individually clicked |
| Detection Rules | rules list / builtin | skeleton | empty rule state | error state | Yes | Not individually clicked |
| Investigations (AI) | investigation report | loading text | prompt to run | toast / error card | Re-run | Not individually clicked |
| Audit logs | `/api/v1/audit` | skeleton | "No audit entries" | full-page error | Yes | Not individually clicked |
| Processes | telemetry processes | skeleton | "No processes" | full-page error | Yes | Not individually clicked |
| Process Explorer | process snapshot | skeleton | empty snapshot | error state | Yes | Not individually clicked |
| Services | telemetry services | skeleton | "No services" | full-page error | Yes | Not individually clicked |
| Windows Events | event-log telemetry | skeleton | "No events" | full-page error | Yes | Not individually clicked |
| Endpoint Management | endpoints | skeleton | empty | error | Yes | Not individually clicked |
| Enrollment Tokens | tokens | skeleton | empty | error | Yes | Not individually clicked |
| Reports | reports endpoints | skeleton | no data | error | Yes | Not individually clicked |
| Service Investigation | service detail | loading | empty | error | Yes | Not individually clicked |

"Not individually clicked" means the shared pattern and typecheck/build/tests were verified, but that page's error state was not exercised against a stopped backend during this phase.

## 3. Critical fix found during runtime verification

Ten list pages supplied

```ts
placeholderData: { data: [], total: 0, page: 1, page_size: 50, total_pages: 1 }
```

React Query treats placeholder data as a successful result. With the backend stopped, the Alerts page rendered **"Alerts (0) / No alerts found / Showing 1 to 0 of 0 results"** even though the request had returned HTTP 500 — the exact P7-02 defect. The placeholder was removed from:

`AgentsPage`, `AlertsPage`, `AuditPage`, `DetectionRulesPage`, `EndpointManagementPage`, `ProcessesPage`, `ProcessExplorerPage`, `RulesPage`, `ServicesPage`, `WindowsEventsPage`.

After the change, the same live scenario renders:

> Request failed — Unable to load alerts. Please try again. — **Retry**

and the first load shows a loading state instead of a zero-count table.

## 4. Error copy rules

- Never expose stack traces, URLs with tokens, or backend internals.
- 401: session expired → sign in again (the axios interceptor attempts a single refresh first).
- 403: permission message, no retry loop.
- 404: resource not found message.
- 5xx / network: "Unable to connect…" or "Unable to load <resource>", with Retry.
- Malformed envelope: explicit "unexpected response" state, not an empty list.
- Retry is user-triggered; queries use bounded retries and `refetchInterval` only where the page already had polling.

## 5. Tests

`frontend/src/lib/apiError.test.ts` covers classification of 400/401/403/404/500, timeouts/network errors, and malformed responses.
`frontend/src/lib/time.test.ts` covers display and relative-time edge cases.
`frontend/src/lib/alerts.test.ts` covers the alert envelope, malformed payloads and limits.

Commands and results: `npm run typecheck` (0), `npm run test:run` (27 passed), `npm run build` (0).

## 6. Known gaps

- Success/empty/error rendering for every individual page is not snapshot-tested; there is no component-test harness for pages.
- No automated test asserts that `placeholderData` stays removed; the regression is documented here.
- The dashboard's "Online Endpoints" card still reports 0 and Endpoint Health reports 100% stale even while agents are online. This is a **backend status-enum representation defect**, not an error-state defect; it is recorded in the Phase 7 report as an unfixed remaining defect.
