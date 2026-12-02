# WP-09 — Observability Review

**Scope:** backend logging, request correlation, health/readiness, Prometheus metrics, and
frontend error handling.
**Date:** 2026-12-02
**Verdict:** request-level observability was missing entirely; it now exists and is tested.
Distributed tracing was **not** added (no new dependency was permitted).

---

## 1. Backend — what existed

| Area | Implementation at `e3cce92` + WP-01…WP-08 | Assessment |
|---|---|---|
| Structured logging | `structlog`, JSON renderer when `logging.format == "json"`, console renderer otherwise; `merge_contextvars`, timestamps, `dict_tracebacks` | Adequate |
| Audit log | Separate rotating `sentinelwatch.audit` logger, `audit_log()` with actor/resource/ip/result | Adequate |
| Request correlation | `@app.middleware("http")` read/generated `X-Request-ID`, stored on `request.state`, echoed in the response header | Header yes, **log field no** — nothing bound it to log context |
| Access logging | **None.** uvicorn's own access log was disabled (`log_config=None`), and no middleware logged a request. | **Gap** |
| Exception logging | `@app.exception_handler(Exception)` logs `unhandled_exception` with path, method, `error`, `request_id`, `exc_info=True`; client receives `{"error": "Internal server error"}` | Adequate — traceback server-side, nothing leaked to the client |
| Health | `GET /health` — liveness, no dependencies. `GET /ready` — DB + config + disk + memory, `503` when unhealthy. `GET /health/detailed` — adds migrations | Correctly separates liveness from readiness |
| Metrics | `app.mount("/metrics", make_asgi_app())` when `metrics.enabled` | **Exposed, but empty of application data**: only `prometheus_client`'s default process/GC/platform collectors. No request, latency or error series. |
| Tracing | none | Out of scope (would need OpenTelemetry, i.e. a new dependency) |

### 1.1 The concrete consequence

Nothing recorded that a request had happened. Given a 500 in the log, an operator could not
tell whether it was one failing request or every call to that route, which route it was in
aggregate, or how long requests were taking. `/metrics` served `python_gc_*`, `process_*`
and `python_info`, which say nothing about the API.

## 2. Backend — what WP-09 added

### 2.1 `observability/metrics.py`

| Metric | Type | Labels | Purpose |
|---|---|---|---|
| `sentinelwatch_http_requests_total` | Counter | `method`, `route`, `status` | Request volume, error ratio by status class |
| `sentinelwatch_http_request_duration_seconds` | Histogram | `method`, `route` | Latency; buckets 5 ms … 10 s |

Names are prefixed `sentinelwatch_` and were checked against the codebase: no other module
defined an HTTP metric, so nothing is duplicated or conflicting. `route` is the **route
template** (`/agents/{agent_id}`), never the resolved path — a tenant with 100 000 alert IDs
cannot create 100 000 series. Requests that match no route collapse to the single label
`unmatched`.

### 2.2 `observability/middleware.py` — `RequestObservabilityMiddleware`

Replaces the old request-ID middleware at the same position (outermost), so behaviour is a
superset:

1. reads `X-Request-ID` or generates a UUID, stores it on `request.state` (the exception
   handler depends on this);
2. binds `request_id` into `structlog` contextvars, so any log line emitted while handling
   the request carries the same correlation ID;
3. measures duration;
4. increments the counter and observes the histogram;
5. logs exactly one `http_request` event with
   `method`, `route`, `path`, `status`, `duration_ms`, `request_id`, `client_ip`;
6. echoes `X-Request-ID` (only if the response did not already set it);
7. clears the contextvars in `finally`, so a pooled worker task cannot inherit a stale
   request ID.

Log level: `ERROR` for 5xx, `DEBUG` for `/health`, `/ready`, `/health/detailed` and
`/metrics` (unattended polling would otherwise bury real traffic), `INFO` otherwise.

Example line captured during the run:

```
2026-12-02 11:52:14 [info] http_request  client_ip=127.0.0.1 duration_ms=83.68 \
  method=GET path=/api/v1/agents/agent-abc-123 request_id=wp09-log-id \
  route=/agents/{agent_id} status=401
```

### 2.3 What is deliberately **not** logged

The middleware reads **no** body, **no** `Authorization` header, **no** cookie and **no**
query string. A test sends `Authorization: Bearer SENTINEL-SECRET-TOKEN-WP09` and
`Cookie: refresh=SENTINEL-SECRET-TOKEN-WP09` to a 422-producing endpoint and asserts the
token appears nowhere in captured stdout/stderr, and that the word `Bearer` does not appear
either. Credentials therefore cannot reach the log through this path.

`path` is logged (not the full URL) so query parameters — the usual place for a leaked
token — are excluded by construction.

## 3. Frontend — what existed

| Area | Implementation | Assessment |
|---|---|---|
| Route render failures | WP-01 `RouteErrorBoundary` around the routed outlet; `componentDidCatch` → `console.error` | Preserved, unchanged |
| API failure classification | `lib/apiError.ts` → `describeApiError` returns `kind`/`title`/`message`/`retryable` for 401/403/404/429/5xx/offline/timeout | Good |
| Paused/pending query state | WP-07 `lib/queryState.ts` + per-page handling | Preserved, unchanged |
| Failures **outside** React | **None.** An error in an event handler, a `setTimeout` callback or a rejected promise produced nothing but the browser's default console entry | **Gap** |
| Sensitive data in logs | Only one `console.*` call exists in `src/` (`RouteErrorBoundary`). No `dangerouslySetInnerHTML`, no `innerHTML`, no `eval`, no `document.write` anywhere in `src/` | Clean |
| Token storage | Access/refresh tokens are held in memory; the store comment records the decision not to persist secrets. `localStorage` holds only the selected organization ID and the theme | Clean |

## 4. Frontend — what WP-09 added

`src/lib/errorReporter.ts` (~110 lines, no dependency):

* `installGlobalErrorHandlers()` — one `error` listener and one `unhandledrejection`
  listener, installed once from `main.tsx`; returns an idempotent disposer.
* `describeClientError()` — normalises `Error`, thrown non-`Error` values and rejection
  reasons into `{source, name, message, stack?, route}`.
* `redactSensitiveText()` — replaces bearer tokens and `token|api_key|password|secret|…`
  values with `[redacted]` before anything is written.
* `reportClientError()` — one structured `console.error` line, never throws.

No external service, SDK or analytics dependency was added; reports go to the browser
console only.

## 5. Health and readiness (unchanged, verified)

| Endpoint | Semantics | WP-09 change |
|---|---|---|
| `GET /health` | Liveness: process is up, **no dependency checks** | none; still returns 200 under the new headers |
| `GET /ready` | Readiness: DB (`SELECT 1` + commit), config sanity, disk, memory → 200 or 503 | none |
| `GET /health/detailed` | Adds Alembic revision check | none |

`/health` is in `QUIET_PATHS`, so probe polling does not flood the access log; a 5xx on any
path is still logged at ERROR.

## 6. Residual findings

| ID | Finding | Status |
|---|---|---|
| WP-09-F2 | `/ready` returns `details.error = str(e)` for a failed dependency, leaking raw driver exception text to any caller of the probe | OPEN — fixing changes a monitoring contract |
| WP-09-F1 | Dead duplicate `create_app` in `backend/src/sentinelwatch_backend/__init__.py` would emit a second header set if it were ever wired up | OPEN |
| WP-09-F5 | `/metrics` returns 307 for `/metrics` (mounted at `/metrics/`); Prometheus follows redirects, but a scrape config that does not follow them sees nothing | OPEN — pre-existing |
| WP-09-F6 | No distributed tracing: a request cannot be followed across the agent → API boundary | OPEN — needs a new dependency (OpenTelemetry), out of scope |
| WP-09-F7 | Frontend reports are console-only; nothing aggregates them across users | ACCEPTED — WP-09 forbids a third-party error-reporting dependency |
| WP-09-F8 | `client_ip` is logged verbatim; behind a proxy this is the proxy address unless `X-Forwarded-For` is trusted | OPEN — proxy configuration is not in this repository |
