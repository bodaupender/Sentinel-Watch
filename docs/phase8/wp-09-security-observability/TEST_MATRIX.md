# WP-09 — Test Matrix

**Date:** 2026-12-02
**Legend:** ✅ pass · ❌ fail · ⚠️ partial · ⬜ not tested · n/a

All commands were run from the directory named in the "Command" column. Backend tests must
run from `backend/` because `alembic.ini` is resolved relative to the working directory
(the WP-06/07/08 finding, unchanged by WP-09).

---

## 1. Gates

| Gate | Command | Result |
|---|---|---|
| WP-09 backend tests | `cd backend && .venv/Scripts/python.exe -m pytest tests/test_wp09_security_headers.py tests/test_wp09_observability.py -q` | ✅ **38 passed** in 4.65 s |
| Full backend suite | `cd backend && .venv/Scripts/python.exe -m pytest -q` | ✅ **506 passed, 7 warnings** in 242.82 s |
| Full frontend suite | `cd frontend && npx vitest run` | ✅ **182 passed**, 15 files |
| TypeScript + production build | `cd frontend && npm run build` (`tsc && vite build`) | ✅ build succeeded in 14.26 s |
| Dev server headers | `curl -sS -D - -o /dev/null http://127.0.0.1:3000/` | ✅ CSP + 4 headers on the document |
| Preview server headers | `curl -sS -D - -o /dev/null http://127.0.0.1:4173/` | ✅ production policy on the document |
| Browser: dev app loads under CSP | Chromium via the preview panel | ✅ login page rendered, no CSP violations |
| Browser: production app loads under CSP | Chromium via the preview panel vs `vite preview` | ✅ login page rendered, no CSP violations |
| Browser: policy rejects forbidden sources | `fetch` to an unlisted origin; injected cross-origin `<script>` | ✅ both blocked with BCP violation reports |

Baseline before WP-09 for comparison: full backend **452 passed, 2 xfailed**; full frontend
**137 passed** (WP-07). Δ = +38 backend, +30 frontend, all WP-09.

## 2. Security headers — `backend/tests/test_wp09_security_headers.py` (26 tests)

| # | Test | Proves | Result |
|---|---|---|---|
| 1 | `test_liveness_receives_the_full_header_set` | `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, API CSP and `X-Request-ID` on a 200 | ✅ |
| 2 | `test_obsolete_xss_header_is_not_sent` | `X-XSS-Protection` removed | ✅ |
| 3 | `test_hsts_is_absent_when_tls_is_disabled` | no HSTS over plain HTTP | ✅ |
| 4 | `test_not_found_response_carries_the_same_headers` | 404 still hardened | ✅ |
| 5 | `test_validation_error_under_api_is_not_cacheable` | 422 under `/api/` gets `Cache-Control: no-store` | ✅ |
| 6 | `test_rate_limited_response_still_carries_security_headers` | 429 (raised inside CORS/rate-limit middleware) keeps every header + `no-store` | ✅ |
| 7 | `test_sensitive_authentication_response_is_not_stored` | 401 on an API route is `no-store` | ✅ |
| 8 | `test_route_specific_cache_control_is_preserved` | a route's own `Cache-Control` is never overwritten (SSE case) | ✅ |
| 9 | `test_health_is_not_forced_to_no_store` | probes stay cacheable | ✅ |
| 10 | `test_hsts_is_sent_when_tls_is_enabled` | HSTS appears with `tls.enabled` | ✅ |
| 11 | `test_debug_documentation_ui_is_exempt_from_the_api_policy` | `/docs` 200, no CSP, but still `nosniff` | ✅ |
| 12 | `test_api_policy_is_emitted_once` | exactly one CSP header (no duplication) | ✅ |
| 13–14 | `test_sensitive_paths_are_no_store` (parametrized ×2) | `/api/…`, `/agent/…` → `no-store` | ✅ |
| 15–18 | `test_other_paths_get_no_cache_directive` (×4) | `/health`, `/ready`, `/docs`, `/metrics` → no directive | ✅ |
| 19–22 | `test_documentation_paths_have_no_policy` (×4) | docs paths exempt from CSP | ✅ |
| 23–25 | `test_everything_else_gets_the_api_policy` (×3) | `/health`, `/api/v1/alerts`, `/metrics` get the API policy | ✅ |
| 26 | `test_api_policy_forbids_framing_objects_and_forms` | `default-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, `form-action 'none'` | ✅ |

## 3. Observability — `backend/tests/test_wp09_observability.py` (12 tests)

| # | Test | Proves | Result |
|---|---|---|---|
| 1 | `test_request_id_header_is_generated_when_absent` | correlation ID always present | ✅ |
| 2 | `test_supplied_request_id_is_echoed` | caller's ID is honoured | ✅ |
| 3 | `test_request_id_is_echoed_on_failure` | correlation survives a 404 | ✅ |
| 4 | `test_metrics_endpoint_serves_prometheus_text` | both WP-09 series are exported | ✅ |
| 5 | `test_metrics_scrape_redirects_to_the_mounted_path` | documents the pre-existing `307` → `/metrics/` behaviour | ✅ |
| 6 | `test_a_request_is_counted_with_its_route_template` | counter increments with `route="/health", status="200"`; histogram buckets exist | ✅ |
| 7 | `test_dynamic_paths_are_labelled_by_template_not_by_id` | `route="/agents/{agent_id}"`, and the raw ID appears **nowhere** in `/metrics` | ✅ |
| 8 | `test_unmatched_requests_collapse_to_one_label` | unbounded 404 paths cannot explode cardinality | ✅ |
| 9 | `test_metrics_mount_can_be_disabled` | `metrics.enabled: false` really disables the mount | ✅ |
| 10 | `test_request_is_logged_without_credentials` | `http_request` logged with `status=422`; bearer token **and** the word `Bearer` absent from stdout+stderr | ✅ |
| 11 | `test_logged_line_carries_correlation_and_timing_fields` | `request_id`, `duration_ms`, route template all present | ✅ |
| 12 | `test_route_template_defaults_to_a_bounded_label` | fallback label is `unmatched` | ✅ |

## 4. Frontend — `src/lib/securityHeaders.test.ts` (16 tests)

| Group | Proves | Result |
|---|---|---|
| production directives | `default-src 'self'`, `object-src`/`frame-src` `'none'`, `base-uri 'self'`, `form-action 'self'`, `frame-ancestors 'none'` | ✅ |
| production scripts | `script-src 'self'` only; no `unsafe-inline` for scripts, no `unsafe-eval` | ✅ |
| inline styles | `style-src` keeps `'unsafe-inline'` for Radix/sonner | ✅ |
| fonts | `style-src` has `fonts.googleapis.com`, `font-src` has `fonts.gstatic.com` | ✅ |
| images | `img-src 'self' data:` | ✅ |
| connect-src | `'self'` when the API is proxied | ✅ |
| upgrades | `upgrade-insecure-requests` present in production only | ✅ |
| wildcards | no `*` and no `https://*` in any directive | ✅ |
| development | inline React Refresh preamble allowed, HMR `ws:` allowed, `unsafe-eval` still absent, no HTTPS upgrade on loopback | ✅ |
| API origin | absolute `VITE_API_URL` origin added; relative/`ftp:` ignored; duplicates collapsed | ✅ |
| `normalizeOrigin` | URL → origin; rejects empty, relative, `javascript:` | ✅ |
| `buildSecurityHeaders` | CSP + `nosniff` + `DENY` + `Referrer-Policy` + `Permissions-Policy`; `X-Frame-Options` agrees with `frame-ancestors` | ✅ |

## 5. Frontend — `src/lib/errorReporter.test.ts` (11 tests)

| Test | Proves | Result |
|---|---|---|
| bearer token redacted | `Authorization: Bearer eyJ…` → `Authorization: Bearer [redacted]` (single, not double, redaction) | ✅ |
| token/key/password redacted | `?access_token=…`, `api_key: …`, `password="…"` | ✅ |
| ordinary text untouched | no false positives on a normal message | ✅ |
| normalises `Error` | name/message/stack/route captured | ✅ |
| normalises a thrown non-`Error` | string rejections still produce a report | ✅ |
| redacts a credential in an error message | secret removed from the logged message | ✅ |
| one structured console line | `{source}` present, secret absent | ✅ |
| reports an uncaught error | `window.error` listener works | ✅ |
| reports an unhandled rejection | `unhandledrejection` listener works | ✅ |
| stops listening once disposed | listeners removed; installer reusable | ✅ |
| installs the listeners once | idempotent install | ✅ |

## 6. Browser verification detail

| Observation | Dev (`:3000`) | Preview (`:4173`) |
|---|---|---|
| CSP on document | development policy | production policy |
| Console CSP violations | none | none |
| Fetch to `https://example.com/csp-probe` | blocked (violation logged) | n/a (not re-run) |
| Injected `<script src="https://example.com/evil.js">` | blocked (violation logged) | n/a (not re-run) |
| Google Fonts CSS | 200 | 200 |
| Font file from `fonts.gstatic.com` | 200 | 200 |
| App shell rendered | login page | login page |
| HMR websocket | `[vite] connected` | n/a |

One console error appeared in both modes: `POST /api/v1/auth/refresh → 500`. This is the
session-restore attempt against **no running backend** (the dev proxy and the preview server
have no upstream), not a CSP or WP-09 failure. It is recorded here so the observation is not
mistaken for a pass.

## 7. Not tested

| Item | Why |
|---|---|
| Header enforcement behind the production reverse proxy | No proxy, TLS terminator or production origin exists in this repository |
| HSTS behaviour over real HTTPS | Requires a certificate and HTTPS origin; `vite` and `vite preview` are loopback HTTP |
| CSP behaviour with a cross-origin `VITE_API_URL` in a real deployment | Would need a second origin; the policy generation is unit-tested, the deployment is not |
| CSP violation reporting (`report-to`) | No reporting endpoint exists and none may be added |
| Authenticated pages, SSE stream and 429s in the browser | No backend/database was started for this package; these paths are covered by ASGI tests, not by a browser |
| nginx sample executed end-to-end | Not part of the repository's runnable surface |
| Distributed tracing across agent → API | Requires OpenTelemetry (new dependency), out of scope |
| Load/soak behaviour of the new middleware | Not a WP-09 requirement; the middleware is O(1) per request |
