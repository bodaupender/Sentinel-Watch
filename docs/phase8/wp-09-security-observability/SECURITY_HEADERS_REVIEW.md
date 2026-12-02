# WP-09 — Security Response Headers Review

**Scope:** browser security headers and sensitive-response caching as they exist in
`e3cce92` plus the WP-01…WP-08 working tree, and what WP-09 changed.
**Date:** 2026-12-02
**Verdict:** the API now emits a complete, non-contradictory header set; the SPA host
emits CSP + hardening headers from the dev/preview server; HSTS remains tied to TLS.

---

## 1. Where headers are produced

| Layer | Serves | Header implementation | Delivers CSP? |
|---|---|---|---|
| FastAPI backend (`backend/src/sentinelwatch_backend/main.py`) | JSON API, `/health`, `/ready`, `/docs` (debug), `/metrics` | `@app.middleware("http")` → `security.headers.apply_security_headers` | Yes (API policy) |
| SPA host — development | `index.html`, modules, HMR | `vite.config.ts` plugin `sentinelwatch-security-headers` (`configureServer`) | Yes (dev policy) |
| SPA host — production | built `dist/` | `vite preview` (`configurePreviewServer`) and the documented nginx sample | Yes (production policy) |
| Reverse proxy | unknown / not in repository | `docs/deployment/FRONTEND_DEPLOYMENT.md` sample, corrected by WP-09 | Documented only |

The repository contains **no production web server**: the deployment artefact is an
nginx sample in `docs/deployment/FRONTEND_DEPLOYMENT.md`. That is why the policy was
implemented as one shared module consumed by the Vite servers *and* by that sample,
instead of being added only to the backend, which never serves the SPA.

## 2. Headers before WP-09

The backend emitted exactly five headers from an inline middleware:

```python
response.headers["X-Content-Type-Options"] = "nosniff"
response.headers["X-Frame-Options"] = "DENY"
response.headers["X-XSS-Protection"] = "1; mode=block"
response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
if config.tls.enabled:
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
```

Observed consequences:

| Finding | Detail | Severity |
|---|---|---|
| **No Content-Security-Policy anywhere** | Not in the app, not in `index.html`, not in any config. The only occurrence in the repository was the nginx sample in the deployment doc, which no code path serves. | MEDIUM |
| **No `Permissions-Policy`** | Camera, microphone, geolocation and USB were unrestricted for any document served from the origin. | LOW |
| **No cache directive on sensitive responses** | `/api/v1/auth/login`, `/api/v1/auth/refresh`, `/api/v1/auth/mfa/*` return bearer tokens with no `Cache-Control`. A cache is permitted to store a response when the directive is absent. | MEDIUM |
| **`X-XSS-Protection: 1; mode=block`** | Obsolete. The filter is removed from current browsers, and `mode=block` historically introduced vulnerabilities. | LOW |
| **Duplicate header implementation** | `backend/src/sentinelwatch_backend/__init__.py` carries a second, identical `create_app` with the same middleware. It is not the server entry point (`main:create_app` is) and cannot run — it references `Optional`, `argparse`, `Path` and `logger` without importing or defining them. Latent duplicate; not the delivery path. | INFO |
| **HSTS correct** | Emitted only when `config.tls.enabled`, never on plain HTTP. | — |
| **`/ready` leaks dependency error strings** | A failed readiness check returns `details.error = str(e)`, e.g. the raw SQLAlchemy/aiosqlite error. Not changed by WP-09 (it would change a monitoring contract). Recorded as WP-09-F2. | LOW |

## 3. Headers after WP-09

Every response from the application now carries:

| Header | Value | Notes |
|---|---|---|
| `Content-Security-Policy` | `default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'` | API policy: a JSON response can load and frame nothing. Not sent on `/docs`, `/redoc`, `/openapi.json`, `/docs/oauth2-redirect` — see §5. |
| `X-Content-Type-Options` | `nosniff` | unchanged |
| `X-Frame-Options` | `DENY` | unchanged; agrees with `frame-ancestors 'none'` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | unchanged; adequate |
| `Permissions-Policy` | `accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()` | new |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains; preload` | unchanged, still only when `tls.enabled` |
| `Cache-Control` | `no-store` | new, only on `/api/` and `/agent/` paths |
| `X-Request-ID` | caller-supplied or generated UUID | unchanged behaviour, now emitted by the observability middleware |

`X-XSS-Protection` is **removed** rather than set to `0`: nothing in the stack parses
it, and omitting it is the current recommendation.

### 3.1 Caching rules

`cache_control_for_path()` returns `no-store` for `/api/` and `/agent/`, and `None`
otherwise. The middleware sets the header **only when the response did not already
set one**, so:

* the SSE stream's own `Cache-Control: no-cache, no-transform` survives (asserted by a
  test that adds a route returning that header);
* `/health`, `/ready`, `/metrics` are untouched and remain probe-cacheable;
* token-bearing authentication responses can no longer be stored by a browser or
  intermediary.

This is deliberately a *response-side* control: it does not affect React Query, which
caches in memory, so no page behaviour changes.

### 3.2 Header ordering and error responses

Middleware order (outermost first): `RequestObservabilityMiddleware` →
`security_headers` → `CORSMiddleware` → `RateLimitMiddleware` → application.

Because `security_headers` sits *outside* CORS and rate limiting, headers are present on
CORS preflights, on `429` rate-limit responses and on `404`/`422` responses. Tests assert
all three of those cases plus `500`. This ordering was already the intent of the previous
code (its comment says rate-limit responses keep the headers) and is preserved.

## 4. Frontend headers

`buildSecurityHeaders()` in `frontend/src/lib/securityHeaders.ts` produces the CSP plus

| Header | Value |
|---|---|
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | `accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()` |

No HSTS is emitted by the Vite servers: they only ever serve `http://127.0.0.1`. HSTS for
the SPA is the reverse proxy's responsibility (§6).

## 5. The `/docs` exemption

FastAPI mounts Swagger UI at `/docs` and ReDoc at `/redoc` when `server.debug` is true,
and `/openapi.json` likewise. Those pages load inline scripts and CDN assets, so the API
policy (`default-src 'none'`) blanks them. They are therefore exempt from the CSP only —
they still receive `nosniff`, `X-Frame-Options`, `Referrer-Policy` and
`Permissions-Policy`. In a production configuration `debug` is false, so none of these
paths exist and the exemption is unreachable.

This is a real trade-off rather than an omission: hardening the documentation UI would
require vendoring its assets. It is recorded as WP-09-F3.

## 6. What is *not* enforced by this repository

| Control | Status |
|---|---|
| HSTS on the SPA origin | **Not enforced** by any code in this repo. Requires HTTPS termination (nginx sample sends it). Local HTTP testing cannot verify it. |
| HSTS `preload` | Emitted in the value, but has no effect unless the domain is submitted to the browser preload list. |
| CSP on the production SPA | Enforced by whatever serves `dist/`. The nginx sample is updated to the exact production policy, but the sample is not executed in this environment. Only the `vite preview` server (which serves the same `dist/`) was exercised. |
| TLS, certificate, proxy hardening | Out of scope; no artefact to inspect. |

## 7. Deployment matrix

| Environment | CSP source | HSTS | `no-store` on API |
|---|---|---|---|
| Local dev (`vite`, port 3000) | Vite plugin, development policy | not sent (no TLS) | backend, if running |
| Local preview (`vite preview`, 4173) | Vite plugin, production policy | not sent (no TLS) | backend, if proxied |
| Backend direct (`uvicorn`) | API policy header | only when `tls.enabled` | yes |
| Production (documented nginx + uvicorn) | nginx sample (production policy) **and** API policy on API responses | nginx | yes |
| Reverse proxy in front of nginx | unknown — must not emit a second, conflicting CSP | unknown | unknown |

**No claim is made that production is verified.** Nothing in this repository terminates
TLS or runs the nginx sample; only local Vite servers and an ASGI test client were run.

## 8. Residual findings

| ID | Finding | Status |
|---|---|---|
| WP-09-F1 | Legacy duplicate `create_app` + header middleware in `backend/src/sentinelwatch_backend/__init__.py` is dead and internally broken | OPEN — not modified (out of WP-09 minimal-change scope) |
| WP-09-F2 | `/ready` returns raw dependency exception strings in its 503 body | OPEN — changing it alters a monitoring contract |
| WP-09-F3 | `/docs` in debug mode is exempt from the CSP | ACCEPTED (documented) |
| WP-09-F4 | `build.sourcemap: true` publishes `.map` files with `dist/`, exposing frontend source | OPEN — pre-existing build setting, not changed |
| WP-09-F5 | `/metrics` requires the trailing slash (`/metrics` → 307 → `/metrics/`) | OPEN — pre-existing `app.mount` behaviour; Prometheus follows redirects |
