# WP-09 — Content Security Policy Design

**Status:** **ENFORCED** (not report-only) for the SPA served by the Vite dev and preview
servers, and for every JSON response from the backend.
**Date:** 2026-12-02

---

## 1. Starting point

`e3cce92` had **no Content-Security-Policy**. A repository-wide search found the string
only in `docs/deployment/FRONTEND_DEPLOYMENT.md`, an nginx sample that no code path in
this repository executes:

```nginx
add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline';
  style-src 'self' 'unsafe-inline'; img-src 'self' data: https:;
  font-src 'self' data:; connect-src 'self' https://api.yourdomain.com wss://api.yourdomain.com;" always;
```

That sample is simultaneously too weak (`'unsafe-inline'` for scripts, `img-src https:`
allows *any* HTTPS image host) and incomplete (`object-src`, `base-uri`, `frame-ancestors`
and `form-action` are absent, so `default-src 'self'` governs only some of them and
framing/plugins/form targets are not restricted). No `index.html` meta policy existed.

Therefore: the policy had to be **built**, not tightened.

## 2. Delivery mechanism

CSP is delivered as an **HTTP response header**, never as a `<meta>` element. A meta
policy cannot express `frame-ancestors`, `report-uri` or `sandbox`, and it is parsed after
content has already begun loading.

| Server | Mechanism | Policy |
|---|---|---|
| `vite` (dev, `:3000`) | `configureServer` middleware in `vite.config.ts` | development |
| `vite preview` (built `dist/`, `:4173`) | `configurePreviewServer` middleware | production |
| nginx (documented deployment) | `add_header … always` | production |
| FastAPI | `security.headers.apply_security_headers` | API policy |

The plugin installs the middleware *before* Vite's internal middlewares, so the header is
present on `index.html` itself rather than only on assets. `server.headers` was rejected
because Vite's config-level header option is not guaranteed to apply to the transformed
`index.html` response — the explicit middleware is verifiable (`curl -I` returns the policy
on `/`).

## 3. The production policy

```
default-src 'self';
script-src 'self';
style-src 'self' 'unsafe-inline' https://fonts.googleapis.com;
font-src 'self' https://fonts.gstatic.com;
img-src 'self' data:;
connect-src 'self';
object-src 'none';
base-uri 'self';
form-action 'self';
frame-ancestors 'none';
frame-src 'none';
worker-src 'self';
manifest-src 'self';
upgrade-insecure-requests
```

### 3.1 Why each allow-list entry exists

| Directive | Value | Justification (from code, not guesswork) |
|---|---|---|
| `script-src` | `'self'` | The Vite production build emits `<script type="module" crossorigin src="/assets/…">` only. `index.html` contains no inline handler and the app calls no `eval`/`new Function` (searched). |
| `style-src` | `'self'` `'unsafe-inline'` `fonts.googleapis.com` | Radix UI (`react-select`, `dialog`, `tooltip`, `dropdown-menu`) positions elements with inline `style` attributes; `sonner` injects a `<style>` element; `index.html` links the Google Fonts stylesheet. |
| `font-src` | `'self'` `fonts.gstatic.com` | The Google Fonts stylesheet references `UcC73FwrK3iLTeHuS_nVMrMxCp50SjIa1ZL7.woff2` on `fonts.gstatic.com` — observed loading during the browser check. |
| `img-src` | `'self'` `data:` | `/favicon.svg`, Recharts SVG output, and data URIs. No external image host is used, so the nginx sample's `https:` is removed. |
| `connect-src` | `'self'` (+ configured API origin) | `axios` (`baseURL: VITE_API_URL || ''`) and the SSE bridge (`fetch(API_BASE_URL + '/api/v1/events/stream')`) call same-origin paths proxied by Vite/nginx. When `VITE_API_URL` is absolute, its **origin** is appended. |
| `object-src`, `frame-src` | `'none'` | No `<object>`, `<embed>` or iframe in the app. |
| `base-uri` | `'self'` | Prevents `<base>` injection from re-pointing relative script URLs. |
| `form-action` | `'self'` | The login form posts through axios, not a native form submission to a third party. |
| `frame-ancestors` | `'none'` | The dashboard must never be framed (clickjacking). Agrees with `X-Frame-Options: DENY`. |
| `worker-src`, `manifest-src` | `'self'` | No workers or manifest are used; restricting them costs nothing and closes a future gap. |
| `upgrade-insecure-requests` | production only | On `http://127.0.0.1` it is pointless, and forcing HTTPS on the dev port would break it. |

### 3.2 The development policy differs in exactly two ways

```
script-src 'self' 'unsafe-inline'          # + @vitejs/plugin-react injects an inline React Refresh preamble
connect-src 'self' ws://127.0.0.1:* ws://localhost:*   # + HMR websocket
```

`'unsafe-eval'` is **not** added, even in development. The browser check confirmed React
Refresh, HMR and every dependency render without it, so the dev policy never permits a
primitive the production policy forbids beyond inline script.

### 3.3 Deliberate residual weaknesses

| Weakness | Why it is accepted |
|---|---|
| `style-src 'unsafe-inline'` in **production** | Radix UI and sonner require inline styles. Removing it would mean replacing the UI kit. Inline *styles* cannot execute script. |
| `script-src 'unsafe-inline'` in development | Required by React Refresh. Production does not have it, which is what the production-mode browser check demonstrates. |
| No `nonce`/`hash` on the dev inline script | A nonce cannot be attached to Vite's injected preamble without a custom transform, and the dev policy is not a production control. |
| No `report-uri`/`report-to` | No reporting endpoint exists in this deployment, and WP-09 forbids adding an external telemetry service. Violations are visible in the browser console instead. |

## 4. The API policy

```
default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'
```

JSON responses load nothing. `default-src 'none'` means that if an API response is ever
reinterpreted as a document (a reflected payload, a proxy error page), it cannot load
script, style, images or frames. `frame-ancestors`/`form-action` prevent it from being
framed or submitting.

Dropped by design: `/docs`, `/redoc`, `/openapi.json`, `/docs/oauth2-redirect`. Swagger UI
needs inline scripts and CDN assets; applying `default-src 'none'` blanks it. These paths
exist only when `server.debug` is true and never in production. They still receive
`nosniff`, `X-Frame-Options`, `Referrer-Policy` and `Permissions-Policy`.

## 5. Duplicate and conflicting policies

* The backend no longer emits any other CSP; a test asserts
  `get_list("content-security-policy")` has length **1**.
* The SPA host emits one CSP.
* The nginx sample was rewritten so that a deployment using it emits the **same**
  production policy as `vite preview`. Before WP-09 it emitted a different, weaker policy.
* `frame-ancestors 'none'` and `X-Frame-Options: DENY` are complementary, not conflicting:
  the same decision expressed for new and legacy agents.
* **Not resolved:** `backend/src/sentinelwatch_backend/__init__.py` contains a second,
  unreachable `create_app` with its own copy of the header middleware. It is not the
  server entry point and cannot execute (it references undefined names). Recorded as
  WP-09-F1 rather than rewritten.

## 6. Browser verification (executed)

| Check | Result |
|---|---|
| Dev server `GET /` headers | CSP present with the development policy, plus `nosniff`, `DENY`, `Referrer-Policy`, `Permissions-Policy` — captured verbatim from `curl -I` |
| Dev: app renders | Login page rendered (`Sign in to SentinelWatch`, form, buttons, notification region) |
| Dev: console | **No CSP violation messages.** HMR `[vite] connected`; Google Fonts stylesheet `200`; `fonts.gstatic.com` woff2 `200` |
| Dev: enforcement — `fetch('https://example.com/csp-probe')` | Blocked: *"Connecting to 'https://example.com/csp-probe' violates … `connect-src 'self' ws://127.0.0.1:* ws://localhost:*`"* |
| Dev: enforcement — inject `<script src="https://example.com/evil.js">` | Blocked: *"Loading the script … violates … `script-src 'self' 'unsafe-inline'` … 'script-src-elem' was not explicitly set, so 'script-src' is used as a fallback"* |
| Preview (built `dist/`) headers | CSP present with the **production** policy (`script-src 'self'`, `upgrade-insecure-requests`) |
| Preview: app renders | Login page rendered under the strict policy |
| Preview: console | No CSP violations; no blocked scripts/styles/fonts |

The two violation reports are the important evidence: they show the policy is *enforced*,
not merely present.

Note: `eval()` executed from the DevTools/CDP evaluation context returned a value. That is
expected — the protocol evaluation context is privileged and bypasses page CSP — so it is
**not** evidence about `'unsafe-eval'`. The script-element and `fetch` violations are.

## 7. Functional risk and what it was tested against

| Risk | Mitigation / evidence |
|---|---|
| Blocking the Vite React Refresh preamble in dev | `'unsafe-inline'` in `script-src` for development only; HMR connected in the browser |
| Blocking HMR websocket | `ws://127.0.0.1:*`, `ws://localhost:*` in dev `connect-src` |
| Breaking `vite build` output | Production policy has no inline script allowance and the built app rendered |
| Breaking Google Fonts | Explicit `style-src`/`font-src` origins; both requests observed `200` |
| Breaking Radix/sonner inline styles | `style-src 'unsafe-inline'` retained |
| Breaking the SSE stream | `connect-src 'self'` covers `/api/v1/events/stream` |
| Breaking a cross-origin API deployment | Absolute `VITE_API_URL` origin is added to `connect-src` at build/dev time |
| Breaking `/docs` | Explicit exemption |

## 8. Limitations

1. **Production hosting is not verified.** No TLS terminator, proxy or production origin
   exists in this repository. The production policy was exercised only through
   `vite preview` serving the same `dist/` bundle over `http://127.0.0.1`.
2. **`VITE_API_URL` is baked in at build time.** Changing the API origin after building
   requires rebuilding *and* updating the CSP (nginx sample) — the two must agree.
3. **No CSP reporting.** Violations are console-only.
4. **nginx `add_header` inheritance caveat.** nginx does not merge `add_header` across
   levels: a block that declares any header replaces the inherited set entirely. The sample
   originally used this to shoot itself in the foot — `location /`, which serves
   `index.html`, declared `X-Content-Type-Options`, `X-Frame-Options` and
   `X-XSS-Protection`, so the SPA document would have received **no CSP at all** even after
   the server-level policy was corrected. WP-09 removed those `add_header` lines so the
   document inherits the full set, and left a comment saying why. `location /assets/` still
   declares `Cache-Control`, so asset responses lose the inherited headers; JS/CSS are not
   documents, so the policy is unaffected, but `nosniff` is absent there. Documented, not
   changed (deployment artefact, not application code).
5. **The nginx sample is not executed.** No nginx binary, configuration or TLS origin exists
   in this environment, so the sample was reviewed, not run.
5. A meta-tag policy was not added. If a deployment serves `index.html` from a host that
   cannot set headers, the policy is silently absent.
