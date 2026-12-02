# Phase 2 — Authentication and Security Remediation Report

**Project:** SentinelWatch
**Branch / HEAD:** `main` / `e3cce92d24a7aa4550ffd175d6da959f349b3816` (no commit made)
**Scope:** SW-004, SW-016, plus security defects discovered by inspection and by the new tests
**Status:** Complete — awaiting approval before Phase 3
**Date:** 2026-11-24

---

## 1. Summary

| Finding | Severity | Status |
|---|---|---|
| **SW-004** — refresh tokens accepted as access tokens | Critical | **Fixed** |
| **SW-016** — refresh token returned in login JSON body | High | **Fixed** |
| **P2-01** — refresh rotation produced an identical token (same-second collision) | High | **Fixed** — found by the new tests |
| **P2-02** — agent endpoints lost all rate limiting after the Phase 1 prefix change | Medium | **Fixed** |
| **P2-03** — no issuer binding, no algorithm allowlist | Medium | **Fixed** |
| **P2-04** — refresh cookie was not `Secure` outside debug | Medium | **Fixed** |
| **P2-05** — refresh cookie not path-scoped | Low | **Fixed** |
| **P2-06** — password-change revocation was incomplete for access tokens | — | Already correct; now covered by tests |
| `/health/detailed`, `/ai/status` unauthenticated | Low | **Reported, not changed** (§9) |
| User refresh tokens stored unhashed at rest | Medium | **Reported, not changed** (§9) |

**Test totals**

* Backend suite: **150 passed**, exit 0 (was 115 after Phase 1).
* New Phase 2 suite: **35 passed**, exit 0.
* Frontend: `tsc --noEmit` exit 0.
* Route authorization inventory: 91 routes enumerated, all dashboard data routes authenticated.

No test was deleted or weakened. One existing test was **corrected**: `test_rate_limiting.py`
asserted the obsolete `/api/v1/agent/v1/...` paths, which no longer exist.

---

## 2. SW-004 — Refresh tokens accepted as access tokens

### Evidence (before)
`backend/src/sentinelwatch_backend/auth/jwt.py` decoded tokens with signature and
expiry checks only:

```python
payload = jwt.decode(token, config.auth.jwt_secret, algorithms=[config.auth.jwt_algorithm])
```

`backend/src/sentinelwatch_backend/api/deps.py::get_current_user` then read `sub`
and authenticated the user. The `type` claim was minted (`access` / `refresh`) but
**never verified**. Since a refresh token is signed with the same key, carries a
`sub`, and lives 7 days against the access token's 15 minutes, presenting the
refresh token as `Authorization: Bearer …` authenticated every data endpoint for
7 days — and survived access-token expiry.

### Root cause
Token *creation* distinguished types; token *verification* did not. The decoder
had no notion of expected type, so every call site silently accepted whatever
token was presented.

### Implementation
The decoder now requires the expected type as a keyword-only argument, so no call
site can omit the check:

```python
def decode_token(token: str, *, expected_type: str) -> Dict[str, Any]:
    ...
    payload = jwt.decode(token, secret, algorithms=[alg], issuer=...)
    if payload.get("type") != expected_type:
        raise InvalidTokenError("Unexpected token type")
```

Three explicit call sites, one per credential class:

| Call site | Expected type |
|---|---|
| `api/deps.py::get_current_user` | `access` |
| `api/v1/auth.py::refresh_token` | `refresh` |
| `api/v1/agent_communication.py::get_agent_from_token` | `agent` |

Agent tokens previously used `create_access_token(data={"type": "agent"})`, relying
on a `data` passthrough. That passthrough is gone: `create_access_token` now takes
an explicit `token_type=` argument and strips reserved claims from `data`, so a
caller cannot smuggle a different type in through the payload.

### Verified behaviour

| Presented token | Endpoint | Expected | Result |
|---|---|---|---|
| refresh token | `GET /api/v1/auth/me` | 401 | **401** |
| access token | `POST /api/v1/auth/refresh` | 401 | **401** |
| refresh token | `POST /api/v1/auth/refresh` | 200 | **200** |
| access token | `GET /api/v1/auth/me` | 200 | **200** |
| agent token | `GET /api/v1/auth/me` | 401 | **401** |
| access token | `POST /agent/v1/heartbeat` | 401/403 | **401** |
| refresh token | `POST /agent/v1/heartbeat` | 401/403 | **401** |

---

## 3. SW-016 — Refresh token in the login response body

### Evidence (before)
`Response` model:

```python
class Token(BaseModel):
    access_token: str
    refresh_token: str      # <-- returned to the browser
    token_type: str = "bearer"
    expires_in: int
```

`login()` both set an `HttpOnly` cookie **and** returned the same refresh token in
the JSON body; `refresh()` did the same with each rotated value.

### Intended secure strategy (determined, then enforced)
The backend already had the correct mechanism: an `HttpOnly` refresh cookie,
consumed by `/auth/refresh` when no body token is supplied, with the frontend
already configured `withCredentials: true` and an in-memory-only token store. The
body field was a redundant, less safe duplicate of a credential that was already
being delivered safely — reachable by page scripts, XSS payloads, response logging
and caching layers.

**Decision: cookie-only delivery for browsers; `Set-Cookie` for non-browser
clients. The body field is removed.**

### Implementation
* `Token` no longer has `refresh_token`; `login` and `refresh` return
  `{access_token, token_type, expires_in}`.
* Cookie attributes centralised in `_set_refresh_cookie` / `_clear_refresh_cookie`:

| Attribute | Value | Why |
|---|---|---|
| `HttpOnly` | always | unreadable by script |
| `SameSite` | `Strict` | not sent on cross-site requests |
| `Path` | `/api/v1/auth` | **P2-05**: not sent to any data endpoint |
| `Secure` | `tls.enabled or not server.debug` | **P2-04**: always Secure outside local debug |
| `Max-Age` | refresh TTL | matches token lifetime |

* `logout` deletes with the same `Path`, so the cookie is actually cleared
  (`delete_cookie` with a mismatched path silently leaves the cookie behind).
* Token responses carry `Cache-Control: no-store`.
* `docs/api.md` updated: the login response no longer advertises the body field and
  documents the cookie contract.

### Client update
`frontend/src/hooks/useAuthStore.ts` no longer reads, stores or transmits a refresh
token. `login`, `refreshAccessToken` and `logout` rely on the cookie
(`withCredentials: true` is already set in `lib/api.ts`). This removes a secret that
no longer exists from the store rather than leaving dead fields behind.

`tsc --noEmit` passes.

---

## 4. P2-01 — Rotation produced an identical refresh token

**Discovered by** `test_rotation_invalidates_the_previous_refresh_token`, which
failed on its first run.

### Evidence
`create_refresh_token` set only `sub`, `exp`, `iat`, `type`. `iat`/`exp` are
serialised as **whole seconds**, and HMAC is deterministic. Two refresh tokens
minted for the same subject within the same second were therefore byte-identical.
Rotation then did:

```python
updated_tokens = [t for t in refresh_tokens if t != raw_refresh_token]
updated_tokens.append(new_refresh_token)   # == raw_refresh_token
```

The "rotated" list still contained the original token, so the old credential
remained valid and re-usable. Any client that refreshed twice in a second — retry
logic, two tabs, a token-refresh storm — got rotation that changed nothing.

### Fix
Every token now carries a unique `jti`:

```python
"jti": str(uuid.uuid4()),
```

Rotation is now always effective. This is a genuine security fix, not test
scaffolding: it is the difference between "rotation exists in the code" and
"rotation invalidates the old credential".

---

## 5. P2-02 — Agent endpoints were unthrottled

**Discovered by** route/rate-limit audit after the Phase 1 path change.

`_rate_limit_for_path` returned `None` for anything not starting with `/api/`, and
its agent branches still matched `/api/v1/agent/v1/...`. After Phase 1 moved agents
to `/agent/v1`, **every agent endpoint became exempt from rate limiting** —
capability that existed before Phase 1 and was lost by the fix.

```python
if path.startswith("/agent/v1/"):
    if path.startswith("/agent/v1/register"):
        return "register", config.register_limit, config.register_burst
    return "agent", config.agent_limit, config.agent_burst
```

Verified: `/agent/v1/register` → `register`, `/agent/v1/heartbeat` → `agent`,
`/agent/v1/telemetry` → `agent`, `/api/v1/auth/login` → `auth`, `/health` → `None`.

---

## 6. P2-03 — Issuer binding and algorithm allowlist

* **Issuer:** every token is minted with `iss` (config `auth.jwt_issuer`, default
  `sentinelwatch-api`) and the decoder requires it. A token minted by another
  deployment that happens to share a signing key is rejected.
* **Algorithm allowlist:** `AuthConfig.jwt_algorithm` is validated against
  `{HS256, HS384, HS512}`. `none` and asymmetric algorithms are rejected at config
  load, not merely at decode time.
* **Audience:** deliberately **not** added. These tokens are consumed only by this
  service and are never forwarded to a third party, so an `aud` claim would be
  uniform noise that adds no check that `iss` + `type` do not already provide. This
  is a design decision, not an omission.

**Deployment impact:** tokens issued before this change lack `iss`/`jti` and are
rejected, so all existing sessions require a single re-login (refresh tokens are
7 days, so without this they would otherwise outlive the fix).

---

## 7. Task 2 — Token lifecycle review

| Property | Before | After | Notes |
|---|---|---|---|
| Access expiry | 15 min | 15 min | unchanged (intended design) |
| Refresh expiry | 7 days | 7 days | unchanged |
| Rotation | implemented but **ineffective** (P2-01) | effective, old token dead immediately | fixed |
| Revocation | per-token via `user.refresh_tokens` | unchanged mechanism, now actually effective | |
| Replay detection | list membership | list membership + working rotation | see §9 |
| Logout | revoked one token, cleared cookie | same, but cookie deletion now matches the cookie path | fixed clearing |
| Password change | clears all refresh tokens; access tokens rejected via `password_changed_at` vs `iat` | unchanged, now covered by tests | was already correct |
| Account disablement | `is_active` checked on access (403) and refresh (401) | unchanged, now covered by tests | was already correct |
| Token reuse | access tokens are stateless for their 15 min | unchanged; inherent to JWT, bounded by short TTL + `password_changed_at` | documented |

The intended lifecycle was preserved. The only semantic changes are the ones a
security defect required: rotation now actually rotates, and pre-change tokens
carry issuer/uniqueness claims.

---

## 8. Task 4 — Authorization testing

All tests are HTTP-level against a real ASGI app and a real SQLite database
(`backend/tests/test_auth_security.py`, 35 tests).

| Case | Coverage |
|---|---|
| Unauthenticated access | `GET /api/v1/auth/me` → 401 |
| Invalid token | garbage, `a.b.c`, empty → 401 |
| Expired token | expired access → 401; expired refresh → 401 |
| Wrong token type | refresh-as-access → 401; access-as-refresh → 401; agent-as-user → 401 |
| Wrong signature | token signed with another secret → rejected |
| Wrong issuer | foreign `iss` → rejected |
| Unsigned token | hand-built `alg: none` → rejected |
| Revoked token | logout then replay → 401; password change then replay → 401 |
| Insufficient privileges | viewer on `/auth/users` → 403 |
| Cross-tenant | `X-Organization-ID: org-foreign` → 403; foreign user id → 403 |
| Agent authentication | user access token on `/agent/v1/heartbeat` → 401 |
| Administrative endpoints | admin membership → 200; viewer → 403 |
| Cookie hardening | `HttpOnly`, `SameSite=Strict`, `Path=/api/v1/auth`, `Secure` rule |
| Response hygiene | `no-store`; no refresh token in body; generic login errors |
| Account state | disabled account: login 403, access 403, refresh 401 |

### Route inventory (evidence, not assertion)
An automated walk of the real application (`_IncludedRouter` trees) enumerated
**91 routes**. Every alert, telemetry, rules, reports, audit, suppression,
organization, enrollment-token and auth-administration route carries
`get_current_user` plus the appropriate organization/role dependency.

Routes with no `Depends`-based authentication, each justified:

| Route | Justification |
|---|---|
| `/auth/login`, `/auth/refresh`, `/auth/register` | public by design; `register` is 403 unless `server.debug` |
| `/agent/v1/*` (7 routes) | machine auth inside the handler via `get_agent_from_token` (agent token + credential version); rate limited |
| `/events/stream` | authenticates manually from headers, then enforces tenant + analyst role before streaming |
| `/enrollment-tokens/{id}/validate` | unconditionally 404 — deliberately not implemented |
| `/health`, `/ready`, `/health/detailed` | health probes; see §9 |
| `/ai/status` | read-only local model status; see §9 |

`/events/stream` deserves note: it called `get_current_user` outside the dependency
graph, so it would have inherited SW-004 had the fix been placed only in
`get_current_user`. Because the type check lives in `decode_token`, it is covered.

### API keys
There is an `ApiKey` model (`models/user.py`) but **no endpoint accepts an API
key**; the route inventory confirms every route uses Bearer or agent credentials.
API-key authorization therefore does not exist to test. Reported as a partially
implemented feature, not a vulnerability.

---

## 9. Task 5 — Security regression inspection (evidence)

| Check | Result |
|---|---|
| Hardcoded secrets in source | **None found.** `grep -rnE "(secret\|api_key\|password)\s*=\s*['\"][A-Za-z0-9_-]{16,}['\"]"` over `backend/src` and `agent/src` → no matches |
| Default JWT secret | Placeholder default remains for local dev, but **production is refused**: `BackendConfig` raises if the placeholder is used while `server.debug is False`. Short secrets (<32 chars) rejected. Covered by tests |
| Repo secrets in config files | No `backend.yaml` committed; `config/agent.yaml.example` has empty `enrollment_token`; only `.env.example` present (no `.env` in tree) |
| Sensitive data in logs | No token/password values logged. `grep` for log calls containing `token\|password\|secret` returns only `token_id` (an identifier), usernames and `login_failed_invalid_password` (no value). Refresh tokens are never logged, and no longer appear in response bodies that could be logged |
| Missing rate limiting | **Found and fixed** — P2-02. Auth endpoints: 10/min, burst 20; register 5/min; agent endpoints restored |
| Authentication bypasses | None found. 91-route inventory (§8) |
| Insecure CORS | Defaults are a single explicit origin with `allow_credentials=True`; `allow_all` defaults to `False`. `allow_all` + credentials is a misconfiguration a deployment can still set — noted below |
| Improper error messages | Login returns one message for unknown user and wrong password; global handler returns a generic 500 with `request_id` and logs details server-side |
| Password handling | Argon2id (time 3, memory 64 MiB, parallelism 4); minimum 12 chars on create/change; change requires the current password and rejects reuse; generic failure messages |
| IDOR | Tenant resolution comes from verified membership, never from a client-supplied id alone; foreign org header → 403 (tested); foreign user id → 403 (tested) |

### Reported, deliberately not changed

**R1 — `/health/detailed` is unauthenticated** and returns component details
(database migration state, disk, memory, version). Not a data leak of tenant data,
but unnecessary internal disclosure. Should be bound to the internal network or
gated. Changing exposure policy is an operational decision, not a code fix I should
make unilaterally.

**R2 — `/ai/status` is unauthenticated** and probes the configured Ollama endpoint,
returning provider/model/availability. Low impact; noted for completeness.

**R3 — User refresh tokens are stored unhashed.** `User.refresh_tokens` is a JSON
list of raw JWT strings, and the model comment incorrectly calls them "hashes".
Agent refresh tokens *are* hashed (`hash_agent_refresh_token`), so the codebase is
inconsistent. A database disclosure therefore yields usable sessions. Fixing this
requires a storage migration and invalidates existing sessions; it is not required
by SW-004/SW-016 and would widen this phase's blast radius. Recommended for a
later phase, together with the model comment correction.

**R4 — No refresh-token family revocation on replay.** Replaying a *rotated* token
is rejected (401), but the system does not treat that event as evidence of theft by
revoking all of the user's sessions. Recommended hardening, not a regression.

**R5 — `allow_all` + `allow_credentials`.** Config permits this combination. With
`allow_all=True`, `allow_origins` resolves to `["*"]` while credentials are sent,
which browsers reject and some proxies mishandle. A validator warning would be a
sensible addition; default configuration is safe.

**R6 — `get_optional_user` in `api/deps.py` is broken and unused.** It calls
`get_current_user(token)` without a session, so `db` would be a `Depends` marker.
No route uses it. Left in place (out of scope) and flagged; it should be deleted or
fixed before anyone adopts it.

---

## 10. Changed files

**Production code (7)**

```
 M backend/src/sentinelwatch_backend/auth/jwt.py            (+108/−43)
 M backend/src/sentinelwatch_backend/config.py              (+24)
 M backend/src/sentinelwatch_backend/api/deps.py            (+5/−3)
 M backend/src/sentinelwatch_backend/api/v1/auth.py         (+90/−46)
 M backend/src/sentinelwatch_backend/api/v1/agent_communication.py (+14/−4)
 M backend/src/sentinelwatch_backend/security/rate_limit.py (+14/−9)
 M frontend/src/hooks/useAuthStore.ts                       (+10/−26)
```

**Tests and docs (3)**

```
 M backend/tests/test_rate_limiting.py       (agent paths corrected)
 M docs/api.md                               (login/refresh contract)
?? backend/tests/test_auth_security.py       (new, 35 tests)
```

Three of these files (`config.py`, `agent_communication.py`, `docs/api.md`) already
carried Phase 1 edits; the Phase 2 change is additive on top. Phase 1 files
(`condition_evaluator.py`, `rule_model.py`, agent transport, etc.) remain exactly as
delivered in Phase 1; no Phase 1 behaviour was reverted.

`git status --porcelain` reads **39 entries** (29 modified, 1 deleted, 9 untracked),
up from 30 at the end of Phase 1. The delta is exactly the Phase 2 work: 6 newly
modified tracked files (`deps.py`, `auth.py`, `jwt.py`, `rate_limit.py`,
`useAuthStore.ts`, `test_rate_limiting.py`) plus 3 new untracked files
(`test_auth_security.py` and the two phase reports). Pre-existing user changes —
the 11 untouched worktree files, the `models/rule.py` deletion,
`PHASE_0_BASELINE_REPORT.md`, `PHASE_A_REPORT.md`, `test_12_rules.py`,
`test_sqlite_json.py` — are unmodified. No commit, reset, clean or restore.

---

## 11. Exact commands and results

**New security suite**
```
cd backend
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 "C:/Program Files/Python312/python" \
  -B -m pytest -q -p no:cacheprovider tests/test_auth_security.py
```
```
35 passed in 51.87s
EXIT=0
```
First run of this suite: `2 failed, 33 passed` — the two failures were P2-01 (real
defect, fixed) and a test-helper serialisation bug (fixed in the helper).

**Full backend suite**
```
cd backend
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 "C:/Program Files/Python312/python" \
  -B -m pytest -q -p no:cacheprovider
```
```
150 passed in 43.25s
BACKEND_EXIT=0
```
Timing includes Argon2 hashing for every login in the HTTP tests (hence ~50 s).

**Frontend typecheck**
```
cd frontend
npm run typecheck      # tsc --noEmit
```
```
TSC_EXIT=0
```

**Route authorization inventory**
```
cd backend
PYTHONPATH=src python -B C:/Users/lenovo/AppData/Local/Temp/sw_route_audit.py
```
```
TOTAL_ROUTES 91
```
(full table summarised in §8)

No `__pycache__` or `.pyc` was created by any run (`-B` /
`PYTHONDONTWRITEBYTECODE=1`); verified with `find . -name "*.pyc" -newer
PHASE_1_CRITICAL_REMEDIATION_REPORT.md` → empty.

---

## 12. Remaining risks

1. **Not certified.** These are targeted tests of the auth surface, not a
   penetration test or a formal audit. Absence of a failing test is not proof of
   absence of vulnerabilities, and this report does not claim the system is secure.
2. **SQLite only.** All tests ran against SQLite. No PostgreSQL instance was
   available, so JSON/JSONB behaviour for `refresh_tokens` under PostgreSQL is
   unverified.
3. **No live browser session.** The cookie flow is verified at the HTTP layer
   (attributes, rotation, revocation) and the client typechecks, but no browser
   login→refresh→logout round trip was performed. Cross-site cookie behaviour
   behind a real reverse proxy is unverified.
4. **No TLS end-to-end.** `Secure` cookie behaviour is asserted from configuration,
   not observed over HTTPS.
5. **Single-process rate limiting.** Counters are per worker; multi-worker
   deployments need gateway-level limits (pre-existing, documented in the module).
6. **Access tokens remain stateless.** Logout does not kill a still-valid access
   token (≤15 min) unless the password changed. Inherent to the chosen design;
   bounded and documented.
7. **Logout with an expired access token** cannot revoke the refresh token, because
   the endpoint requires `get_current_user`. The client still clears its cookie.
8. **R1–R6 in §9** remain open by decision.
9. **`/health/detailed` and `/ai/status` exposure** depends on deployment network
   policy that I cannot verify from this repository.

---

## STOP

Phase 2 is complete and verified to the extent stated above. No commit has been
made and no Phase 3 item has been started. Awaiting approval.
