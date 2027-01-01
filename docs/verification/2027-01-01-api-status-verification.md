# API Status Stabilization — Verification Report

**Date:** 1 January 2027 (UTC)
**Deployment commit:** `32556a0` (followed by this documentation commit)
**Scope:** API status indicator, authenticated status endpoint, private operational path protection, deployment and live verification.
**Overall result:** Deployment VERIFIED. Production readiness NOT claimed. Local `/ready` is genuinely 503 under host memory pressure, Cloudflare rule application is PENDING separate approval, tunnel token rotation status is PENDING, and the three cold-boot cycles are PENDING separate approval.

## 1. Root cause and corrected model

- The previous header called public `/ready`. Cloudflare returned 403 for that path, so the UI showed `API degraded` while public `/health` returned 200.
- `/health` = API availability only (liveness, no dependencies).
- `GET /api/v1/system/status` = authenticated, minimal database readiness signal for the dashboard header. It requires a valid user token, returns only `status`, `database`, `timestamp`, uses `Cache-Control: no-store`, has a 3-second database check timeout, and returns no driver, host, schema or exception detail.
- `/ready` = overall platform readiness with configuration, disk, memory, schema and migration checks. It remains a private operational endpoint.
- The dashboard label `API healthy` means API availability and database readiness are healthy. It is not a claim that overall platform `/ready` is 200.
- Earlier agent incident wording is corrected to **unresponsive or stalled process**. A deadlock is not claimed because no thread-stack evidence was captured.

### Startup and network failure behavior

- Startup grace default is **120 seconds** and can be changed with `VITE_API_STARTUP_GRACE_MS`. Invalid or non-positive values fall back to 120000 ms.
- `/health` retries twice with bounded exponential delay; `/api/v1/system/status` retries once. Polling continues every 5 seconds after a health failure and every 30 seconds when healthy.
- `API starting` is shown only before the first successful `/health` response and only within the grace period. After one healthy response, a later network failure is shown as `API unavailable`, not as a new startup.
- The login page message now says the API is not reachable yet and may still be starting; it does not assert that a network failure is definitely a backend startup.

## 2. Changed files and actual diff

The actual Git diff for the seven primary files is in
[`2027-01-01-api-status-seven-files.diff`](2027-01-01-api-status-seven-files.diff):

1. `backend/src/sentinelwatch_backend/health.py`
2. `frontend/src/lib/apiStatus.ts`
3. `frontend/src/lib/apiStatus.test.ts`
4. `frontend/src/components/layout/Header.tsx`
5. `frontend/src/components/layout/Header.test.tsx`
6. `frontend/src/pages/LoginPage.tsx`
7. `backend/tests/test_system_status.py`

Additional verification and defense files changed in commit `32556a0`:

- `backend/src/sentinelwatch_backend/main.py` — private operational path middleware.
- `backend/tests/test_private_operational_paths.py` — new bypass and loopback tests.
- `backend/tests/test_deployment_readiness.py` — explicit `test_config` fixture for three isolated tests; assertions were not weakened.
- `frontend/src/vite-env.d.ts` — startup grace environment type.
- `backend/tests/test_phase67_email_acceptance.py` and `backend/tests/test_phase67_postgres_compat.py` — test-only fixture passwords renamed so the repository secret scan is clean.

## 3. Test evidence (VERIFIED)

| Check | Evidence | Result |
|---|---|---|
| Frontend focused suite (earlier) | `npm run test:run -- src/lib/apiStatus.test.ts src/components/layout/Header.test.tsx src/lib/apiError.test.ts src/lib/api-contracts.test.ts src/lib/api.test.ts` → 5 files, 41 passed (apiStatus 5, apiError 9, api 8, api-contracts 14, Header 5) | VERIFIED |
| Frontend focused suite (final) | Same command after adding 3 status-grace/network tests → 5 files, 44 passed (apiStatus 8) | VERIFIED |
| Frontend production build | `npm run build` (`tsc && vite build`) completed | VERIFIED |
| Backend status endpoint tests | `pytest tests/test_system_status.py -q` → 7 passed | VERIFIED |
| Backend private path tests | `pytest tests/test_private_operational_paths.py -q` → 16 passed | VERIFIED |
| Readiness/CORS subset | `pytest tests/test_deployment_readiness.py -q -k "cors or ready_endpoint or readiness_timeout or sqlite_startup_reaches_ready or liveness_stays_healthy"` → 10 passed, 38 deselected | VERIFIED |
| Combined focused backend run | status + private paths + readiness + auth refresh → 74 passed | VERIFIED |
| Wider auth/security/readiness regression | status + private paths + readiness + auth refresh + auth security + lifecycle + phase67 auth + observability → 153 passed, 1 skipped | VERIFIED |
| Secret scan | `python scripts/check_secrets.py --root .` → no findings | VERIFIED |

All backend tests used in-memory or temporary SQLite test configuration. No automated test accessed the live PostgreSQL database.

### Count overlap and corrections

- The 41-test frontend count was five distinct test files. The final 44-test count adds 3 tests to `apiStatus.test.ts`; it is not a separate overlapping suite.
- The earlier reported **9 backend** count could not be reproduced as one invocation from the current tree. It is superseded by the exact counts above: 7 status tests, 16 private-path tests, 48 readiness tests, and 3 auth-refresh tests in the 74-test combined run. Do not sum the earlier 9 with these.
- The 10 readiness/CORS tests are a subset of the 48 tests in `test_deployment_readiness.py`; they overlap with that file and must not be added to the 48 or 74 totals.
- The earlier statement of **two** isolated readiness failures was incomplete. Three tests failed in isolation with `UnsafeTestDatabaseError`: `test_initialize_clears_stale_migration_error_on_recovery`, `test_missing_tables_make_readiness_false`, and `test_schema_check_reports_missing_tables`. They now receive the explicit `test_config` fixture, and all 48 readiness tests pass without touching the live database.

## 4. Live public and private endpoint checks (VERIFIED unless noted)

Both `https://api.sentinelwatch.us.ci` and `https://api-test.sentinelwatch.us.ci` were checked on 1 January 2027.

| Path | Production | Test | Result |
|---|---|---|---|
| `GET /health` | 200 `healthy` | 200 `healthy` | VERIFIED |
| `GET /api/v1/system/status` without token | 401 | 401 | VERIFIED |
| `GET /ready` | 403 Cloudflare | 403 Cloudflare | VERIFIED |
| `GET /health/detailed` | 403 Cloudflare | 403 Cloudflare | VERIFIED |
| `GET /metrics/` | 403 Cloudflare | 403 Cloudflare | VERIFIED |
| `GET /health%2Fdetailed` | 404 backend JSON, no Location | 404 backend JSON, no Location | VERIFIED |
| `GET /metrics%2F` | 404 backend JSON, no Location | 404 backend JSON, no Location | VERIFIED |
| `GET /ready%2F` | 404 backend JSON, no Location | 404 backend JSON, no Location | VERIFIED |
| `GET /health%2Fdetailed/` | 404 backend JSON, no Location | 404 backend JSON, no Location | VERIFIED |
| `GET /ready/` | 403 Cloudflare | 403 Cloudflare | VERIFIED |

- Before the restart, encoded paths returned 200 diagnostics and `/ready%2F` returned a 307 redirect to `https://127.0.0.1/ready`. That leak is now blocked: no diagnostic body and no internal redirect.
- Admin CORS preflight from `https://sentinelwatch.us.ci` returned 200 with credentials allowed; untrusted origin preflight returned 400.
- Local loopback checks: `/health` 200; plain `/health%2Fdetailed` and `/metrics%2F` 404; `/api/v1/system/status` without token 401.
- Local `/ready` returned **503** (FAILED for platform readiness): startup, database connectivity, config and disk were healthy, but the memory check was unhealthy at 92–93% host usage (threshold is 90%) and the database readiness check timed out under host load. Thresholds were not changed, so genuine degradation remains visible.

## 5. Cloudflare Free-plan analysis

Cloudflare's custom rules availability table lists regex support as **No** for Free and Pro plans and **Yes** only for Business and Enterprise. The proposed `matches` expression is therefore not compatible with the Free plan and was not applied. Functions such as `lower`, `url_decode(path, "r")`, `eq`, `in` and `wildcard` are available; `url_decode(..., "r")` also catches double encoding.

A Free-plan-compatible expression is documented in
[`../deployment/CLOUDFLARE_FREE_PLAN_PRIVATE_PATHS.md`](../deployment/CLOUDFLARE_FREE_PLAN_PRIVATE_PATHS.md).
Cloudflare configuration was **not changed** because that needs separate approval. Backend defense-in-depth currently blocks the bypass on both API hosts; the edge rule is PENDING approval.

## 6. Deployment evidence and rollback

### Backend

- Controlled restart: old listener PID 18184 stopped; watcher task `SentinelWatch-Backend-Local` started; new listener PID 24716; `GET /health` 200; startup logged `schema_verified` with 27 tables.
- The watcher manifest rejected the new source until its two changed hashes (`health.py`, `main.py`) were updated. The manifest was backed up as `manifest.json.bak-20270101T064626Z`.
- Services `Cloudflared`, `postgresql-x64-18`, and `SentinelWatchAgent` are Running/Automatic. All five existing Git stashes were preserved.
- **Rollback:** stop the backend task/process, restore the previous commit or revert the status/middleware changes in `health.py` and `main.py`, update the manifest hash for the restored files, then start the scheduled task. Previous commit is `1c6c9c3`; full source is preserved in commit `32556a0`.

### Frontend

- GitHub `main` pushed from `1c6c9c3` to `32556a0`.
- Vercel auto-deployed from `main`. Public asset changed from `assets/index-CueUudNn.js` (Last-Modified 26 Dec 2026 04:24:18 GMT) to `assets/index-OY4msz-K.js` (Last-Modified 1 Jan 2027 07:17:48 GMT, cache Age 0).
- **Rollback:** Vercel dashboard → Deployments → promote the previous production deployment (asset `index-CueUudNn.js`), or revert commit `32556a0` on GitHub and push. Do not change DNS.

### Cloudflare tunnel token rotation

- Token file exists at `C:\ProgramData\cloudflared\token` (248 bytes, created/modified 31 Dec 2026 19:41:49); service runs with `--token-file`.
- Rotation history/status cannot be confirmed without Cloudflare account API access: **PENDING**. No credential value was read or exposed.

## 7. Live authenticated API and UI verification (VERIFIED)

A temporary least-privilege analyst account (`temp-verify-177e7a50`) was approved, created in the local organization, used for live checks, then deleted along with its membership and temporary credential file.

| Check | Evidence | Result |
|---|---|---|
| Login | 200; body has `access_token`, `expires_in`, `token_type` only; `Cache-Control: no-store` | VERIFIED |
| Refresh cookie | `HttpOnly; Secure; Path=/api/v1/auth; SameSite=strict; Max-Age=604800`; same-site dashboard/API layout | VERIFIED |
| `/auth/me` | 200 with temporary username | VERIFIED |
| Authenticated `/api/v1/system/status` | 200 `{status: healthy, database: ready, timestamp}`; exact 3 keys; `no-store`; no infrastructure terms | VERIFIED |
| Organizations | 200, one authorized organization | VERIFIED |
| Agents/dashboard | 200, one endpoint with last-seen heartbeat field | VERIFIED |
| Live telemetry | Process list 3 rows; service list 3 rows; alerts 200 | VERIFIED |
| Session refresh | 200, rotated cookie and new access token works | VERIFIED |
| Old refresh replay | 401; replay revokes remaining sessions (second token also 401) | VERIFIED |
| Logout | 200, `no-store`; refresh after logout 401 | VERIFIED |
| Browser dashboard | `https://sentinelwatch.us.ci/` loaded after login; role status `Backend: API healthy · v0.1.0` | VERIFIED |
| Corrected indicator requests | Performance entries: 4 `/health`, 4 `/api/v1/system/status`, **0 `/ready`** | VERIFIED |
| Dashboard data | 1 enrolled/online endpoint; 351 processes; 147 running services; recent telemetry 2–3 minutes old | VERIFIED |
| Agent heartbeats | Log shows `POST /agent/v1/heartbeat` 200 and `POST /agent/v1/telemetry` 200 after restart | VERIFIED |

No existing screenshot or presentation files were found in the repository, so none were modified. Raw live telemetry was not added to public documentation.

## 8. Three-cycle cold-boot validation plan (PENDING approval)

Do NOT restart the laptop until separately approved. For each of 3 cycles:

1. **Before restart:** record `Get-ScheduledTask SentinelWatch-Backend-Local`, service states for `Cloudflared`, `postgresql-x64-18`, `SentinelWatchAgent`, current listener PID, `/health`, `/ready`, latest heartbeat timestamp, agent count, and free memory.
2. **Restart Windows** and wait for boot plus backend startup (allow up to 180 seconds).
3. **After boot:** verify all three services are Running/Automatic; scheduled task is Running with exactly one listener on `127.0.0.1:8001`; local `/health` 200; local `/ready` 200 only when host memory is below 90%.
4. Verify public `/health` 200 on both API hosts; plain private paths 403; encoded/alternate private paths 404 with no Location; unauth status 401.
5. Log in with an authorized account; verify `API healthy`, no `/ready` request, endpoint online, fresh heartbeat/telemetry, and no duplicate endpoint identity.
6. Observe 5 minutes, record results as VERIFIED/FAILED, and stop if any cycle fails. Repeat for cycles 2 and 3.

## 9. Remaining status

| Item | Status |
|---|---|
| API status implementation, tests, build | VERIFIED |
| Backend controlled restart and live public checks | VERIFIED |
| GitHub publication and Vercel auto-deployment | VERIFIED |
| Authenticated API lifecycle, dashboard loading, telemetry, indicator | VERIFIED |
| Local `/ready` platform health | FAILED (genuine host memory pressure 92–93%) |
| Cloudflare Free-plan URL-decoded private-path rule | PENDING separate approval |
| Tunnel token rotation status | PENDING Cloudflare account access |
| Three-cycle cold-boot validation | PENDING separate laptop-restart approval |
| Production readiness / security certification | NOT CLAIMED |
