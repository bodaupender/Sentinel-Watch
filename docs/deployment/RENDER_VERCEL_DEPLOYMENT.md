# SentinelWatch Deployment on Render with a Vercel Frontend

**Date:** 2026-12-24 (updated 2026-12-25)
**Status:** Local code, dependency, migration and readiness changes are verified
locally. The live Render service, Brevo delivery and Vercel project were not
changed or verified from this workspace. Follow the manual steps below in Boda
Upender's accounts.

## 1. Architecture

| Component | Host | Root directory | Runtime |
|---|---|---|---|
| Backend API | Render Web Service (Python) | `backend` | Python 3.12.10 |
| Database | Render PostgreSQL | managed | PostgreSQL 16 |
| Dashboard | Vercel (Vite static build) | `frontend` | Node.js from Vercel settings |

Render terminates HTTPS at its proxy. The backend runs plain HTTP on the port
provided by Render (`$PORT`). The browser calls the Render URL directly, so
CORS and cross-site cookies must be configured as shown below.

## 2. Exact Render settings

| Setting | Value |
|---|---|
| Repository | `https://github.com/bodaupender/Sentinel-Watch` |
| Root Directory | `backend` |
| Runtime | Python |
| Python version | `3.12.10` (also in `backend/.python-version`) |
| Build Command | `pip install -e .` |
| Start Command | `uvicorn sentinelwatch_backend.main:create_app --factory --host 0.0.0.0 --port $PORT` |
| Health Check Path | `/health` (liveness) |
| Region | `oregon` (same region as the database) |
| Instance plan | `free` for a demo (see section 3) |

`backend/pyproject.toml` now declares `aiosqlite` and `asyncpg` as runtime
dependencies. `pip install -e .` installs both database drivers, FastAPI,
Uvicorn, SQLAlchemy and Alembic. No optional extra is required on Render.

## 3. Cost and free-plan limits

`render.yaml` defines only free resources. It is a Blueprint: nothing is
created until Boda Upender applies it or creates the services by hand.

- Render free web service: 0.1 CPU, 512 MB RAM, 750 instance hours per
  workspace each month, and it spins down after 15 minutes without inbound
  traffic. The next request wakes it in about one minute.
- Render free PostgreSQL: one free database per workspace, 1 GB storage, and
  it **expires 30 days after creation**. Upgrade or recreate it before day 30
  for an ongoing demo. A paid database keeps the data.
- Paid alternatives: paid web instances start at about US$7/month; paid
  PostgreSQL starts at about US$6/month plus storage. Persistent disks,
  background workers and cron jobs require paid compute.
- No persistent disk is configured. Local files (`logs/audit.log`) are
  ephemeral and are lost on redeploy or restart.

## 4. Create the Render services

### Option A: apply the Blueprint

1. Commit and push `render.yaml` and the backend changes.
2. In the Render Dashboard, choose **New > Blueprint** and select the
   repository.
3. When prompted for `SW_BACKEND_CORS__ALLOWED_ORIGINS`, enter the exact
   Vercel origin, for example `https://sentinelwatch-demo.vercel.app`.
4. Apply the Blueprint. Render creates `sentinelwatch-db` (free PostgreSQL)
   and `sentinelwatch-backend` (free web service).

### Option B: create the services by hand

1. **New > PostgreSQL**: name `sentinelwatch-db`, database
   `sentinelwatch`, user `sentinelwatch`, region `oregon`, plan `free`.
2. **New > Web Service**: connect the repository and set Root Directory
   `backend`, build command `pip install -e .`, start command
   `uvicorn sentinelwatch_backend.main:create_app --factory --host 0.0.0.0 --port $PORT`,
   health check path `/health`, and Python version `3.12.10` through the
   `PYTHON_VERSION` environment variable or `backend/.python-version`.
3. Add the environment variables from section 6. Set
   `SW_BACKEND_DATABASE__URL` to the **Internal Database URL** of
   `sentinelwatch-db`.

## 5. Python version

The project requires Python 3.12 or newer. CI and local verification use
Python 3.12. Render previously selected Python 3.14.10 by default, which is
not the tested interpreter and can lack binary wheels for
`asyncpg`/`cryptography`. `backend/.python-version` contains `3.12.10`, and
`render.yaml` sets `PYTHON_VERSION=3.12.10`. Render reads either setting for
the service root directory, so the build uses Python 3.12.10.

## 6. Required environment variables (names only)

Never commit real values. Render generates the JWT secret in the Blueprint.

| Variable | Value or description |
|---|---|
| `PYTHON_VERSION` | `3.12.10` |
| `SW_BACKEND_SERVER__DEBUG` | `false` (never `true` on Render) |
| `SW_BACKEND_DATABASE__URL` | Render PostgreSQL connection string (`postgresql://...` is accepted and converted to `postgresql+asyncpg://...`) |
| `SW_BACKEND_AUTH__JWT_SECRET` | Strong random secret, at least 32 characters. Use Render `generateValue` or `openssl rand -hex 32`. |
| `SW_BACKEND_CORS__ALLOWED_ORIGINS` | Exact dashboard origin, for example `https://your-app.vercel.app`. Comma-separated for several origins. Do not add a path or trailing slash. |
| `SW_BACKEND_TLS__TERMINATED_BY_PROXY` | `true` (Render terminates HTTPS; enables Secure cookies and HSTS) |
| `SW_BACKEND_AUTH__REFRESH_COOKIE_SAMESITE` | `none` for a Vercel-to-Render cross-site demo. Use `strict` when the dashboard and API share a site. |
| `SW_BACKEND_AUTH__SELF_REGISTRATION_ENABLED` | `true` only for the online demonstration sign-up page. Default is `false`; keep `false` for a private deployment and create the owner with `create-owner`. |
| `SW_BACKEND_LOGGING__FILE` | Empty string sends logs to stdout, which Render captures. |
| `SW_BACKEND_AUDIT__FILE` | Local audit file path such as `logs/audit.log` (ephemeral on the free plan) |
| `SW_BACKEND_NOTIFICATIONS__ENABLED` | `true` (in-app inbox, preferences and outbox) |
| `SW_BACKEND_NOTIFICATIONS__EMAIL_ENABLED` | `false` until Brevo is configured and tested; `true` only after the sender and key are set |
| `SW_BACKEND_NOTIFICATIONS__PROVIDER` | `brevo` on Render (`mock` is the local default) |
| `SW_BACKEND_NOTIFICATIONS__BREVO_API_KEY` | Restricted transactional email API key (secret; never commit or expose) |
| `SW_BACKEND_NOTIFICATIONS__BREVO_SENDER_EMAIL` | Verified Brevo sender address |
| `SW_BACKEND_NOTIFICATIONS__BREVO_SENDER_NAME` | Sender display name, for example `SentinelWatch` |
| `SW_BACKEND_NOTIFICATIONS__BREVO_REPLY_TO` | Optional reply-to address |
| `SW_BACKEND_NOTIFICATIONS__BREVO_WEBHOOK_SECRET` | Shared secret for the delivery webhook (`X-SentinelWatch-Webhook-Secret` header or `secret` query parameter) |
| `SW_BACKEND_NOTIFICATIONS__FRONTEND_URL` | Public dashboard origin, for example `https://your-app.vercel.app`; used in reset, verification and invitation links |
| `SW_BACKEND_NOTIFICATIONS__ALERT_EMAIL_DELIVERY_ENABLED` | `false` until alert quality and suppression are validated; keep `false` for initial rollout |
| `SW_BACKEND_NOTIFICATIONS__WORKER_ENABLED` | `true` (runs the in-process delivery and scheduled-report loop) |
| `SW_BACKEND_NOTIFICATIONS__WORKER_INTERVAL_SECONDS` | `15` |
| `SW_BACKEND_NOTIFICATIONS__MAX_ATTEMPTS` | `5` |
| `SW_BACKEND_NOTIFICATIONS__DIGEST_ENABLED` | `false` until scheduled delivery is explicitly approved |

Notification worker notes:

- The outbox, preferences, policies and delivery history are PostgreSQL tables.
  They survive a Render restart when `SW_BACKEND_DATABASE__URL` points at
  Render PostgreSQL.
- The web process runs the notification worker in the FastAPI lifespan. A free
  web service sleeps after 15 minutes without inbound traffic, so delivery
  retries and scheduled reports run only while the service is awake. A separate
  always-on worker or Render Cron Job needs paid compute and is not created by
  `render.yaml`.
- `python -m sentinelwatch_backend.notifications.worker --once` drains one
  batch, and without `--once` it runs as a standalone loop.
- Brevo outbound HTTPS uses `https://api.brevo.com/v3/smtp/email`. If IP
  protection is enabled in Brevo, authorize the Render outbound IP addresses
  before enabling email. Do not disable Brevo IP protection to work around a
  block. Render egress IPs can vary; verify them from the Render Shell before
  adding them to Brevo.
- The webhook path is `POST /api/v1/notifications/webhooks/brevo`. Configure it
  in Brevo only after `SW_BACKEND_NOTIFICATIONS__BREVO_WEBHOOK_SECRET` is set.
- Keep automatic SOC alert email delivery disabled until detection quality and
  suppression controls have been validated. Forgot-password, verification,
  invitation and account-security messages can use Brevo once email delivery
  is enabled and tested.

Security controls that stay active: debug mode off, production JWT secret
validation, rate limits, request-body limit, security headers, audit logging,
MFA support and the existing CORS allow-list (`allow_all: false`).

## 7. Database and migrations

- Database URL variable: `SW_BACKEND_DATABASE__URL`.
- Driver: `asyncpg` (runtime dependency). `postgresql://`, `postgres://` and
  `postgresql+asyncpg://` URLs are accepted; the scheme is normalized to
  `postgresql+asyncpg://` in configuration and Alembic.
- Alembic head revision is d63d00000001, after the c2d3e4f5a6b7 PostgreSQL STAGING fix. Review storage holds and the dry run before enabling cleanup.
- Automatic migration: on startup the backend runs
  `python -m alembic upgrade head` from the `backend` directory, then checks
  that every ORM table exists in the live database (SQLite and PostgreSQL).
- Manual migration (Render Shell, from the service root):
  `python -m alembic upgrade head`
  or from a local checkout against a staging URL:
  `backend/.venv/Scripts/python.exe -m alembic upgrade head` inside `backend`
  with `SW_BACKEND_DATABASE__URL` set.
- Existing data is preserved: every migration is additive or in-place, and a
  SQLite migration makes a backup first. PostgreSQL backup is not automatic;
  back up before a manual migration.
- Do not run downgrade `b7e3c1d9a2f4` without a backup; it drops the
  notification tables and alert aggregation columns. Downgrading to
  `f6a7b8c9d012` also drops evidence hashes.

### Readiness behaviour after a migration failure

- A migration failure no longer reports a successful initialization.
  `initialize_database_and_verify()` records `migration_ok: false`, logs
  `database_not_ready`, and `/ready` returns HTTP 503.
- Missing tables are detected with a live schema check for both SQLite and
  PostgreSQL. `/ready` returns 503 with `startup.error` =
  `schema_missing`.
- `/health` stays HTTP 200 (liveness). The process is not restarted in a loop
  during a temporary database outage.
- The application retries failed initialization in a single background task,
  at most once every 10 seconds after the previous attempt. `/ready` does not
  run migrations; it returns HTTP 503 while initialization is pending and 200
  after recovery and bounded live checks pass.
- Startup skips the Alembic subprocess on PostgreSQL only when the live revision
  matches the expected head; it still verifies the schema. The first `/health`
  response and startup and migration durations are logged for rollout diagnosis.
- Readiness is exposed in the response JSON under `startup` and `checks`;
  error details never include passwords or JWT values.

## 8. Health and readiness checks

| Path | Purpose | Expected |
|---|---|---|
| `/health` | Liveness | HTTP 200 when the process runs; used by the Render health check |
| `/ready` | Readiness | HTTP 200 only when migrations, schema, database, configuration, disk and memory checks pass; HTTP 503 with an actionable reason otherwise |
| `/health/detailed` | Diagnostics | Component status including schema and migration revision |

Render's health check path is `/health` so a temporary database outage does
not cause repeated instance restarts. Use `/ready` for monitoring and before
running a demo:

```bash
curl -s https://<your-service>.onrender.com/health
curl -s https://<your-service>.onrender.com/ready
```

## 9. Vercel frontend configuration

The frontend axios client and SSE bridge always add `/api/v1/...` to the base
URL. The exact variable name is **`VITE_API_URL`**.

| Vercel setting | Value |
|---|---|
| Root Directory | `frontend` |
| Framework Preset | Vite |
| Build Command | `npm run build` |
| Output Directory | `dist` |
| Environment variable | `VITE_API_URL=https://api.sentinelwatch.us.ci` |

Rules for `VITE_API_URL`:

- Use the backend **origin only**. Do not add `/api`, `/api/v1` or a trailing
  slash. A legacy `/api` suffix is stripped by the client so old values do not
  create `/api/api/v1/...` routes.
- Vite embeds the value at build time. After changing it, **redeploy** the
  Vercel project; a running deployment keeps the old value.
- If `VITE_API_URL` is empty, requests go to the Vercel origin as relative
  paths (`/api/v1/auth/register`), and Vercel returns 404. This was the cause
  of `register -> HTTP 404` when the variable was missing or wrong.
- Do not put secrets in any `VITE_*` variable; they are visible in the
  browser bundle.
- `frontend/vercel.json` provides SPA rewrites for React Router, static
  security headers and a Content Security Policy. Its `connect-src` allows
  `https://*.onrender.com`; if you use a custom API domain, update that
  policy too.

Routes used by the dashboard:

- Registration: `POST /api/v1/auth/register`
- Login: `POST /api/v1/auth/login`
- Refresh: `POST /api/v1/auth/refresh` (HttpOnly cookie)
- SSE live updates: `GET /api/v1/events/stream`

Registration in production: the backend rejects public sign-up with HTTP 403
unless `SW_BACKEND_AUTH__SELF_REGISTRATION_ENABLED=true`. The Blueprint sets
it to `false`. Configure [email verification](EMAIL_VERIFICATION.md) before enabling it. Keep it `false` for a private deployment
and create the first owner from the Render Shell:

```bash
sentinelwatch-backend create-owner
```

The command prompts for the username, email and password without echoing the
password.

## 10. CORS and HTTPS

- Set `SW_BACKEND_CORS__ALLOWED_ORIGINS` to the exact Vercel origin, for
  example `https://sentinelwatch-demo.vercel.app`. Preview deployment URLs
  differ per deployment; add a specific preview origin only when needed.
- `allow_credentials` is `true`; the allowed headers include `Authorization`,
  `Content-Type`, `X-Request-ID` and `X-Organization-ID` (needed by the
  dashboard tenant header).
- Render provides the HTTPS certificate. Do not upload certificate files to
  a free Render service. Set `SW_BACKEND_TLS__TERMINATED_BY_PROXY=true` so
  cookies are `Secure` and HSTS is emitted.
- Cross-site refresh cookie: the dashboard (`vercel.app`) and API
  (`onrender.com`) are different sites, so the refresh cookie uses
  `SameSite=None; Secure` with `SW_BACKEND_AUTH__REFRESH_COOKIE_SAMESITE=none`.
  Some browsers block third-party cookies (for example Safari by default).
  In that case a page reload can end the session early; sign in again. The
  access token stays in memory only and is never written to local storage.

## 11. Local verification commands

Run from the repository root in Git Bash:

```bash
# 1. Clean environment with only the Render build command
python -m venv /tmp/sw-render-venv
/tmp/sw-render-venv/Scripts/python.exe -m pip install --upgrade pip
/tmp/sw-render-venv/Scripts/python.exe -m pip install -e ./backend

# 2. Import and application factory
/tmp/sw-render-venv/Scripts/python.exe -c "from sentinelwatch_backend.main import create_app; app = create_app(); print(len(app.routes))"

# 3. Migrations and schema against a disposable database
cd backend
SW_BACKEND_DATABASE__URL=sqlite+aiosqlite:///./data/render-check.db \
SW_BACKEND_AUTH__JWT_SECRET=local-check-secret-0123456789abcdef0123456789 \
/tmp/sw-render-venv/Scripts/python.exe -m alembic upgrade head

# 4. Start with the Render command (Git Bash expands $PORT)
SW_BACKEND_DATABASE__URL=sqlite+aiosqlite:///./data/render-check.db \
SW_BACKEND_AUTH__JWT_SECRET=local-check-secret-0123456789abcdef0123456789 \
SW_BACKEND_SERVER__DEBUG=false \
PORT=8010 uvicorn sentinelwatch_backend.main:create_app --factory --host 127.0.0.1 --port $PORT

# 5. Health and readiness (second terminal)
curl -s http://127.0.0.1:8010/health
curl -s http://127.0.0.1:8010/ready
# Run create-owner with the same database configuration, then sign in via the dashboard.
```

For PostgreSQL, replace the URL with a disposable database, for example
`postgresql://sentinelwatch:pw@127.0.0.1:55432/sentinelwatch`. Never point a
test at production data.

## 12. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `ModuleNotFoundError: No module named 'aiosqlite'` or `'asyncpg'` | Old deployment installed before both drivers became runtime dependencies, or an overridden start command | Confirm `backend/pyproject.toml` has both drivers, use build command `pip install -e .`, then redeploy |
| Build uses Python 3.14 | No version pinned | Confirm `backend/.python-version` = `3.12.10` and `PYTHON_VERSION=3.12.10` |
| `migration_failed`, `/ready` returns 503 | Database unreachable, wrong URL, or missing driver | Read `startup.detail` in `/ready` and Render logs; check `SW_BACKEND_DATABASE__URL` and database status; the background task retries automatically |
| `schema_missing` with missing tables | Migrations did not run against the configured database | Run `python -m alembic upgrade head` in Render Shell, then poll `/ready` |
| Startup fails with `Production deployment requires SW_BACKEND_AUTH__JWT_SECRET` | Placeholder secret in production | Set a strong random `SW_BACKEND_AUTH__JWT_SECRET` |
| `/ready` reports `SQLite database in production` | `SW_BACKEND_DATABASE__URL` not set on Render | Set it to the Render PostgreSQL Internal Database URL |
| `/ready` reports `TLS disabled in production` | Proxy TLS not declared | Set `SW_BACKEND_TLS__TERMINATED_BY_PROXY=true` |
| Frontend registration returns 404 | `VITE_API_URL` missing or wrong, so the request went to Vercel | Set `VITE_API_URL=https://api.sentinelwatch.us.ci` (no `/api`) and redeploy Vercel |
| Registration returns 403 `Self-registration is disabled` | Demo opt-in is off | Follow [email setup](EMAIL_VERIFICATION.md) or use `create-owner` |
| Browser CORS error mentioning `X-Organization-ID` | Backend origin or header not allowed | Add the exact Vercel origin to `SW_BACKEND_CORS__ALLOWED_ORIGINS`; use the current code with `X-Organization-ID` in allowed headers |
| Browser CORS error on login/register | Wrong origin, or `https://` missing | Use exact scheme and host with no trailing slash |
| Login succeeds, session drops on refresh | Third-party cookie blocked by browser cross-site policy | Use a browser that allows the cookie, or redeploy under one site (for example proxy `/api` behind the dashboard domain) |
| Deep link returns 404 on refresh | Vercel rewrite missing or wrong Root Directory | Use `frontend/vercel.json` and Root Directory `frontend` |
| First request after idle is slow | Render free service spin-down | Wait about one minute; paid instances stay awake |
| Database stops working after 30 days | Render free PostgreSQL expiry | Upgrade the database before day 30 or recreate and migrate |
| Services page shows zero current services | Backend revision without OR snapshot predicates, or stale snapshot window | Deploy the release with OR-combined snapshot filters and 15-second tolerance; confirm `/ready` migration and service collector heartbeat |
| Investigations page always says 500 | Old dashboard counted a 500-alert page globally | Deploy the matching frontend and backend with `/api/v1/investigations` and `/api/v1/investigations/stats` |
| Telemetry batches time out or queue grows | Old per-record insert path | Deploy the batch-insert backend; check `telemetry_ingest_timing` logs. Local measured 500-record ingest: 1.32 s (was 6.35 s) |

## 13. Security requirements

- Keep `SW_BACKEND_SERVER__DEBUG=false` and `SW_BACKEND_CORS__ALLOW_ALLOW_ALL`
  unset/false. Never enable wildcard CORS with credentials.
- Keep the JWT secret only in Render environment variables. Rotate it after
  any exposure. Existing tokens become invalid.
- Keep database credentials only in Render's database connection variable.
- Public self-registration is an explicit demo choice. Each new account gets
  its own organization; registration is rate limited. For a private
  deployment keep it off and use `create-owner`.
- Audit log entries are written to a local file that is hash-chained but
  ephemeral on Render free. Ship them to durable storage for real use.
- The dashboard bundle contains no secrets. Only `VITE_API_URL` and optional
  non-secret app labels belong in Vercel.
- Review `docs/deployment/FINAL_DEPLOYMENT_CHECKLIST.md` before wider use.

## 14. Known deployment limitations

- Render free web services sleep after idle time and free PostgreSQL expires
  after 30 days. This is suitable for a demonstration, not production.
- The audit file and any local logs are lost on redeploy/restart without a
  persistent disk.
- Cross-site refresh cookies depend on browser third-party cookie policy.
- The AI Investigation workspace needs a local Ollama server. It is not
  available on Render unless a reachable Ollama endpoint and `SW_BACKEND_AI__*`
  settings are provided; the rest of the dashboard works without it.
- Rate limits are per process. A free Render service runs one process.
- There is no TrustedHost middleware; origin control relies on Render routing
  and CORS. Tenant isolation is application-level, not PostgreSQL RLS.
- End-to-end agent mTLS and the Windows agent deployment are separate from
  this web deployment.
- Public checks on 26 December 2026 returned HTTP 200 from `https://sentinelwatch.us.ci/` (Vercel) and `https://api.sentinelwatch.us.ci/ready` (Render, migration `b7e3c1d9a2f4`, 27 tables). These checks do not identify the deployed Git revision and do not prove authenticated dashboard or endpoint telemetry behavior; redeploy and verify with an approved release commit.
- Live Brevo delivery, Brevo IP authorization and webhook delivery were not
  verified from this workspace because no Brevo credentials exist in the local
  environment. Local tests use the mock provider and an HTTP mock for the Brevo
  adapter; they do not prove delivery to a real inbox.
- Render free PostgreSQL expires 30 days after creation. Losing or replacing it
  also loses the durable notification outbox and delivery history.

## Existing custom domains

Use https://sentinelwatch.us.ci as the exact allowed dashboard origin and notification frontend URL. The Vercel project root is frontend. Set VITE_API_URL to https://api.sentinelwatch.us.ci without a path. The static Vercel CSP allows that API origin. For another deployment, update connect-src to match the trusted API origin or serve the API through a same-origin reverse proxy. Do not create a second database by applying the sample Blueprint to an existing service. Keep email and automatic SOC alert delivery disabled during acceptance.
