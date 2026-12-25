# SentinelWatch Backend

The SentinelWatch backend is a FastAPI service that ingests telemetry submitted by
Windows endpoint agents, runs the detection engine, and serves the SOC dashboard API,
alert lifecycle, and investigation workflows.

This package is part of the [SentinelWatch](https://github.com/bodaupender/SentinelWatch)
open-source project.

## Requirements

- Python 3.12 (3.12.10 is pinned in `.python-version` for Render; CI uses 3.12)
- FastAPI / Uvicorn / SQLAlchemy / Alembic
- SQLite (default, for local development) or PostgreSQL (production)
- Runtime drivers `aiosqlite` and `asyncpg` are installed by `pip install -e .`

## Installation

```bash
cd backend
python -m pip install -e .
# Development and tests:
python -m pip install -e '.[dev]'
```

Optional extras (kept for existing commands; the drivers are already runtime
requirements):

- `dev` — pytest, ruff, mypy, bandit, pre-commit
- `sqlite` — aiosqlite driver for local SQLite usage
- `postgres` — asyncpg driver for PostgreSQL

## Configuration

Copy the example configuration and override with environment variables
(all use the `SW_BACKEND_` prefix with `__` nesting):

```bash
cp config/backend.yaml.example config/backend.yaml
```

Key variables:

- `SW_BACKEND_SERVER__HOST` / `SW_BACKEND_SERVER__PORT` / `SW_BACKEND_SERVER__DEBUG` /
  `SW_BACKEND_SERVER__WORKERS`
- `SW_BACKEND_DATABASE__URL`
- `SW_BACKEND_AUTH__JWT_SECRET` (required in production; placeholder is rejected when
  debug is off)
- `SW_BACKEND_CORS__ALLOWED_ORIGINS` (exact origins, comma-separated)
- `SW_BACKEND_TLS__TERMINATED_BY_PROXY` (true behind a TLS-terminating proxy such as Render)
- `SW_BACKEND_AUTH__REFRESH_COOKIE_SAMESITE` (`strict` by default, `none` for a cross-site dashboard)
- `SW_BACKEND_AUTH__SELF_REGISTRATION_ENABLED` (default `false`; requires [email setup](../docs/deployment/EMAIL_VERIFICATION.md) for public sign-up)
- `SW_BACKEND_AI__PROVIDER` / `SW_BACKEND_AI__OLLAMA_URL` / `SW_BACKEND_AI__MODEL`

`SW_BACKEND_SERVER__DEBUG=true` is for local development only; staging and production
must use `false`. PostgreSQL URLs in the form `postgresql://...` are accepted and
normalized to `postgresql+asyncpg://...`.

## Render deployment

See [docs/deployment/RENDER_VERCEL_DEPLOYMENT.md](../docs/deployment/RENDER_VERCEL_DEPLOYMENT.md)
and the root `render.yaml`. Root directory `backend`, build command
`pip install -e .`, start command
`uvicorn sentinelwatch_backend.main:create_app --factory --host 0.0.0.0 --port $PORT`.
`/health` is liveness and `/ready` is readiness (HTTP 503 until migrations and
the schema are usable).

## Database migrations

Run from the `backend` directory against `SW_BACKEND_DATABASE__URL` (or the
configured database). Startup also runs `alembic upgrade head` and verifies the
schema before `/ready` reports HTTP 200. The verified head is `b7e3c1d9a2f4`.

```bash
python -m alembic upgrade head
```

## Running

```bash
python -m uvicorn sentinelwatch_backend.main:create_app --factory --host 127.0.0.1 --port 8001
```

For a Render-style run, bind to the assigned port:

```bash
uvicorn sentinelwatch_backend.main:create_app --factory --host 0.0.0.0 --port $PORT
```

The API root is mounted under `/api`. Agent routes are mounted under `/agent/v1`.
`/health` is the liveness probe and `/ready` is the readiness probe.
Interactive OpenAPI docs are available only when the server runs in debug mode.

## Testing

```bash
python -m pytest tests/ -v --tb=short
```

## API documentation

Interactive OpenAPI docs are served at `/docs` (and the raw schema at `/openapi.json`).
