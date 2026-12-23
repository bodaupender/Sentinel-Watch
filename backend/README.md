# SentinelWatch Backend

The SentinelWatch backend is a FastAPI service that ingests telemetry submitted by
Windows endpoint agents, runs the detection engine, and serves the SOC dashboard API,
alert lifecycle, and investigation workflows.

This package is part of the [SentinelWatch](https://github.com/bodaupender/SentinelWatch)
open-source project.

## Requirements

- Python 3.12 or newer
- FastAPI / Uvicorn / SQLAlchemy / Alembic
- SQLite (default, for local development) or PostgreSQL (production)

## Installation

```bash
cd backend
python -m pip install -e '.[dev,sqlite]'
```

Optional extras:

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
- `SW_BACKEND_CORS__ALLOWED_ORIGINS`
- `SW_BACKEND_AI__PROVIDER` / `SW_BACKEND_AI__OLLAMA_URL` / `SW_BACKEND_AI__MODEL`

`SW_BACKEND_SERVER__DEBUG=true` is for local development only; staging and production
must use `false`.

## Database migrations

```bash
python -m alembic upgrade head
```

## Running

```bash
python -m uvicorn sentinelwatch_backend.main:create_app --factory --host 127.0.0.1 --port 8001
```

The API root is mounted under `/api`. Agent routes are mounted under `/agent/v1`.
Interactive OpenAPI docs are available only when the server runs in debug mode.

## Testing

```bash
python -m pytest tests/ -v --tb=short
```

## API documentation

Interactive OpenAPI docs are served at `/docs` (and the raw schema at `/openapi.json`).
