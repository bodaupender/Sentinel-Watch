"""Deployment readiness and Render/PostgreSQL compatibility regression tests."""

import asyncio
import time
import tomllib
from pathlib import Path

import pytest
from fastapi import Response
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from sentinelwatch_backend import db_init
from sentinelwatch_backend.api.v1 import auth as auth_module
from sentinelwatch_backend.config import (
    BackendConfig,
    normalize_database_url,
    set_config,
)
from sentinelwatch_backend.database import close_database
from sentinelwatch_backend.health import HealthChecker, HealthStatus
from sentinelwatch_backend.main import create_app

BACKEND_ROOT = Path(__file__).resolve().parents[1]
STRONG_SECRET = "deployment-test-secret-0123456789abcdef0123456789"
VERCEL_ORIGIN = "https://sentinelwatch-demo.vercel.app"


# ---------------------------------------------------------------------------
# Dependency and Python version audit
# ---------------------------------------------------------------------------


def test_runtime_dependencies_include_both_database_drivers():
    """`pip install -e .` (Render build) must install SQLite and PostgreSQL drivers."""
    data = tomllib.loads((BACKEND_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    runtime = [item.lower() for item in data["project"]["dependencies"]]
    joined = "\n".join(runtime)

    for package in (
        "aiosqlite",
        "asyncpg",
        "sqlalchemy",
        "alembic",
        "uvicorn",
        "fastapi",
        "pydantic",
        "pydantic-settings",
        "httpx",
    ):
        assert package in joined, f"{package} is missing from runtime dependencies"


def test_python_version_is_pinned_for_render():
    version = (BACKEND_ROOT / ".python-version").read_text(encoding="utf-8").strip()
    assert version.startswith("3.12"), version
    assert version.count(".") == 2


# ---------------------------------------------------------------------------
# Database URL handling
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            "postgresql://sentinelwatch:pw@dpg-host:5432/sentinelwatch",
            "postgresql+asyncpg://sentinelwatch:pw@dpg-host:5432/sentinelwatch",
        ),
        (
            "postgres://sentinelwatch:pw@dpg-host:5432/sentinelwatch",
            "postgresql+asyncpg://sentinelwatch:pw@dpg-host:5432/sentinelwatch",
        ),
        (
            "postgresql+asyncpg://sentinelwatch:pw@dpg-host:5432/sentinelwatch",
            "postgresql+asyncpg://sentinelwatch:pw@dpg-host:5432/sentinelwatch",
        ),
        (
            "postgresql+psycopg://user:pw@host/db",
            "postgresql+psycopg://user:pw@host/db",
        ),
        (
            "sqlite:///./data/local.db",
            "sqlite+aiosqlite:///./data/local.db",
        ),
        (
            "sqlite+aiosqlite:///./data/local.db",
            "sqlite+aiosqlite:///./data/local.db",
        ),
    ],
)
def test_database_url_selects_async_driver(raw: str, expected: str):
    assert normalize_database_url(raw) == expected


def test_config_normalizes_render_database_url_and_accepts_proxy_tls():
    config = BackendConfig(
        server={"debug": False},
        tls={"terminated_by_proxy": True},
        auth={"jwt_secret": STRONG_SECRET},
        database={"url": "postgresql://user:pw@dpg-host:5432/sentinelwatch"},
    )

    assert config.database.url.startswith("postgresql+asyncpg://")
    status = HealthChecker(config).check_config()
    assert status.healthy is True, status.details


def test_tls_missing_in_production_is_still_reported():
    config = BackendConfig(
        server={"debug": False},
        auth={"jwt_secret": STRONG_SECRET},
        database={"url": "postgresql+asyncpg://user:pw@dpg-host:5432/db"},
    )

    status = HealthChecker(config).check_config()
    assert status.healthy is False
    assert any("TLS disabled" in issue for issue in status.details["issues"])


def test_refresh_cookie_samesite_validation():
    config = BackendConfig(auth={"refresh_cookie_samesite": "None"})
    assert config.auth.refresh_cookie_samesite == "none"

    with pytest.raises(ValueError, match="refresh_cookie_samesite"):
        BackendConfig(auth={"refresh_cookie_samesite": "sometimes"})


def test_refresh_cookie_can_be_configured_for_cross_site_demo():
    config = BackendConfig(
        server={"debug": False},
        tls={"terminated_by_proxy": True},
        auth={"jwt_secret": STRONG_SECRET, "refresh_cookie_samesite": "none"},
        database={"url": "postgresql+asyncpg://user:pw@dpg-host:5432/db"},
    )
    response = Response()
    auth_module._set_refresh_cookie(response, "token-value", config)
    cookie = response.headers["set-cookie"].lower()

    assert "samesite=none" in cookie
    assert "secure" in cookie
    assert "httponly" in cookie


# ---------------------------------------------------------------------------
# CORS for the hosted dashboard
# ---------------------------------------------------------------------------


def test_default_cors_allows_organization_header():
    config = BackendConfig()
    assert "X-Organization-ID" in config.cors.allowed_headers_list


async def test_cors_preflight_allows_vercel_origin_and_org_header():
    config = BackendConfig(
        database={"url": "sqlite+aiosqlite:///:memory:"},
        server={"debug": True},
        auth={"jwt_secret": STRONG_SECRET},
        cors={"allowed_origins": VERCEL_ORIGIN},
        rate_limiting={"enabled": False},
    )
    app = create_app(config)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.options(
            "/api/v1/auth/register",
            headers={
                "Origin": VERCEL_ORIGIN,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type,authorization,x-organization-id",
            },
        )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == VERCEL_ORIGIN
    assert "x-organization-id" in response.headers["access-control-allow-headers"].lower()
    assert response.headers["access-control-allow-credentials"] == "true"


async def test_cors_preflight_rejects_unknown_origin():
    config = BackendConfig(
        database={"url": "sqlite+aiosqlite:///:memory:"},
        server={"debug": True},
        auth={"jwt_secret": STRONG_SECRET},
        cors={"allowed_origins": VERCEL_ORIGIN},
        rate_limiting={"enabled": False},
    )
    app = create_app(config)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.options(
            "/api/v1/auth/register",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "POST",
            },
        )

    assert response.status_code == 400
    assert "access-control-allow-origin" not in response.headers


# ---------------------------------------------------------------------------
# Migration failure diagnostics
# ---------------------------------------------------------------------------


def test_expected_migration_head_is_the_verified_revision():
    assert db_init.expected_migration_head() == "e65000000001"


def test_missing_driver_failure_is_actionable_and_secret_free():
    detail = db_init._classify_migration_failure(
        "ModuleNotFoundError: No module named 'aiosqlite'"
    )
    assert "aiosqlite" in detail
    assert "pip install -e ." in detail


def test_connection_failure_message_does_not_echo_credentials():
    detail = db_init._classify_migration_failure(
        "connection to server at postgresql://user:supersecret@host/db refused"
    )
    assert "not reachable" in detail
    assert "supersecret" not in detail


async def test_subprocess_migration_reports_missing_driver(monkeypatch):
    _mock_migration(monkeypatch, 1, "ModuleNotFoundError: No module named 'aiosqlite'")

    ok = await db_init._run_migrations_via_subprocess("sqlite+aiosqlite:///:memory:")

    assert ok is False
    assert "aiosqlite" in (db_init._last_migration_error or "")
    assert "pip install -e ." in (db_init._last_migration_error or "")


# ---------------------------------------------------------------------------
# Startup state and readiness behaviour
# ---------------------------------------------------------------------------


async def test_initialize_records_missing_driver_without_raising(monkeypatch):
    async def fail():
        raise ModuleNotFoundError("No module named 'asyncpg'", name="asyncpg")

    monkeypatch.setattr(db_init, "initialize_database_safe", fail)

    state = await db_init.initialize_database_and_verify()

    assert state["attempted"] is True
    assert state["ready"] is False
    assert state["migration_ok"] is False
    assert state["error"] == "migration_failed"
    assert "asyncpg" in state["detail"]
    assert "pip install -e ." in state["detail"]


async def test_initialize_records_connection_failure(monkeypatch):
    async def fail():
        raise OSError("connection refused")

    monkeypatch.setattr(db_init, "initialize_database_safe", fail)

    state = await db_init.initialize_database_and_verify()

    assert state["ready"] is False
    assert state["error"] == "migration_failed"
    assert "not reachable" in state["detail"]


async def test_initialize_records_migration_failure_detail(monkeypatch):
    async def failed():
        db_init._last_migration_error = db_init._classify_migration_failure(
            "ModuleNotFoundError: No module named 'aiosqlite'"
        )
        return False

    monkeypatch.setattr(db_init, "initialize_database_safe", failed)

    state = await db_init.initialize_database_and_verify()

    assert state["ready"] is False
    assert state["error"] == "migration_failed"
    assert "aiosqlite" in state["detail"]


def _mock_migration(monkeypatch, returncode: int, stderr: str = ""):
    class Process:
        async def communicate(self):
            return b"", stderr.encode()

    process = Process()
    process.returncode = returncode

    async def create(*args, **kwargs):
        assert args[1:] == ("-m", "alembic", "upgrade", "head")
        assert "SW_ALEMBIC_DB_URL" in kwargs["env"]
        return process

    monkeypatch.setattr(db_init.asyncio, "create_subprocess_exec", create)


async def test_successful_migration_clears_previous_migration_error(monkeypatch):
    _mock_migration(monkeypatch, 1, "connection refused")
    ok = await db_init._run_migrations_via_subprocess("sqlite+aiosqlite:///:memory:")
    assert ok is False
    assert db_init._last_migration_error is not None

    _mock_migration(monkeypatch, 0)
    ok = await db_init._run_migrations_via_subprocess("sqlite+aiosqlite:///:memory:")
    assert ok is True
    assert db_init._last_migration_error is None


async def test_migration_timeout_terminates_child(monkeypatch):
    class SlowProcess:
        returncode = None
        killed = False

        def kill(self):
            self.killed = True
            self.returncode = -9

        async def communicate(self):
            if not self.killed:
                await asyncio.sleep(10)
            return b"", b""

    process = SlowProcess()

    async def create(*args, **kwargs):
        return process

    monkeypatch.setattr(db_init.asyncio, "create_subprocess_exec", create)
    monkeypatch.setattr(db_init, "_MIGRATION_TIMEOUT_SECONDS", 0.02)
    assert not await db_init._run_migrations_via_subprocess("sqlite+aiosqlite:///:memory:")
    assert process.killed
    assert "timed out" in db_init._last_migration_error


async def test_migration_cancellation_terminates_child(monkeypatch):
    entered = asyncio.Event()

    class SlowProcess:
        returncode = None
        killed = False

        def kill(self):
            self.killed = True
            self.returncode = -9

        async def communicate(self):
            entered.set()
            if not self.killed:
                await asyncio.sleep(10)
            return b"", b""

    process = SlowProcess()

    async def create(*args, **kwargs):
        return process

    monkeypatch.setattr(db_init.asyncio, "create_subprocess_exec", create)
    task = asyncio.create_task(db_init._run_migrations_via_subprocess("sqlite+aiosqlite:///:memory:"))
    await asyncio.wait_for(entered.wait(), timeout=1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert process.killed


def test_alembic_config_handles_percent_encoded_password(monkeypatch):
    monkeypatch.setenv("SW_BACKEND_ENVIRONMENT", "production")  # config construction only
    url = "postgresql+asyncpg://user:test%40password@localhost/test"
    config = db_init._build_alembic_cfg(url)
    assert config.get_main_option("sqlalchemy.url") == url
    assert config.attributes["sqlalchemy_url"] == url


async def test_postgres_at_current_revision_skips_subprocess(monkeypatch):
    config = BackendConfig(database={"url": "postgresql://user:pw@localhost/test"})
    set_config(config)

    async def current(url):
        assert url == config.database.url
        return False

    async def unexpected(url):
        pytest.fail("A current PostgreSQL revision must not start Alembic again")

    monkeypatch.setenv("SW_BACKEND_ENVIRONMENT", "production")  # both PostgreSQL operations stubbed
    monkeypatch.setattr(db_init, "_postgres_migrations_pending", current)
    monkeypatch.setattr(db_init, "_run_migrations_via_subprocess", unexpected)
    assert await db_init.initialize_database_safe() is True


@pytest.mark.parametrize("revisions,expected", [(["head"], False), (["old"], True), ([], True), (["head", "other"], True)])
async def test_postgres_revision_check_only_accepts_one_exact_head(monkeypatch, revisions, expected):
    from sqlalchemy.ext import asyncio as sqlalchemy_async

    class Result:
        def scalars(self):
            return self

        def all(self):
            return revisions

    class Engine:
        disposed = False

        def connect(self):
            return self

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            pass

        async def execute(self, query):
            return Result()

        async def dispose(self):
            self.disposed = True

    monkeypatch.setattr(db_init, "expected_migration_head", lambda: "head")
    engine = Engine()
    monkeypatch.setenv("SW_BACKEND_ENVIRONMENT", "production")  # stubbed SQLAlchemy engine
    monkeypatch.setattr(sqlalchemy_async, "create_async_engine", lambda *args, **kwargs: engine)
    assert await db_init._postgres_migrations_pending("postgresql+asyncpg://user@localhost/test") is expected
    assert engine.disposed


def test_reset_startup_state_clears_migration_error_and_recovery_marker():
    db_init._startup_state = {
        **db_init._default_startup_state(),
        "attempted": True,
        "error": "migration_failed",
        "missing_tables": ["alerts"],
    }
    db_init._last_migration_error = "stale failure"
    db_init._last_recovery_attempt = 123.0

    db_init.reset_startup_state()

    assert db_init.get_startup_state() == db_init._default_startup_state()
    assert db_init._last_migration_error is None
    assert db_init._last_recovery_attempt == 0.0
    assert not hasattr(db_init, "last_migration_error")


def test_get_startup_state_returns_isolated_copy():
    db_init._startup_state = {
        **db_init._default_startup_state(),
        "missing_tables": ["alerts"],
    }

    snapshot = db_init.get_startup_state()
    snapshot["missing_tables"].append("users")
    snapshot["ready"] = True

    state = db_init.get_startup_state()
    assert state["missing_tables"] == ["alerts"]
    assert state["ready"] is False


async def test_initialize_clears_stale_migration_error_on_recovery(monkeypatch, test_config):
    async def migrated():
        return True

    async def schema_ok():
        return {
            "schema_ok": True,
            "tables_found": 20,
            "missing_tables": [],
            "extra_tables": [],
        }

    db_init._last_migration_error = "stale failure"
    monkeypatch.setattr(db_init, "initialize_database_safe", migrated)
    monkeypatch.setattr(db_init, "verify_database_schema", schema_ok)

    state = await db_init.initialize_database_and_verify()

    assert state["ready"] is True
    assert state["error"] is None
    assert state["detail"] is None
    assert db_init._last_migration_error is None


async def test_already_current_database_clears_stale_migration_error(monkeypatch):
    set_config(BackendConfig(database={"url":"sqlite+aiosqlite:///:memory:"}))
    async def exists():
        return True

    monkeypatch.setattr(db_init, "check_database_exists", exists)
    monkeypatch.setattr(db_init, "migrations_pending", lambda _url: False)
    db_init._last_migration_error = "stale failure"

    assert await db_init.initialize_database_safe() is True
    assert db_init._last_migration_error is None


async def test_concurrent_readiness_runs_one_recovery_migration(monkeypatch):
    db_init.reset_startup_state()
    db_init._startup_state = {
        **db_init._default_startup_state(),
        "attempted": True,
        "error": "migration_failed",
    }
    calls = {"count": 0}

    async def recover():
        calls["count"] += 1
        await asyncio.sleep(0)
        db_init._startup_state = {
            **db_init._default_startup_state(),
            "attempted": True,
            "ready": True,
        }
        return db_init.get_startup_state()

    monkeypatch.setattr(db_init, "initialize_database_and_verify", recover)
    db_init._last_recovery_attempt = time.monotonic() - (
        db_init._RECOVERY_INTERVAL_SECONDS + 1.0
    )

    results = await asyncio.gather(
        db_init.ensure_database_ready(),
        db_init.ensure_database_ready(),
    )

    assert calls["count"] == 1
    assert any(result["ready"] for result in results)


async def test_missing_tables_make_readiness_false(monkeypatch, test_config):
    async def migrated():
        return True

    async def schema_missing():
        return {
            "schema_ok": False,
            "tables_found": 2,
            "missing_tables": ["alerts", "users"],
            "extra_tables": [],
        }

    monkeypatch.setattr(db_init, "initialize_database_safe", migrated)
    monkeypatch.setattr(db_init, "verify_database_schema", schema_missing)

    state = await db_init.initialize_database_and_verify()

    assert state["ready"] is False
    assert state["migration_ok"] is True
    assert state["schema_ok"] is False
    assert state["error"] == "schema_missing"
    assert "2 expected" in state["detail"]


@pytest.fixture
async def migrated_sqlite_config(tmp_path):
    db_path = tmp_path / "deployment.db"
    config = BackendConfig(
        database={"url": f"sqlite+aiosqlite:///{db_path.as_posix()}"},
        server={"debug": True},
        auth={"jwt_secret": STRONG_SECRET, "self_registration_enabled": True},
        tls={"terminated_by_proxy": True},
        cors={"allowed_origins": VERCEL_ORIGIN},
        rate_limiting={"enabled": False},
        retention={"enabled": False},
        agent_monitoring={"liveness_check_enabled": False},
    )
    set_config(config)
    await close_database()
    db_init.reset_startup_state()
    state = await db_init.initialize_database_and_verify()
    assert state["ready"] is True, state
    yield config
    await close_database()
    db_init.reset_startup_state()


@pytest.fixture
def stable_host_checks(monkeypatch):
    """Keep host disk and memory from deciding readiness test outcomes."""

    monkeypatch.setattr(
        HealthChecker,
        "check_disk_space",
        lambda self: HealthStatus(healthy=True, component="disk", details={"status": "ok"}),
    )
    monkeypatch.setattr(
        HealthChecker,
        "check_memory",
        lambda self: HealthStatus(healthy=True, component="memory", details={"status": "ok"}),
    )


async def test_sqlite_startup_reaches_ready(migrated_sqlite_config):
    state = db_init.get_startup_state()

    assert state["ready"] is True
    assert state["migration_ok"] is True
    assert state["schema_ok"] is True
    assert state["missing_tables"] == []

    schema = await db_init.verify_database_schema()
    assert schema["schema_ok"] is True
    assert schema["tables_found"] >= 19


async def test_ready_endpoint_returns_ready_after_successful_initialization(
    migrated_sqlite_config, stable_host_checks
):
    app = create_app(migrated_sqlite_config)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/ready")

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "ready"
    assert body["startup"]["migration_ok"] is True
    components = {check["component"]: check for check in body["checks"]}
    assert components["schema"]["healthy"] is True
    assert components["migrations"]["healthy"] is True
    assert components["migrations"]["details"]["version"] == "e65000000001"


async def test_ready_endpoint_returns_503_when_migrations_failed(
    migrated_sqlite_config, stable_host_checks, monkeypatch
):
    async def fail():
        raise ModuleNotFoundError("No module named 'asyncpg'", name="asyncpg")

    monkeypatch.setattr(db_init, "initialize_database_safe", fail)
    db_init.reset_startup_state()
    state = await db_init.initialize_database_and_verify()
    assert state["ready"] is False

    app = create_app(migrated_sqlite_config)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/ready")

    assert response.status_code == 503
    detail = response.json()["detail"]
    assert detail["status"] == "not_ready"
    assert detail["startup"]["error"] == "migration_failed"
    assert "asyncpg" in detail["startup"]["detail"]
    assert "pip install -e ." in detail["startup"]["detail"]


async def test_ready_endpoint_returns_503_when_tables_are_missing(
    migrated_sqlite_config, stable_host_checks, monkeypatch
):
    real_verify = db_init.verify_database_schema

    async def schema_missing():
        result = await real_verify()
        result["schema_ok"] = False
        result["missing_tables"] = ["alerts", "users"]
        return result

    monkeypatch.setattr(db_init, "verify_database_schema", schema_missing)
    db_init.reset_startup_state()
    state = await db_init.initialize_database_and_verify()
    assert state["ready"] is False

    app = create_app(migrated_sqlite_config)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/ready")

    assert response.status_code == 503
    detail = response.json()["detail"]
    assert detail["startup"]["error"] == "schema_missing"
    assert detail["startup"]["missing_tables"] == 2


async def test_ready_endpoint_recovers_when_database_returns(
    migrated_sqlite_config, stable_host_checks, monkeypatch
):
    real_initialize = db_init.initialize_database_safe
    calls = {"count": 0}

    async def flaky_initialize():
        calls["count"] += 1
        if calls["count"] == 1:
            return False
        return await real_initialize()

    monkeypatch.setattr(db_init, "initialize_database_safe", flaky_initialize)
    db_init.reset_startup_state()
    first = await db_init.initialize_database_and_verify()
    assert first["ready"] is False
    assert calls["count"] == 1

    # A probe reports the recorded state, without triggering migrations.
    app = create_app(migrated_sqlite_config)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/ready")
        assert response.status_code == 503
        assert calls["count"] == 1
        # The application's recovery worker owns retries.
        monkeypatch.setattr(db_init, "_RECOVERY_INTERVAL_SECONDS", 0.01)
        await asyncio.wait_for(db_init.recover_database_in_background(), timeout=2)
        response = await client.get("/ready")

    assert response.status_code == 200, response.text
    assert calls["count"] == 2
    assert response.json()["status"] == "ready"


async def test_liveness_stays_healthy_when_database_is_not_ready(
    migrated_sqlite_config, monkeypatch
):
    async def fail():
        return False

    monkeypatch.setattr(db_init, "initialize_database_safe", fail)
    db_init.reset_startup_state()
    await db_init.initialize_database_and_verify()

    app = create_app(migrated_sqlite_config)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
    assert db_init.get_startup_state()["ready"] is False


async def test_readiness_timeout_does_not_block_liveness(migrated_sqlite_config, monkeypatch):
    from sentinelwatch_backend import health

    entered = asyncio.Event()

    async def slow(self, db):
        entered.set()
        await asyncio.sleep(10)

    monkeypatch.setattr(HealthChecker, "check_database", slow)
    monkeypatch.setattr(health, "_READINESS_TIMEOUT_SECONDS", 0.05)
    app = create_app(migrated_sqlite_config)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        readiness = asyncio.create_task(client.get("/ready"))
        await asyncio.wait_for(entered.wait(), timeout=1)
        assert (await asyncio.wait_for(client.get("/health"), timeout=0.5)).status_code == 200
        response = await asyncio.wait_for(readiness, timeout=1)
    assert response.status_code == 503


async def test_schema_check_reports_missing_tables(tmp_path, test_config):
    db_path = tmp_path / "empty.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}")
    async with engine.begin() as conn:
        await conn.execute(text("CREATE TABLE placeholder (id INTEGER PRIMARY KEY)"))
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        async with factory() as session:
            status = await HealthChecker().check_schema(session)
    finally:
        await engine.dispose()

    assert status.healthy is False
    assert status.details["status"] == "tables_missing"
    assert "alerts" in status.details["missing_tables"]


# ---------------------------------------------------------------------------
# Vercel frontend registration/login flow
# ---------------------------------------------------------------------------


def _production_copy(config: BackendConfig, **auth_overrides) -> BackendConfig:
    production = config.model_copy(deep=True)
    production.server.debug = False
    production.tls.terminated_by_proxy = True
    for key, value in auth_overrides.items():
        setattr(production.auth, key, value)
    set_config(production)
    return production


async def test_registration_requires_explicit_opt_in_outside_debug(
    migrated_sqlite_config,
):
    production = _production_copy(migrated_sqlite_config, self_registration_enabled=False)
    app = create_app(production)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/api/v1/auth/register",
            json={
                "username": "blocked-user",
                "email": "blocked.user@example.com",
                "password": "Demo-Password-12345",
            },
        )

    assert response.status_code == 403
    assert "Self-registration is disabled" in response.json()["detail"]


@pytest.mark.usefixtures("simulated_signup_delivery")
async def test_registration_and_login_work_with_demo_opt_in(migrated_sqlite_config, monkeypatch):
    from sentinelwatch_backend.security import mailbox
    delivered = []
    async def send(email, code, scope):
        delivered.append(code)
    monkeypatch.setattr(mailbox, "deliver", send)
    production = _production_copy(
        migrated_sqlite_config,
        self_registration_enabled=True,
        refresh_cookie_samesite="none",
    )
    app = create_app(production)
    payload = {
        "username": "demo-analyst",
        "email": "demo.analyst@example.com",
        "full_name": "Demo Analyst",
        "password": "Demo-Password-12345",
    }

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        path = "/api/v1/auth/register"
        assert (await client.post(path, json=payload)).status_code == 400
        sent = await client.post(path + "/code", json={"email": payload["email"]})
        assert sent.status_code == 202 and delivered[0] not in sent.text
        assert (await client.post(path + "/code", json={"email": payload["email"]})).status_code == 429
        payload["verification_code"] = delivered[0]
        assert (await client.post(path, json={**payload,"email":"different@example.com"})).status_code == 400
        registered = await client.post(path, json=payload)
        assert (await client.post(path, json=payload)).status_code == 400
        assert registered.status_code == 201, registered.text
        assert registered.json()["username"] == "demo-analyst"

        logged_in = await client.post(
            "/api/v1/auth/login",
            data={"username": payload["username"], "password": payload["password"]},
        )
        assert logged_in.status_code == 200, logged_in.text
        token = logged_in.json()["access_token"]

        me = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}", "Origin": VERCEL_ORIGIN},
        )

    assert me.status_code == 200
    assert me.json()["username"] == "demo-analyst"
    assert me.headers["access-control-allow-origin"] == VERCEL_ORIGIN
    cookie = logged_in.headers.get("set-cookie", "").lower()
    assert "samesite=none" in cookie
    assert "secure" in cookie


async def test_invalid_migration_state_detail_has_no_credentials(monkeypatch):
    secret = "ultra-secret-database-password"

    async def fail():
        raise RuntimeError(
            f"could not connect: postgresql://sentinelwatch:{secret}@dpg-host:5432/db"
        )

    monkeypatch.setattr(db_init, "initialize_database_safe", fail)
    state = await db_init.initialize_database_and_verify()

    assert state["ready"] is False
    assert secret not in str(state)
