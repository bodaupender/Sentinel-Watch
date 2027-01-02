"""
Pytest configuration for SentinelWatch Backend tests.
"""

import sys
import os
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import event

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

# Settings classes may read process values at import time. Keep application secrets
# and connection overrides out of the test process before importing the backend.
for _key in tuple(os.environ):
    if _key.upper().startswith(("SW_BACKEND_", "PG", "SW_ALEMBIC_")):
        os.environ.pop(_key)
os.environ["SW_BACKEND_ENVIRONMENT"] = "test"

from sentinelwatch_backend import db_init
from sentinelwatch_backend.config import BackendConfig, set_config
from sentinelwatch_backend.database import Base
from sentinelwatch_backend.main import create_app
# Import models to register them with SQLAlchemy Base
from sentinelwatch_backend.models.agent import Agent  # noqa: F401
from sentinelwatch_backend.models.alert import Alert, Evidence  # noqa: F401
from sentinelwatch_backend.models.audit import AuditLog  # noqa: F401
from sentinelwatch_backend.models.detection_rule import Rule  # noqa: F401
from sentinelwatch_backend.models.telemetry import ProcessTelemetry, ServiceTelemetry, StartupInventory, EventLogEntry  # noqa: F401
from sentinelwatch_backend.models.user import User  # noqa: F401


@pytest_asyncio.fixture
async def test_config() -> BackendConfig:
    """Create test configuration with in-memory SQLite."""
    config = BackendConfig(
        database={"url": "sqlite+aiosqlite:///:memory:"},
        server={"debug": True},
        auth={"jwt_secret": "test-secret-key-for-testing-only"},
    )
    set_config(config)
    return config


@pytest_asyncio.fixture
async def test_engine(test_config: BackendConfig):
    """Create test database engine."""
    from sqlalchemy.ext.asyncio import create_async_engine

    engine = create_async_engine(
        test_config.database.url,
        connect_args={"check_same_thread": False},
    )

    # WP-06 (SW-214): CI must catch foreign-key violations instead of silently
    # ignoring them. The application engine sets the same pragma on connect
    # (``database.py``), so the suite now exercises the same constraint
    # behaviour as the product.
    @event.listens_for(engine.sync_engine, "connect")
    def _sqlite_foreign_keys(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    # Create tables
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    yield engine

    await engine.dispose()


@pytest_asyncio.fixture
async def db_session(test_engine):
    """Create a database session for each test."""
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    session_factory = async_sessionmaker(test_engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
        await session.rollback()


@pytest_asyncio.fixture
async def app(test_config: BackendConfig):
    """Create FastAPI test application."""
    return create_app(test_config)


@pytest_asyncio.fixture
async def client(app):
    """Create async test client."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        yield client


@pytest.fixture(autouse=True)
def reset_config(monkeypatch: pytest.MonkeyPatch, request):
    """Reset global config before each test.

    Tests must run in an explicit test environment so the production JWT
    secret guard never fires on the placeholder. The environment variable
    is set per-test via monkeypatch so it cannot leak into production runs.
    """
    monkeypatch.setenv("SW_BACKEND_ENVIRONMENT", "test")
    monkeypatch.setenv("ENVIRONMENT", "test")
    if request.node.name not in {
        "test_postgres_staging_label",
        "test_postgresql_runtime_snapshot_window_when_configured",
        "test_isolated_postgres_auth_email_invitation_and_outbox_flow",
    }:
        for key in ("SW_TEST_DATABASE_ISOLATION", "SW_TEST_DATABASE_URL", "SW_TEST_DATABASE_TOKEN"):
            monkeypatch.delenv(key, raising=False)
    set_config(None)
    db_init.reset_startup_state()
    yield
    set_config(None)
    db_init.reset_startup_state()


@pytest.fixture
def simulated_signup_delivery(monkeypatch):
    """Opt in only for tests with a fake sender or an isolated mock outbox."""
    from sentinelwatch_backend.security import registration

    monkeypatch.setattr(registration, "delivery_ready", lambda: True)
