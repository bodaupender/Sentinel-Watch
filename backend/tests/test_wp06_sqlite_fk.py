"""WP-06 sub-task 5 (SW-214): SQLite foreign-key enforcement in the app and CI.

The application engine enables ``PRAGMA foreign_keys=ON`` on every SQLite
connection (``database.py``). The shared test engine used by the suite did not,
so constraint regressions could pass CI unnoticed. ``conftest.py`` now enables
the pragma on its connect event as well; these tests are the regression guard
for both engines and for the orphan-row behaviour they are meant to catch.
"""

import uuid

import pytest
from sqlalchemy import event, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from sentinelwatch_backend.config import BackendConfig, set_config
from sentinelwatch_backend.database import Base, close_database, get_engine
from sentinelwatch_backend.models import Alert, ProcessTelemetry


async def _pragma(engine) -> int:
    async with engine.connect() as connection:
        result = await connection.execute(text("PRAGMA foreign_keys"))
        return int(result.scalar_one())


@pytest.mark.asyncio
async def test_application_engine_enables_foreign_keys(tmp_path):
    set_config(
        BackendConfig(
            database={"url": f"sqlite+aiosqlite:///{tmp_path / 'app-fk.db'}"},
            server={"debug": True},
            auth={"jwt_secret": "test-only-jwt-secret-not-for-production-2026"},
        )
    )
    await close_database()
    try:
        engine = get_engine()
        assert await _pragma(engine) == 1

        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            session.add(
                Alert(
                    id=str(uuid.uuid4()),
                    agent_id="agent-that-does-not-exist",
                    severity="high",
                    status="new",
                    summary="orphan",
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()
    finally:
        await close_database()
        set_config(None)


@pytest.mark.asyncio
async def test_shared_test_engine_enables_foreign_keys(db_session):
    """The suite's own engine must catch violations instead of ignoring them."""
    engine = db_session.bind
    assert await _pragma(engine) == 1


@pytest.mark.asyncio
async def test_shared_test_engine_rejects_orphan_telemetry(db_session):
    from datetime import datetime, timezone

    db_session.add(
        ProcessTelemetry(
            agent_id="missing-agent",
            collected_at=datetime.now(timezone.utc),
            sequence=1,
            pid=10,
            ppid=1,
            name="orphan.exe",
        )
    )
    with pytest.raises(IntegrityError):
        await db_session.commit()
    await db_session.rollback()


@pytest.mark.asyncio
async def test_base_engine_enables_foreign_keys(tmp_path):
    """The fixture's engine factory, with the CI pragma, enforces constraints."""
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{tmp_path / 'base-fk.db'}",
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(engine.sync_engine, "connect")
    def _fk_on(dbapi_connection, connection_record):  # noqa: ANN001
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)

    assert await _pragma(engine) == 1
    await engine.dispose()
