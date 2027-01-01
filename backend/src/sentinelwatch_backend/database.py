"""
SentinelWatch Backend Database Layer.

SQLAlchemy 2.0 async ORM setup with session management,
connection pooling, and migration support.
"""

from contextlib import asynccontextmanager
from typing import AsyncGenerator, Optional

from sqlalchemy import MetaData, event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from .config import get_config
from .logging import get_logger
from .security.database_isolation import (
    redact_database_url,
    project_dotenv_allowed,
    UnsafeTestDatabaseError,
    validate_database_target,
    verify_test_database_identity,
)


logger = get_logger(__name__)

# Global engine and session factory
_engine = None
_session_factory: Optional[async_sessionmaker[AsyncSession]] = None


_SQLITE_BUSY_TIMEOUT_SECONDS = 60
_SQLITE_BUSY_TIMEOUT_MS = _SQLITE_BUSY_TIMEOUT_SECONDS * 1000


def _sqlite_connect_args() -> dict:
    return {"check_same_thread": False, "timeout": _SQLITE_BUSY_TIMEOUT_SECONDS}


def _configure_sqlite_engine(engine) -> None:
    """Make SQLite wait for the write lock instead of failing with 'database is locked'.

    The agent writes telemetry in large batches while the dashboard reads and
    writes at the same time. WAL lets readers continue while a writer works,
    and the busy timeout makes writers wait for the lock instead of failing at
    once.
    """

    @event.listens_for(engine.sync_engine, "connect")
    def set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute(f"PRAGMA busy_timeout={_SQLITE_BUSY_TIMEOUT_MS}")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA foreign_keys=ON")
        finally:
            cursor.close()


class Base(DeclarativeBase):
    """Base class for all ORM models."""

    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(column_0_label)s",
            "uq": "uq_%(table_name)s_%(column_0_name)s",
            "ck": "ck_%(table_name)s_%(constraint_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
            "pk": "pk_%(table_name)s",
        }
    )


def get_engine():
    """Get or create the async database engine."""
    global _engine
    if _engine is None:
        config = get_config()
        validate_database_target(config.database.url, operation="connect")
        is_sqlite = "sqlite" in config.database.url
        if not is_sqlite and not project_dotenv_allowed():
            raise UnsafeTestDatabaseError("Call init_database before isolated PostgreSQL access.")
        engine_kwargs: dict = {}
        if not is_sqlite:
            engine_kwargs["pool_size"] = config.database.pool_size
            engine_kwargs["max_overflow"] = config.database.max_overflow
            engine_kwargs["pool_timeout"] = config.database.pool_timeout
            engine_kwargs["pool_recycle"] = config.database.pool_recycle

        _engine = create_async_engine(
            config.database.url,
            echo=config.database.echo,
            connect_args=_sqlite_connect_args() if is_sqlite else {},
            **engine_kwargs,
        )

        if is_sqlite:
            _configure_sqlite_engine(_engine)

    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Get or create the async session factory."""
    global _session_factory
    if _session_factory is None:
        engine = get_engine()
        _session_factory = async_sessionmaker(
            engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _session_factory


async def init_database() -> None:
    """Initialize database connection and create tables."""
    global _engine, _session_factory

    config = get_config()
    validate_database_target(config.database.url, operation="connect")
    logger.info("database_initializing", url=redact_database_url(config.database.url))

    is_sqlite = "sqlite" in config.database.url
    engine_kwargs: dict = {}
    if not is_sqlite:
        engine_kwargs["pool_size"] = config.database.pool_size
        engine_kwargs["max_overflow"] = config.database.max_overflow
        engine_kwargs["pool_timeout"] = config.database.pool_timeout
        engine_kwargs["pool_recycle"] = config.database.pool_recycle

    candidate = create_async_engine(
        config.database.url,
        echo=config.database.echo,
        connect_args=_sqlite_connect_args() if is_sqlite else {},
        **engine_kwargs,
    )

    if is_sqlite:
        _configure_sqlite_engine(candidate)
    else:
        try:
            async with candidate.connect() as conn:
                await verify_test_database_identity(conn, config.database.url)
        except BaseException:
            await candidate.dispose()
            raise
    _engine = candidate

    _session_factory = async_sessionmaker(
        _engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )

    # Import the models package to register every ORM model with Base.
    from . import models  # noqa: F401

    # Create tables (in development; production uses migrations)
    if config.server.debug:
        async with _engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        logger.info("database_tables_created")

    logger.info("database_initialized")


async def close_database() -> None:
    """Close database connections."""
    global _engine, _session_factory
    if _engine:
        await _engine.dispose()
        _engine = None
        _session_factory = None
        logger.info("database_closed")


@asynccontextmanager
async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    """Get a database session for dependency injection."""
    session_factory = get_session_factory()
    async with session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


# FastAPI dependency
async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency for database session."""
    async with get_db_session() as session:
        yield session


# For use in background tasks
async def get_background_session() -> AsyncSession:
    """Get a session for background tasks (caller must close)."""
    session_factory = get_session_factory()
    return session_factory()


# Database health check
async def check_database_connection() -> bool:
    """Check if database is accessible."""
    try:
        from sqlalchemy import text

        async with get_db_session() as session:
            await session.execute(text("SELECT 1"))
        return True
    except Exception as e:
        logger.error("database_health_check_failed", error=str(e))
        return False
