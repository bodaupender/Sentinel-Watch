"""Alembic environment configuration for SentinelWatch Backend.

This file is executed by alembic during migration operations.
It loads the application configuration and sets up the database connection.
"""

import os
import sys
from logging.config import fileConfig
from pathlib import Path

from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

from alembic import context

# Add the backend src directory to sys.path for model imports
backend_src = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(backend_src))

# Import the config loader
from sentinelwatch_backend.config import get_config, normalize_database_url
from sentinelwatch_backend.security.database_isolation import (
    validate_database_target,
    verify_test_database_identity,
)

# this is the Alembic Config object, which provides
# access to the values within the .ini file in use.
config = context.config

# Interpret the config file for Python logging.
# This line sets up loggers basically.
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Resolve the database URL.
#
# Precedence, highest first:
#   1. ``alembic -x db_url=...``       (one-off / CI runs)
#   2. ``config.attributes["sqlalchemy_url"]`` (programmatic callers)
#   3. ``SW_ALEMBIC_DB_URL``           (subprocess callers, e.g. db_init)
#   4. the application configuration  (normal deployment path)
#
# Without these overrides every migration run silently used the URL from
# config/backend.yaml, so migrations could not be applied to an isolated or
# temporary database and a tests/dev run could touch the production file.
x_args = context.get_x_argument(as_dictionary=True)
database_url = (
    x_args.get("db_url")
    or config.attributes.get("sqlalchemy_url")
    or os.getenv("SW_ALEMBIC_DB_URL")
)
if not database_url:
    app_config = get_config()
    database_url = app_config.database.url

# Accept Render-style URLs (postgresql://) and select the async driver.
database_url = normalize_database_url(database_url)
validate_database_target(database_url, operation="alembic")

# Set the database URL in alembic config. ConfigParser interpolates ``%``, so
# a percent-encoded password in the URL must be escaped for this setter only.
config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))

# Import all models to register them with SQLAlchemy metadata
from sentinelwatch_backend.models.base import Base

target_metadata = Base.metadata

# Other values from the config, defined by the needs of env.py,
# can be acquired:
# my_important_option = config.get_main_option("my_important_option")
# ... etc.


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode.

    This configures the context with just a URL
    and not an Engine, though an Engine is acceptable
    here as well.  By skipping the Engine creation
    we don't even need a DBAPI to be available.

    Calls to context.execute() here emit the given string to the
    script output.
    """
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    """Run migrations with a database connection."""
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        compare_server_default=True,
    )

    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    """Run migrations in async mode."""
    configuration = config.get_section(config.config_ini_section) or {}
    configuration["sqlalchemy.url"] = database_url
    connectable = async_engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    async with connectable.connect() as connection:
        await verify_test_database_identity(connection, database_url)
        # Identity SELECTs start SQLAlchemy's autobegin transaction. End that
        # read-only transaction so Alembic can begin and commit its DDL cleanly.
        await connection.rollback()
        await connection.run_sync(do_run_migrations)

    await connectable.dispose()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode.

    In this scenario we need to create an Engine
    and associate a connection with the context.
    """
    import asyncio

    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
