"""Database initialization utilities for SentinelWatch Backend.

Provides safe database initialization that preserves existing data
and supports migration-based schema management.
"""

import asyncio
import os
import re
import shutil
import sqlite3
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from alembic.config import Config as AlembicConfig

from .config import get_config
from .database import Base
from .logging import get_logger
from .security.database_isolation import (
    UnsafeTestDatabaseError,
    sanitized_subprocess_env,
    project_dotenv_allowed,
    redact_database_url,
    validate_database_target,
    verify_test_database_identity,
)
from .security.redaction import redact_text

logger = get_logger(__name__)

# Resolve the project root (backend/) so all paths are stable regardless of cwd.
_PACKAGE_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _PACKAGE_DIR.parent.parent  # src/sentinelwatch_backend -> backend/

_MIGRATION_TIMEOUT_SECONDS = 300
_RECOVERY_INTERVAL_SECONDS = 10.0
_SCHEMA_CHECK_TIMEOUT_SECONDS = 10.0
_REVISION_CHECK_TIMEOUT_SECONDS = 5.0


def _default_startup_state() -> dict[str, Any]:
    return {
        "attempted": False,
        "ready": False,
        "migration_ok": False,
        "schema_ok": False,
        "tables_found": 0,
        "missing_tables": [],
        "error": None,
        "detail": None,
        "updated_at": None,
    }


_startup_state: dict[str, Any] = _default_startup_state()
_last_migration_error: Optional[str] = None
_last_recovery_attempt = 0.0
_recovery_in_progress = False


def get_startup_state() -> dict[str, Any]:
    """Return a copy of the last recorded database readiness state."""
    state = dict(_startup_state)
    state["missing_tables"] = list(_startup_state.get("missing_tables") or [])
    return state


def reset_startup_state() -> None:
    """Clear recorded readiness state (used by tests and application startup)."""
    global _startup_state, _last_migration_error, _last_recovery_attempt, _recovery_in_progress
    _recovery_in_progress = False
    _startup_state = _default_startup_state()
    _last_migration_error = None
    _last_recovery_attempt = 0.0


def _classify_migration_failure(stderr: str) -> str:
    """Turn a migration failure into an actionable message without secrets."""
    match = re.search(r"No module named ['\"]([^'\"]+)['\"]", stderr or "")
    if match:
        return (
            f"Missing Python module '{match.group(1)}' during database migration. "
            "Install the backend runtime dependencies with 'pip install -e .' "
            "from the backend directory, then redeploy."
        )
    lowered = (stderr or "").lower()
    connection_markers = (
        "connection refused",
        "could not connect",
        "connection to server",
        "timeout expired",
        "timed out",
        "name or service not known",
        "nodename nor servname",
        "operationalerror",
        "password authentication failed",
        "does not exist",
        "invalid catalog name",
    )
    if any(marker in lowered for marker in connection_markers):
        return (
            "The database was not reachable during migration. Check "
            "SW_BACKEND_DATABASE__URL, confirm the PostgreSQL instance is "
            "available, then restart the service."
        )
    return (
        "Alembic migration failed. Open the Render logs, find the first migration "
        "error, and run 'python -m alembic upgrade head' from the backend directory."
    )


def _actionable_detail(exc: BaseException) -> str:
    """Describe an initialization exception without exposing credentials."""
    if isinstance(exc, ModuleNotFoundError) or "No module named" in str(exc):
        name = getattr(exc, "name", None)
        label = f"Missing Python module '{name}'" if name else "Missing Python module"
        return (
            f"{label} during database initialization. Install the backend runtime "
            "dependencies with 'pip install -e .' from the backend directory."
        )
    lowered = str(exc).lower()
    if any(
        marker in lowered
        for marker in ("connection refused", "could not connect", "timeout", "name or service not known")
    ):
        return (
            "The database was not reachable during initialization. Check "
            "SW_BACKEND_DATABASE__URL and that the PostgreSQL instance is available."
        )
    return redact_text(str(exc)) or exc.__class__.__name__


def _resolve_sqlite_path(db_url: str) -> Path:
    """Extract and resolve the SQLite file path from a database URL."""
    if "///" in db_url:
        db_path = db_url.split("///")[1]
    else:
        db_path = db_url.replace("sqlite+aiosqlite:///", "").replace("sqlite:///", "")

    if not os.path.isabs(db_path):
        # Anchor relative to the backend/ directory, not the caller's cwd.
        db_path = (_PROJECT_ROOT / db_path).resolve()

    return Path(db_path)


def _ensure_data_dir(path: Path) -> None:
    """Create the parent directory of *path* if it does not exist."""
    parent = path.parent
    if not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)
        logger.info("created_data_directory", path=str(parent))


def _build_alembic_cfg(database_url: str) -> AlembicConfig:
    """Build an Alembic config with the given database URL, anchored at
    ``_PROJECT_ROOT`` so that scripts_location resolves correctly."""
    validate_database_target(database_url, operation="alembic")
    cfg = AlembicConfig(_PROJECT_ROOT / "alembic.ini")
    # ``script_location = alembic`` in alembic.ini is relative. Resolve it
    # explicitly so migration checks also work when called from the repo root
    # or another process working directory.
    cfg.set_main_option("script_location", str(_PROJECT_ROOT / "alembic"))
    cfg.set_main_option("prepend_sys_path", str(_PROJECT_ROOT))
    # ConfigParser interpolates percent-encoded passwords; keep the raw URL
    # in attributes and escape only the config option.
    cfg.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    # env.py prefers this explicit value over the application configuration.
    cfg.attributes["sqlalchemy_url"] = database_url
    return cfg


def expected_migration_head() -> Optional[str]:
    """Return the Alembic head revision for the configured backend."""
    try:
        from alembic.script import ScriptDirectory

        # Reading revision files requires neither a database URL nor a connection.
        return ScriptDirectory(str(_PROJECT_ROOT / "alembic")).get_current_head()
    except Exception as exc:  # lookup failure must not crash readiness
        logger.warning("migration_head_lookup_failed", error=redact_text(str(exc)))
        return None


def migrations_pending(database_url: str) -> bool:
    """Return True when the database is not at the Alembic head revision.

    Unknown state (remote database, unreadable file, fresh file) returns True so
    callers take the safe path: back up (when the file exists) and migrate.
    """
    try:
        from alembic.script import ScriptDirectory

        head = ScriptDirectory.from_config(_build_alembic_cfg(database_url)).get_current_head()
    except Exception as exc:  # never block startup on a lookup error
        logger.warning("migration_head_lookup_failed", error=redact_text(str(exc)))
        return True

    if "sqlite" not in database_url:
        return True

    db_file = _resolve_sqlite_path(database_url)
    if not db_file.exists():
        return True

    try:
        conn = sqlite3.connect(str(db_file))
        try:
            row = conn.execute("SELECT version_num FROM alembic_version").fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        # No alembic_version table: an unmanaged or pre-migration database.
        return True

    current = row[0] if row else None
    if current != head:
        logger.info("database_migrations_pending", current=current, head=head)
        return True
    return False


async def _postgres_migrations_pending(database_url: str) -> bool:
    """Skip the Alembic subprocess only when PostgreSQL is verifiably at head.

    A read-only check uses a short timeout and a disposable connection. Unknown
    or missing revisions take the normal migration path; schema verification
    is still required even when the revision is already current.
    """
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine
    from sqlalchemy.pool import NullPool

    head = expected_migration_head()
    if not head:
        return True
    engine = None
    try:
        validate_database_target(database_url, operation="migration")
        engine = create_async_engine(database_url, poolclass=NullPool)
        async with asyncio.timeout(_REVISION_CHECK_TIMEOUT_SECONDS):
            async with engine.connect() as conn:
                await verify_test_database_identity(conn, database_url)
                revisions = (await conn.execute(text("SELECT version_num FROM alembic_version"))).scalars().all()
        return list(revisions) != [head]
    except UnsafeTestDatabaseError:
        raise
    except Exception as exc:
        logger.info("database_revision_unverified", error=redact_text(str(exc)))
        return True
    finally:
        if engine is not None:
            await engine.dispose()


async def _run_migrations_via_subprocess(database_url: str) -> bool:
    """Run Alembic in a cancellable child without blocking the event loop."""
    global _last_migration_error
    validate_database_target(database_url, operation="migration")
    _build_alembic_cfg(database_url)  # validates the config/script location
    env = sanitized_subprocess_env(database_url)
    started = time.monotonic()
    # Fixed argv, no shell: the URL is passed only through the environment.
    try:
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "alembic", "upgrade", "head",
            cwd=str(_PROJECT_ROOT),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
    except OSError as exc:
        _last_migration_error = _classify_migration_failure(str(exc))
        logger.error("migration_launch_failed", error=redact_text(str(exc)))
        return False

    async def stop_process() -> None:
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        await process.communicate()

    try:
        stdout, stderr = await asyncio.wait_for(
            process.communicate(), timeout=_MIGRATION_TIMEOUT_SECONDS
        )
    except TimeoutError:
        await stop_process()
        _last_migration_error = (
            "Database migration timed out. Check database reachability and retry; "
            "/ready stays unavailable until migrations finish."
        )
        logger.error("migration_timeout", timeout_seconds=_MIGRATION_TIMEOUT_SECONDS)
        return False
    except asyncio.CancelledError:
        await stop_process()
        raise

    duration_ms = round((time.monotonic() - started) * 1000, 2)
    if process.returncode == 0:
        _last_migration_error = None
        logger.info("database_initialized", duration_ms=duration_ms)
        return True
    error = stderr.decode("utf-8", errors="replace")
    _last_migration_error = _classify_migration_failure(error)
    logger.error(
        "migration_failed",
        error=redact_text(error),
        stdout=redact_text(stdout.decode("utf-8", errors="replace")),
        detail=_last_migration_error,
        duration_ms=duration_ms,
    )
    return False


async def initialize_database_and_verify() -> dict[str, Any]:
    """Run migrations and verify the schema, recording a readiness state.

    Failures are recorded and never raised, so the process can stay alive to
    answer ``/health`` (liveness) and ``/ready`` (readiness with an actionable
    reason) instead of entering a platform restart loop while the database is
    temporarily unavailable.
    """
    global _startup_state, _last_recovery_attempt, _last_migration_error
    _last_migration_error = None
    state = _default_startup_state()
    state["attempted"] = True
    state["updated_at"] = datetime.utcnow().isoformat()

    try:
        migration_ok = bool(await initialize_database_safe())
        if (
            migration_ok and not project_dotenv_allowed()
            and get_config().database.url.startswith("postgresql")
        ):
            from .database import init_database
            await init_database()
    except UnsafeTestDatabaseError:
        logger.error("unsafe_test_database_rejected", operation="startup")
        raise
    except Exception as exc:
        migration_ok = False
        state["detail"] = _actionable_detail(exc)
        logger.error("database_initialization_error", error=redact_text(str(exc)))

    state["migration_ok"] = migration_ok
    if not migration_ok:
        state["error"] = "migration_failed"
        state["detail"] = state["detail"] or _last_migration_error or (
            "Database migration failed. Check the database connection and the "
            "Render logs, then run 'python -m alembic upgrade head' from the "
            "backend directory."
        )
        _startup_state = state
        _last_recovery_attempt = time.monotonic()
        return dict(state)

    try:
        async with asyncio.timeout(_SCHEMA_CHECK_TIMEOUT_SECONDS):
            schema = await verify_database_schema()
    except Exception as exc:
        message = _actionable_detail(exc)
        schema = {"schema_ok": False, "missing_tables": [], "error": message}
        logger.error("schema_verification_error", error=message)

    state["schema_ok"] = bool(schema.get("schema_ok"))
    state["tables_found"] = int(schema.get("tables_found", 0) or 0)
    state["missing_tables"] = list(schema.get("missing_tables", []) or [])
    if not state["schema_ok"]:
        state["error"] = "schema_missing"
        detail = (
            f"Database schema is not ready: {len(state['missing_tables'])} expected "
            "table(s) are missing. Check that the Alembic migration ran against "
            "SW_BACKEND_DATABASE__URL."
        )
        if schema.get("error"):
            detail = f"{detail} Last error: {schema['error']}"
        state["detail"] = detail

    state["ready"] = bool(state["migration_ok"] and state["schema_ok"])
    state["updated_at"] = datetime.utcnow().isoformat()
    _startup_state = state
    _last_recovery_attempt = time.monotonic()
    return dict(state)


async def ensure_database_ready(force_recovery: bool = False) -> dict[str, Any]:
    """Retry initialization at a bounded rate, with one recovery in flight."""
    global _last_recovery_attempt, _recovery_in_progress
    state = get_startup_state()
    if state["ready"] or _recovery_in_progress:
        return state
    now = time.monotonic()
    if (
        not force_recovery
        and state["attempted"]
        and (now - _last_recovery_attempt) < _RECOVERY_INTERVAL_SECONDS
    ):
        return state
    _last_recovery_attempt = now
    _recovery_in_progress = True
    try:
        return await initialize_database_and_verify()
    finally:
        _recovery_in_progress = False


async def recover_database_in_background() -> None:
    """Retry failed startup without making HTTP probes execute migrations."""
    while not get_startup_state()["ready"]:
        await asyncio.sleep(max(0.01, _RECOVERY_INTERVAL_SECONDS))
        state = await ensure_database_ready()
        if state["ready"]:
            logger.info("database_recovered", tables=state["tables_found"])


def get_environment_database_path(config) -> Path:
    """Get environment-specific database path."""
    env = "development" if config.server.debug else os.getenv("ENVIRONMENT", "production").lower()

    db_file = _resolve_sqlite_path(config.database.url)

    if "sqlite" in config.database.url and env in ("development", "test", "testing"):
        env_suffix = "_dev" if env == "development" else "_test"
        return db_file.with_name(f"{db_file.stem}{env_suffix}{db_file.suffix}")

    return db_file


async def check_database_exists() -> bool:
    """Check whether the configured database is available for startup."""
    config = get_config()

    if "sqlite" not in config.database.url:
        return True

    db_file = _resolve_sqlite_path(config.database.url)

    if not db_file.exists():
        return False

    if db_file.stat().st_size == 0:
        return False

    try:
        conn = sqlite3.connect(str(db_file))
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = cursor.fetchall()
        conn.close()
        return len(tables) > 0
    except Exception:
        return False


async def backup_database(backup_suffix: str = "backup") -> Optional[Path]:
    """Create a backup of the existing database."""
    config = get_config()

    if "sqlite" not in config.database.url:
        logger.warning("backup_not_supported", database_type=config.database.url.split("+")[0])
        return None

    db_file = _resolve_sqlite_path(config.database.url)

    if not db_file.exists():
        return None

    backup_path = db_file.with_name(f"{db_file.stem}_{backup_suffix}{db_file.suffix}")

    try:
        shutil.copy2(db_file, backup_path)
        logger.info("database_backed_up", source=str(db_file), backup=str(backup_path))
        return backup_path
    except Exception as e:
        logger.error("database_backup_failed", error=str(e))
        return None


async def initialize_database_safe(
    force_migrate: bool = False,
    skip_backup: bool = False,
) -> bool:
    """Initialize the database and apply pending migrations.

    Every startup compares the recorded revision with the Alembic head. An
    existing database that already matches the head is left alone; a database
    that exists but is behind is backed up and upgraded. Previously any
    existing database caused an early return, so new migration files were never
    applied to a deployment that had already been initialised once.
    """
    global _last_migration_error
    config = get_config()
    validate_database_target(config.database.url, operation="migration")

    db_exists = await check_database_exists()

    # Only SQLite URLs identify a local file path. Treating a PostgreSQL URL as
    # a SQLite path creates an invalid directory and prevents application startup.
    if "sqlite" in config.database.url:
        db_file = _resolve_sqlite_path(config.database.url)
        _ensure_data_dir(db_file)

    if force_migrate:
        pending = True
    elif config.database.url.startswith("postgresql+asyncpg://"):
        pending = await _postgres_migrations_pending(config.database.url)
    else:
        pending = await asyncio.to_thread(migrations_pending, config.database.url)

    if db_exists and not pending and not force_migrate:
        _last_migration_error = None
        logger.info("database_schema_current", message="Database already at Alembic head.")
        return True

    if db_exists:
        logger.info("database_exists_running_migrations", message="Database exists, running migrations...")
        if not skip_backup and "sqlite" in config.database.url:
            await backup_database("pre_migration")
    else:
        logger.info("database_not_found_creating", message="No existing database found, creating new schema...")

    return await _run_migrations_via_subprocess(config.database.url)


async def verify_database_schema() -> dict:
    """Verify that the connected database contains the expected tables."""
    config = get_config()
    db_url = config.database.url
    # Derive expected table names from the ORM metadata so it stays in sync.
    expected_tables = set(Base.metadata.tables.keys())

    result = {
        "schema_ok": False,
        "tables_found": 0,
        "missing_tables": [],
        "extra_tables": [],
        "timestamp": datetime.utcnow().isoformat(),
    }

    if "sqlite" not in db_url:
        # Inspect the live schema through SQLAlchemy so PostgreSQL (and any
        # other non-SQLite database) is held to the same table check as SQLite.
        try:
            from sqlalchemy import inspect as sa_inspect

            from .database import get_engine

            engine = get_engine()
            async with engine.connect() as conn:
                existing_tables = set(
                    await conn.run_sync(
                        lambda sync_conn: sa_inspect(sync_conn).get_table_names()
                    )
                )
            internal_tables = {"alembic_version"}
            result["tables_found"] = len(existing_tables)
            result["missing_tables"] = sorted(expected_tables - existing_tables)
            result["extra_tables"] = sorted(
                existing_tables - expected_tables - internal_tables
            )
            result["schema_ok"] = len(result["missing_tables"]) == 0
            result["database"] = db_url.split(":", 1)[0]
            logger.info(
                "schema_verification_complete",
                tables_found=result["tables_found"],
                missing=len(result["missing_tables"]),
                extra=len(result["extra_tables"]),
            )
        except Exception as e:
            message = redact_text(str(e))
            logger.error("schema_verification_error", error=message)
            result["error"] = message
        return result

    db_file = _resolve_sqlite_path(db_url)
    if not db_file.exists():
        result["missing_tables"] = sorted(expected_tables)
        return result

    try:
        import aiosqlite

        async with aiosqlite.connect(str(db_file)) as conn:
            async with conn.execute("SELECT name FROM sqlite_master WHERE type='table'") as cur:
                rows = await cur.fetchall()
                existing_tables = {row[0] for row in rows}

        # Alembic's bookkeeping table and SQLite's internal tables are not part
        # of the ORM schema and must not be reported as drift.
        internal_tables = {"alembic_version", "sqlite_sequence"}
        result["tables_found"] = len(existing_tables)
        result["missing_tables"] = sorted(expected_tables - existing_tables)
        result["extra_tables"] = sorted(existing_tables - expected_tables - internal_tables)
        result["schema_ok"] = len(result["missing_tables"]) == 0

        logger.info(
            "schema_verification_complete",
            tables_found=result["tables_found"],
            missing=len(result["missing_tables"]),
            extra=len(result["extra_tables"]),
        )
    except Exception as e:
        message = redact_text(str(e))
        logger.error("schema_verification_error", error=message)
        result["error"] = message

    return result


async def reset_database(
    confirm: bool = False,
    force: bool = False,
    environment: Optional[str] = None,
) -> bool:
    """Reset the database, dropping all data. Requires confirmation."""
    config = get_config()

    if not confirm and not force:
        logger.error("database_reset_requires_confirmation")
        return False
    validate_database_target(config.database.url, operation="cleanup")
    if not config.database.url.startswith("sqlite"):
        return await _run_migrations_via_subprocess(config.database.url)

    db_file = _resolve_sqlite_path(config.database.url)
    if db_file.exists():
        if project_dotenv_allowed() and environment and environment != "production":
            # Use environment-specific path when resetting for dev/test.
            db_file = get_environment_database_path(config)
        db_file.unlink()
        logger.info("database_reset", path=str(db_file))

    return await _run_migrations_via_subprocess(config.database.url)


async def restore_database(backup_path: Path, confirm: bool = False) -> bool:
    """Restore the database from a backup file."""
    if not confirm:
        logger.error("database_restore_requires_confirmation")
        return False

    if not backup_path.exists():
        logger.error("backup_file_not_found", path=str(backup_path))
        return False

    config = get_config()
    validate_database_target(config.database.url, operation="cleanup")
    if not config.database.url.startswith("sqlite"):
        return False
    db_file = _resolve_sqlite_path(config.database.url)
    _ensure_data_dir(db_file)

    try:
        shutil.copy2(backup_path, db_file)
        logger.info("database_restored", source=str(backup_path), target=str(db_file))
        return True
    except Exception as e:
        logger.error("database_restore_failed", error=str(e))
        return False


async def verify_database_integrity() -> dict:
    """Run integrity checks against the SQLite database."""
    config = get_config()
    result = {"foreign_keys_ok": False, "checks_passed": False, "errors": []}

    if "sqlite" not in config.database.url:
        result["note"] = "only-applies-to-sqlite"
        return result

    db_file = _resolve_sqlite_path(config.database.url)
    if not db_file.exists():
        result["errors"].append("database-file-missing")
        return result

    try:
        conn = sqlite3.connect(str(db_file))
        cursor = conn.cursor()

        # SQLite enforcement is a per-connection setting, so a fresh
        # connection always reports 0 for PRAGMA foreign_keys no matter how
        # the application configures its engine. Enable it here to verify the
        # database is capable of FK enforcement, and report violations from
        # foreign_key_check rather than the new connection's default.
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA foreign_keys")
        fk_supported = cursor.fetchone()[0] == 1

        cursor.execute("PRAGMA foreign_key_check")
        violations = cursor.fetchall()

        cursor.execute("PRAGMA integrity_check")
        integrity = cursor.fetchall()

        conn.close()

        result["foreign_keys_supported"] = fk_supported
        result["foreign_keys_ok"] = fk_supported and len(violations) == 0
        all_clean = all(row[0] == "ok" for row in integrity)
        result["integrity_ok"] = all_clean
        result["checks_passed"] = result["foreign_keys_ok"] and all_clean

        if violations:
            result["foreign_key_violations"] = violations
        clean_integrity = [row for row in integrity if row[0] != "ok"]
        if clean_integrity:
            result["integrity_errors"] = clean_integrity

    except Exception as e:
        result["errors"].append(str(e))

    return result


def get_database_info() -> dict:
    """Return metadata about the configured database."""
    config = get_config()
    info = {
        "url": redact_database_url(config.database.url),
        "driver": "aiosqlite" if "sqlite" in config.database.url else "unknown",
        "debug_mode": config.server.debug,
    }

    if "sqlite" in config.database.url:
        db_file = _resolve_sqlite_path(config.database.url)
        info["path"] = str(db_file)
        info["exists"] = db_file.exists()
        if db_file.exists():
            stat = db_file.stat()
            info["size_bytes"] = stat.st_size
            info["size_mb"] = round(stat.st_size / (1024 * 1024), 2)

    return info


def create_fresh_database(environment: str = "development") -> bool:
    """Create a fresh database for the specified environment."""
    config = get_config()

    if "sqlite" not in config.database.url:
        logger.error("fresh_database_only_for_sqlite")
        return False
    validate_database_target(config.database.url, operation="cleanup")

    db_file = _resolve_sqlite_path(config.database.url)

    if db_file.exists():
        db_file.unlink()
        logger.info("removed_existing_database", path=str(db_file))

    _ensure_data_dir(db_file)

    try:
        return asyncio.run(_run_migrations_via_subprocess(config.database.url))
    except Exception as e:
        logger.error("fresh_database_exception", error=str(e))
        return False
