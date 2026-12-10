"""Database initialization utilities for SentinelWatch Backend.

Provides safe database initialization that preserves existing data
and supports migration-based schema management.
"""

import asyncio
import os
import shutil
import sqlite3
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

from alembic.config import Config as AlembicConfig
from sqlalchemy import inspect, text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from .config import get_config
from .database import Base
from .logging import get_logger

logger = get_logger(__name__)

# Resolve the project root (backend/) so all paths are stable regardless of cwd.
_PACKAGE_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _PACKAGE_DIR.parent.parent  # src/sentinelwatch_backend -> backend/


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
    cfg = AlembicConfig(_PROJECT_ROOT / "alembic.ini")
    # ``script_location = alembic`` in alembic.ini is relative. Resolve it
    # explicitly so migration checks also work when called from the repo root
    # or another process working directory.
    cfg.set_main_option("script_location", str(_PROJECT_ROOT / "alembic"))
    cfg.set_main_option("prepend_sys_path", str(_PROJECT_ROOT))
    cfg.set_main_option("sqlalchemy.url", database_url)
    # env.py prefers this explicit value over the application configuration.
    cfg.attributes["sqlalchemy_url"] = database_url
    return cfg


def migrations_pending(database_url: str) -> bool:
    """Return True when the database is not at the Alembic head revision.

    Unknown state (remote database, unreadable file, fresh file) returns True so
    callers take the safe path: back up (when the file exists) and migrate.
    """
    try:
        from alembic.script import ScriptDirectory

        head = ScriptDirectory.from_config(_build_alembic_cfg(database_url)).get_current_head()
    except Exception as exc:  # noqa: BLE001 - never block startup on a lookup error
        logger.warning("migration_head_lookup_failed", error=str(exc))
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


async def _run_migrations_via_subprocess(database_url: str) -> bool:
    """Run ``alembic upgrade head`` in a child process to avoid event-loop
    conflicts while uvicorn is already running.  Returns True on success."""
    _build_alembic_cfg(database_url)  # validates the config/script location
    env = dict(os.environ)
    # env.py reads this so the explicit URL wins over config/backend.yaml.
    env["SW_ALEMBIC_DB_URL"] = database_url
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(_PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )
    if result.returncode == 0:
        logger.info("database_initialized")
        return True
    logger.error(
        "migration_failed",
        error=result.stderr,
        stdout=result.stdout,
    )
    return False


def get_environment_database_path(config) -> Path:
    """Get environment-specific database path."""
    env = config.server.debug and "development" or os.getenv("ENVIRONMENT", "production").lower()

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
    config = get_config()

    db_exists = await check_database_exists()

    # Only SQLite URLs identify a local file path. Treating a PostgreSQL URL as
    # a SQLite path creates an invalid directory and prevents application startup.
    if "sqlite" in config.database.url:
        db_file = _resolve_sqlite_path(config.database.url)
        _ensure_data_dir(db_file)

    pending = migrations_pending(config.database.url)

    if db_exists and not pending and not force_migrate:
        logger.info("database_schema_current", message="Database already at Alembic head.")
        return True

    if db_exists:
        logger.info("database_exists_running_migrations", message="Database exists, running migrations...")
        if not skip_backup:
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
        # Non-SQLite databases are checked via Alembic history instead.
        result["schema_ok"] = True
        result["note"] = "non-sqlite-database"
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
        logger.error("schema_verification_error", error=str(e))
        result["error"] = str(e)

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

    db_file = _resolve_sqlite_path(config.database.url)
    if db_file.exists():
        if "sqlite" in config.database.url and environment and environment != "production":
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
        "url": config.database.url,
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
