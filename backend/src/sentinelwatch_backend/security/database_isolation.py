"""Fail-closed safeguards for isolated test and acceptance databases.

Test, integration, benchmark and acceptance processes must use an explicitly
identified disposable database. The guard is enabled by
``SW_TEST_DATABASE_ISOLATION=1`` or by a test-like ``SW_BACKEND_ENVIRONMENT``.
Production and normal self-hosted runs are unchanged.

The guard combines four independent controls:

* configuration validation before a connection or Alembic is opened,
* explicit expected-target equality (``SW_TEST_DATABASE_URL``),
* a disposable marker table whose secret token must match
  ``SW_TEST_DATABASE_TOKEN``, and
* a dedicated non-superuser test role (the application role and superusers
  are rejected for test PostgreSQL targets).

Error messages never include database passwords or full connection URLs.
"""

from __future__ import annotations

import hmac
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import make_url

ISOLATION_ENV = "SW_TEST_DATABASE_ISOLATION"
EXPECTED_URL_ENV = "SW_TEST_DATABASE_URL"
MARKER_ENV = "SW_TEST_DATABASE_TOKEN"
MARKER_TABLE = "test_isolation_marker"
MARKER_QUALIFIED = "public.test_isolation_marker"

TEST_ENVIRONMENTS = frozenset({"test", "testing", "acceptance", "benchmark", "integration", "ci"})
REAL_DATABASE_NAMES = frozenset({"sentinelwatch"})
REAL_DATABASE_ROLES = frozenset({"sentinelwatch_app"})
RESERVED_POSTGRES_ROLES = frozenset({"postgres"})
MAINTENANCE_DATABASES = frozenset({"postgres", "template0", "template1"})
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MIN_TOKEN_LENGTH = 16


class UnsafeTestDatabaseError(RuntimeError):
    """Raised when an isolated test target cannot be safely confirmed."""


def _normalize_url(url: str) -> str:
    value = (url or "").strip()
    if value.startswith("postgres://"):
        return "postgresql+asyncpg://" + value[len("postgres://") :]
    if value.startswith("postgresql://"):
        return "postgresql+asyncpg://" + value[len("postgresql://") :]
    if value.startswith("sqlite:///"):
        return "sqlite+aiosqlite:///" + value[len("sqlite:///") :]
    return value


def _parse(url: str):
    return make_url(_normalize_url(url))


def redact_database_url(url: str) -> str:
    """Return a credential-free description of a database URL."""
    try:
        parsed = _parse(url)
        driver = parsed.drivername
        database = parsed.database or ""
        if driver.startswith("sqlite"):
            return f"{driver}:///{database}"
        user = parsed.username or ""
        host = parsed.host or ""
        port = f":{parsed.port}" if parsed.port else ""
        auth = f"{user}:***@" if parsed.password else (f"{user}@" if user else "")
        return f"{driver}://{auth}{host}{port}/{database}"
    except Exception:
        return "<redacted-database-url>"


def _is_truthy(value: str | None) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def _environment(environ: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if environ is None else environ


def dump_environment(environ: Mapping[str, str] | None = None) -> tuple[dict[str, str], str]:
    """Return (environment, backend environment name)."""
    env = _environment(environ)
    return dict(env), str(env.get("SW_BACKEND_ENVIRONMENT", "")).strip().lower()


def isolation_flag_enabled(environ: Mapping[str, str] | None = None) -> bool:
    return _is_truthy(_environment(environ).get(ISOLATION_ENV))


def project_dotenv_allowed(environ: Mapping[str, str] | None = None) -> bool:
    """Project ``.env`` loading is forbidden in isolated test processes."""
    if isolation_flag_enabled(environ):
        return False
    _, environment = dump_environment(environ)
    return environment not in TEST_ENVIRONMENTS


def _guard_required(
    environ: Mapping[str, str] | None = None,
    require_isolation: bool = False,
) -> bool:
    if require_isolation or isolation_flag_enabled(environ):
        return True
    _, environment = dump_environment(environ)
    return environment in TEST_ENVIRONMENTS


def _same_target(left: str, right: str) -> bool:
    try:
        return _parse(left) == _parse(right)
    except Exception:
        return False


def _is_loopback(host: str | None) -> bool:
    if not host:
        return False
    return host.strip("[]").lower() in LOOPBACK_HOSTS


def _is_disposable_sqlite_path(database: str) -> bool:
    if database == ":memory:":
        return True
    try:
        if not database or not Path(database).is_absolute() or database.startswith(("//", "\\\\")):
            return False
        path = Path(database).resolve()
        temp = Path(tempfile.gettempdir()).resolve()
        return (
            os.path.commonpath([str(path).casefold(), str(temp).casefold()]) == str(temp).casefold()
        )
    except Exception:
        return False


def _validate_postgres_target(
    url: str,
    *,
    expected_url: str | None,
    token: str | None,
) -> dict[str, Any]:
    target = _parse(url)
    if not target.host or not target.database or not target.username:
        raise UnsafeTestDatabaseError(
            "Test PostgreSQL target must include host, database and user. "
            f"Resolved target: {redact_database_url(url)}"
        )
    if not _same_target(url, expected_url or ""):
        raise UnsafeTestDatabaseError(
            "Resolved test database does not match SW_TEST_DATABASE_URL. "
            f"Resolved target: {redact_database_url(url)}; "
            f"expected: {redact_database_url(expected_url or '')}. "
            "Refusing connection, migration and cleanup."
        )
    if not _is_loopback(target.host):
        raise UnsafeTestDatabaseError(
            "Test PostgreSQL target must use a loopback host. "
            f"Resolved target: {redact_database_url(url)}"
        )
    database = target.database.lower()
    role = target.username.lower()
    if database in REAL_DATABASE_NAMES or database in MAINTENANCE_DATABASES:
        raise UnsafeTestDatabaseError(
            f"Database '{target.database}' is not a disposable test database. "
            "Refusing connection, migration and cleanup."
        )
    if role in REAL_DATABASE_ROLES:
        raise UnsafeTestDatabaseError(
            "The application database role cannot be used for isolated tests. "
            "Use a dedicated non-superuser test role."
        )
    if role in RESERVED_POSTGRES_ROLES:
        raise UnsafeTestDatabaseError(
            "The PostgreSQL superuser role cannot be used for isolated tests. "
            "Use a dedicated non-superuser test role."
        )
    if (
        target.drivername != "postgresql+asyncpg"
        or not target.password
        or target.port in (None, 5432, 5436)
        or target.query
    ):
        raise UnsafeTestDatabaseError(
            "Require dedicated test credentials, explicit isolated port and no URL overrides."
        )
    if not token or len(token) < MIN_TOKEN_LENGTH:
        raise UnsafeTestDatabaseError(
            "Missing or short SW_TEST_DATABASE_TOKEN. A disposable identity "
            "marker token is required before connection, migration or cleanup."
        )
    return {
        "backend": "postgresql",
        "driver": target.drivername,
        "host": target.host,
        "port": target.port,
        "database": target.database,
        "username": target.username,
        "redacted": redact_database_url(url),
    }


def validate_database_target(
    url: str,
    *,
    operation: str = "connect",
    environ: Mapping[str, str] | None = None,
    config_path: str | Path | None = None,
    require_isolation: bool = False,
) -> dict[str, Any]:
    """Validate the resolved database target before any connection is opened.

    ``operation`` is one of ``config``, ``connect``, ``migration``,
    ``alembic``, ``cleanup`` or ``identity``. Raises
    :class:`UnsafeTestDatabaseError` (with a redacted message) when an isolated
    process cannot prove that the target is disposable.
    """
    if not _guard_required(environ, require_isolation):
        try:
            target = _parse(url)
            return {
                "backend": "sqlite" if target.drivername.startswith("sqlite") else "postgresql",
                "redacted": redact_database_url(url),
            }
        except Exception:
            return {"backend": "unknown", "redacted": "<redacted-database-url>"}

    env, environment = dump_environment(environ)
    flag = isolation_flag_enabled(env)
    expected_url = (env.get(EXPECTED_URL_ENV) or "").strip()
    token = (env.get(MARKER_ENV) or "").strip()
    source = f"config '{Path(config_path).name}'" if config_path else "runtime configuration"

    try:
        parsed = _parse(url)
    except Exception:
        raise UnsafeTestDatabaseError(
            "Resolved database URL is invalid. Refusing isolated test operation."
        ) from None

    # Ordinary unit fixtures explicitly supply memory or a temporary SQLite file.
    # Other environments must independently pin their target.
    if (
        operation == "config"
        and not flag
        and not require_isolation
        and environment in {"test", "testing"}
    ):
        if parsed.drivername == "sqlite+aiosqlite":
            # Parsing has no I/O. Actual use still requires a temporary path.
            return {"backend": "sqlite", "redacted": redact_database_url(url)}
    if not flag and environment in {"test", "testing"} and not require_isolation:
        if parsed.drivername == "sqlite+aiosqlite" and not parsed.query:
            if _is_disposable_sqlite_path(parsed.database or ""):
                return {"backend": "sqlite", "redacted": redact_database_url(url)}
    if not flag:
        raise UnsafeTestDatabaseError(
            f"Isolated environment '{environment or 'unknown'}' requires "
            f"{ISOLATION_ENV}=1 before {operation} ({source}). Refusing to use "
            f"database target {redact_database_url(url)}."
        )
    if not expected_url:
        raise UnsafeTestDatabaseError(
            "Disposable test database configuration is incomplete: "
            f"{EXPECTED_URL_ENV} is not set. Refusing {operation} for "
            f"target {redact_database_url(url)}."
        )

    if parsed.drivername.startswith("sqlite"):
        if parsed.drivername != "sqlite+aiosqlite" or parsed.query:
            raise UnsafeTestDatabaseError("Unexpected SQLite driver or URI options.")
        if not _same_target(url, expected_url):
            raise UnsafeTestDatabaseError(
                "Resolved SQLite test database does not match "
                f"{EXPECTED_URL_ENV}. Resolved target: {redact_database_url(url)}; "
                f"expected: {redact_database_url(expected_url)}."
            )
        if not _is_disposable_sqlite_path(parsed.database or ""):
            raise UnsafeTestDatabaseError(
                "SQLite test database must be in-memory or under the temporary "
                f"directory. Resolved target: {redact_database_url(url)}"
            )
        return {
            "backend": "sqlite",
            "driver": parsed.drivername,
            "database": parsed.database or "",
            "redacted": redact_database_url(url),
        }

    if not parsed.drivername.startswith("postgresql"):
        raise UnsafeTestDatabaseError(
            "Unsupported database driver in isolated test mode: "
            f"{parsed.drivername}. Refusing {operation}."
        )

    return _validate_postgres_target(
        url,
        expected_url=expected_url,
        token=token,
    )


def sanitized_subprocess_env(
    database_url: str,
    environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build a child environment that cannot inherit a conflicting DB target.

    Every ``SW_BACKEND_*`` variable is removed (including
    ``SW_BACKEND_DATABASE__URL`` and ``SW_BACKEND_ENVIRONMENT``), and existing
    Alembic/test URL variables are replaced with the validated target. The
    disposable identity variables (``SW_TEST_*``) are preserved so the child
    Alembic process can enforce the same fail-closed checks.
    """
    env = dict(_environment(environ))
    validate_database_target(database_url, operation="migration", environ=env)
    if _guard_required(env):
        allow = {
            "PATH",
            "PATHEXT",
            "COMSPEC",
            "SYSTEMROOT",
            "SYSTEMDRIVE",
            "WINDIR",
            "TEMP",
            "TMP",
            "TMPDIR",
            "USERPROFILE",
            "LOCALAPPDATA",
            "APPDATA",
            ISOLATION_ENV,
            EXPECTED_URL_ENV,
            MARKER_ENV,
        }
        env = {k: v for k, v in env.items() if k.upper() in allow}
        env[ISOLATION_ENV] = "1"
        env[EXPECTED_URL_ENV] = database_url
    for key in list(env):
        upper = key.upper()
        if upper.startswith("SW_BACKEND_") or upper in {
            "SW_ALEMBIC_DB_URL",
            "SENTINELWATCH_TEST_POSTGRES_URL",
        }:
            env.pop(key, None)
    env["SW_ALEMBIC_DB_URL"] = database_url
    return env


def assert_safe_cleanup_target(
    url: str,
    *,
    action: str = "cleanup",
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Fail closed unless cleanup targets an explicitly disposable database."""
    env = _environment(environ)
    if not isolation_flag_enabled(env):
        raise UnsafeTestDatabaseError(
            f"Destructive test cleanup '{action}' requires {ISOLATION_ENV}=1. "
            f"Refusing target {redact_database_url(url)}."
        )
    if not str(env.get(EXPECTED_URL_ENV) or "").strip():
        raise UnsafeTestDatabaseError(
            f"Destructive test cleanup '{action}' requires {EXPECTED_URL_ENV}."
        )
    target = validate_database_target(url, operation="cleanup", environ=env)
    if target.get("backend") == "sqlite":
        return target
    # PostgreSQL cleanup also requires a verified disposable identity marker.
    if not str(env.get(MARKER_ENV) or "").strip():
        raise UnsafeTestDatabaseError(f"Destructive test cleanup '{action}' requires {MARKER_ENV}.")
    return target


async def verify_test_database_identity(
    connection,
    url: str,
    *,
    environ: Mapping[str, str] | None = None,
) -> None:
    """Confirm the connected PostgreSQL database matches the disposable marker.

    Call this only after :func:`validate_database_target` has passed. The
    connection is used for read-only identity queries before any migration,
    table creation or destructive cleanup.
    """
    env = _environment(environ)
    if not _guard_required(env):
        return
    parsed = _parse(url)
    if parsed.drivername.startswith("sqlite"):
        validate_database_target(url, operation="identity", environ=env)
        return
    expected_token = (env.get(MARKER_ENV) or "").strip()
    validate_database_target(url, operation="identity", environ=env)
    try:
        row = (
            await connection.execute(
                text(
                    "SELECT current_database(), current_user, "
                    "inet_server_addr()::text, inet_server_port(), "
                    "(SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication "
                    "OR rolbypassrls FROM pg_roles WHERE rolname = current_user)"
                )
            )
        ).one()
        current_database, current_user, server_addr, server_port, is_super = row
        if str(current_database).lower() in REAL_DATABASE_NAMES:
            raise UnsafeTestDatabaseError(
                f"Connected database '{current_database}' is not disposable."
            )
        if str(current_user).lower() in REAL_DATABASE_ROLES:
            raise UnsafeTestDatabaseError(
                "Connected role is the application role, not a dedicated test role."
            )
        if bool(is_super):
            raise UnsafeTestDatabaseError("Connected test role must not be a PostgreSQL superuser.")
        if (
            str(current_user) != parsed.username
            or server_port != parsed.port
            or str(server_addr).split("/")[0] not in {"127.0.0.1", "::1"}
        ):
            raise UnsafeTestDatabaseError(
                "Connected role or address does not match isolated target."
            )
        if str(current_database) != str(parsed.database):
            raise UnsafeTestDatabaseError(
                "Connected database identity does not match the configured test target."
            )
        try:
            exists = (
                await connection.execute(
                    text("SELECT to_regclass('public.test_isolation_marker') IS NOT NULL")
                )
            ).scalar()
        except Exception:
            exists = False
        if not exists:
            raise UnsafeTestDatabaseError(
                "Disposable test database identity marker is missing. Provision "
                "the database with a marker table before using it for tests."
            )
        marker = (
            await connection.execute(text("SELECT token FROM public.test_isolation_marker"))
        ).scalar_one_or_none()
        if not marker or not hmac.compare_digest(str(marker), expected_token):
            raise UnsafeTestDatabaseError(
                "Disposable test database identity token does not match "
                f"{MARKER_ENV}. Refusing connection, migration and cleanup."
            )
    except UnsafeTestDatabaseError:
        raise
    except Exception:
        raise UnsafeTestDatabaseError(
            "Could not verify disposable test database identity. "
            "Refusing connection, migration and cleanup."
        ) from None


async def disposable_postgres_info(url: str) -> tuple[str, int]:
    """Read-only probe. Never try default credentials or unmarked databases."""
    from sqlalchemy.ext.asyncio import create_async_engine

    target = assert_safe_cleanup_target(url, action="probe")
    if target["backend"] != "postgresql":
        raise UnsafeTestDatabaseError("Expected a disposable PostgreSQL database.")
    engine = create_async_engine(_normalize_url(url), connect_args={"timeout": 5})
    try:
        async with engine.connect() as connection:
            await verify_test_database_identity(connection, url)
            version = await connection.scalar(text("SHOW server_version"))
            count = await connection.scalar(
                text(
                    "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' "
                    "AND tablename <> 'test_isolation_marker'"
                )
            )
            return str(version), int(count)
    finally:
        await engine.dispose()
