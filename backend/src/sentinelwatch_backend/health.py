"""
SentinelWatch Backend Health Checks.

Provides health and readiness endpoints for Kubernetes probes
and load balancer checks.
"""

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from . import db_init
from .api.deps import get_current_user
from .config import BackendConfig, get_config
from .database import get_db, get_db_session
from .logging import get_logger
from .models import User
from .security.redaction import redact_text


logger = get_logger(__name__)

router = APIRouter(tags=["health"])
_READINESS_TIMEOUT_SECONDS = 3.0


@dataclass
class HealthStatus:
    """Health check result."""

    healthy: bool
    component: str
    details: dict[str, Any]
    timestamp: datetime = None

    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now(timezone.utc)

    def to_dict(self) -> dict[str, Any]:
        return {
            "healthy": self.healthy,
            "component": self.component,
            "details": self.details,
            "timestamp": self.timestamp.isoformat(),
        }


class HealthChecker:
    """Performs health checks on system components."""

    def __init__(self, config: Optional[BackendConfig] = None):
        self.config = config or get_config()

    async def check_database(self, db: AsyncSession) -> HealthStatus:
        """Check database connectivity."""
        try:
            # Simple query to verify connection
            result = await db.execute(text("SELECT 1"))
            result.scalar()

            # Check if we can run a transaction
            await db.execute(text("SELECT 1"))
            await db.commit()

            return HealthStatus(
                healthy=True,
                component="database",
                details={"status": "connected", "driver": str(db.bind.dialect)},
            )
        except Exception as e:
            message = redact_text(str(e))
            logger.error("health_check_database_failed", error=message)
            return HealthStatus(
                healthy=False,
                component="database",
                details={
                    "status": "disconnected",
                    "detail": (
                        "Database connection failed. Check SW_BACKEND_DATABASE__URL "
                        "and that the database is reachable."
                    ),
                },
            )

    async def check_database_migrations(self, db: AsyncSession) -> HealthStatus:
        """Check that the database is at the expected Alembic head revision."""
        try:
            result = await db.execute(text("SELECT version_num FROM alembic_version"))
            version = result.scalar()
            expected = db_init.expected_migration_head()
            if not expected:
                return HealthStatus(
                    healthy=False,
                    component="migrations",
                    details={"status": "unknown", "detail": "Cannot resolve Alembic head."},
                )
            if version != expected:
                return HealthStatus(
                    healthy=False,
                    component="migrations",
                    details={
                        "status": "behind_head",
                        "current": version,
                        "expected": expected,
                        "detail": (
                            "Run 'python -m alembic upgrade head' from the backend "
                            "directory against SW_BACKEND_DATABASE__URL."
                        ),
                    },
                )

            return HealthStatus(
                healthy=True,
                component="migrations",
                details={"status": "up_to_date", "version": version, "expected": expected},
            )
        except Exception as e:
            # Development startup creates the schema from SQLAlchemy metadata and
            # does not maintain an Alembic revision table.
            if self.config.server.debug:
                return HealthStatus(
                    healthy=True,
                    component="migrations",
                    details={
                        "status": "not_applicable",
                        "schema_management": "SQLAlchemy create_all (development)",
                    },
                )
            message = redact_text(str(e))
            logger.warning("health_check_migrations_failed", error=message)
            return HealthStatus(
                healthy=False,
                component="migrations",
                details={
                    "status": "unknown",
                    "detail": (
                        "The Alembic revision table is unavailable. Check that "
                        "migrations ran against SW_BACKEND_DATABASE__URL."
                    ),
                },
            )

    async def check_schema(self, db: AsyncSession) -> HealthStatus:
        """Check that every table declared by the ORM exists in the database."""
        try:
            from sqlalchemy import inspect as sa_inspect

            from .database import Base

            expected = set(Base.metadata.tables.keys())
            conn = await db.connection()
            existing = set(
                await conn.run_sync(
                    lambda sync_conn: sa_inspect(sync_conn).get_table_names()
                )
            )
            missing = sorted(expected - existing)
            details: dict[str, Any] = {
                "status": "ready" if not missing else "tables_missing",
                "tables_found": len(existing),
                "missing_tables": missing,
            }
            if missing:
                details["detail"] = (
                    "Database schema is incomplete. Check that the Alembic migration "
                    "ran against SW_BACKEND_DATABASE__URL."
                )
            return HealthStatus(
                healthy=not missing,
                component="schema",
                details=details,
            )
        except Exception as e:
            message = redact_text(str(e))
            logger.error("health_check_schema_failed", error=message)
            return HealthStatus(
                healthy=False,
                component="schema",
                details={
                    "status": "unknown",
                    "detail": (
                        "The database schema could not be inspected. Check "
                        "database connectivity and the configured driver."
                    ),
                },
            )

    def check_config(self) -> HealthStatus:
        """Check configuration validity."""
        try:
            # Validate critical config
            issues = []

            if self.config.auth.jwt_secret == "CHANGE_ME_IN_PRODUCTION_USE_STRONG_RANDOM_KEY":
                issues.append("Default JWT secret in use")

            if self.config.database.url.startswith("sqlite") and not self.config.server.debug:
                issues.append("SQLite database in production")

            tls_available = bool(
                self.config.tls.enabled or self.config.tls.terminated_by_proxy
            )
            if not tls_available and not self.config.server.debug:
                issues.append(
                    "TLS disabled in production (enable TLS or set tls.terminated_by_proxy "
                    "when a trusted proxy terminates HTTPS)"
                )

            healthy = len(issues) == 0

            return HealthStatus(
                healthy=healthy,
                component="configuration",
                details={
                    "status": "valid" if healthy else "issues_found",
                    "issues": issues,
                    "environment": "production" if not self.config.server.debug else "development",
                },
            )
        except Exception as e:
            logger.error("health_check_config_failed", error=str(e))
            return HealthStatus(
                healthy=False,
                component="configuration",
                details={"status": "error", "error": str(e)},
            )

    def check_disk_space(self) -> HealthStatus:
        """Check available disk space."""
        import shutil

        try:
            # Check the SQLite data directory, or the working directory for a
            # server database (a PostgreSQL URL is not a filesystem path).
            if "sqlite" in self.config.database.url:
                data_path = Path(
                    self.config.database.url.replace("sqlite+aiosqlite:///", "")
                ).parent
            else:
                data_path = Path(".")
            if not data_path.exists():
                data_path = Path(".")

            usage = shutil.disk_usage(data_path)
            free_gb = usage.free / (1024**3)
            total_gb = usage.total / (1024**3)
            percent_free = (usage.free / usage.total) * 100

            # Alert if less than 1GB or 5% free
            healthy = free_gb > 1.0 and percent_free > 5.0

            return HealthStatus(
                healthy=healthy,
                component="disk",
                details={
                    "free_gb": round(free_gb, 2),
                    "total_gb": round(total_gb, 2),
                    "percent_free": round(percent_free, 2),
                    "path": str(data_path),
                },
            )
        except Exception as e:
            logger.error("health_check_disk_failed", error=str(e))
            return HealthStatus(
                healthy=False,
                component="disk",
                details={"status": "error", "error": str(e)},
            )

    def check_memory(self) -> HealthStatus:
        """Check memory usage.

        ``psutil`` is an optional probe: it is not required to serve traffic,
        and importing it outside the try block made ``/ready`` return 500 on any
        host where it is not installed (it is now declared in pyproject, but an
        existing install may predate that). An unavailable probe is reported as
        such instead of failing readiness.
        """
        try:
            import psutil
        except ImportError:
            logger.warning("health_check_memory_unavailable", reason="psutil not installed")
            return HealthStatus(
                healthy=True,
                component="memory",
                details={"status": "unavailable", "reason": "psutil not installed"},
            )

        try:
            memory = psutil.virtual_memory()
            process = psutil.Process()

            healthy = memory.percent < 90.0

            return HealthStatus(
                healthy=healthy,
                component="memory",
                details={
                    "system_percent": memory.percent,
                    "system_available_gb": round(memory.available / (1024**3), 2),
                    "process_mb": round(process.memory_info().rss / (1024**2), 2),
                },
            )
        except Exception as e:
            logger.error("health_check_memory_failed", error=str(e))
            return HealthStatus(
                healthy=False,
                component="memory",
                details={"status": "error", "error": str(e)},
            )


# Global health checker instance
_health_checker: Optional[HealthChecker] = None


def get_health_checker(config: Optional[BackendConfig] = None) -> HealthChecker:
    """Get a health checker bound to the current configuration."""
    global _health_checker
    current = config or get_config()
    if _health_checker is None or _health_checker.config is not current:
        _health_checker = HealthChecker(current)
    return _health_checker


@router.get("/health")
async def health_check() -> dict[str, Any]:
    """
    Liveness probe endpoint.

    Returns 200 if the application is running.
    Does not check dependencies.
    """
    return {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "version": "0.1.0",
    }


@router.get("/ready")
async def readiness_check() -> dict[str, Any]:
    """Return readiness without executing migrations in the request.

    Startup/recovery owns schema changes; checks of an initialized DB have a
    short deadline so a database outage does not hang a readiness probe.
    """
    startup = db_init.get_startup_state()
    checker = get_health_checker()
    checks: list[HealthStatus] = []
    if startup["ready"]:
        try:
            async with asyncio.timeout(_READINESS_TIMEOUT_SECONDS):
                async with get_db_session() as db:
                    connectivity = await checker.check_database(db)
                    checks.append(connectivity)
                    if connectivity.healthy:
                        checks.append(await checker.check_schema(db))
                        checks.append(await checker.check_database_migrations(db))
        except Exception as exc:
            logger.warning("readiness_database_check_failed", error=redact_text(str(exc)))
            checks.append(HealthStatus(
                healthy=False,
                component="database",
                details={"status": "unavailable", "detail": "Database readiness check failed or timed out."},
            ))
    else:
        checks.append(HealthStatus(
            healthy=False,
            component="database_startup",
            details={"status": "not_ready", "detail": "Database initialization or recovery is pending."},
        ))
    checks.extend((checker.check_config(), checker.check_disk_space(), checker.check_memory()))

    # Overall readiness: startup migration/schema state and live checks.
    all_healthy = bool(startup.get("ready")) and all(check.healthy for check in checks)

    response = {
        "status": "ready" if all_healthy else "not_ready",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "version": "0.1.0",
        "startup": {
            "ready": bool(startup.get("ready")),
            "migration_ok": bool(startup.get("migration_ok")),
            "schema_ok": bool(startup.get("schema_ok")),
            "missing_tables": len(startup.get("missing_tables", []) or []),
            "error": startup.get("error"),
            "detail": startup.get("detail"),
        },
        "checks": [check.to_dict() for check in checks],
    }

    if not all_healthy:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=response,
        )

    return response


@router.get("/api/v1/system/status")
async def system_status(
    response: Response,
    db: AsyncSession = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Minimal authenticated status for the dashboard header.

    Public ``/health`` answers availability. This endpoint adds only the
    coarse database state needed to tell healthy from degraded. Detailed
    infrastructure probes remain on the local-only diagnostic endpoints.
    """
    response.headers["Cache-Control"] = "no-store"
    timestamp = datetime.now(timezone.utc).isoformat()
    startup = db_init.get_startup_state()
    if not startup.get("ready"):
        return {"status": "starting", "database": "starting", "timestamp": timestamp}

    checker = get_health_checker()
    database_ready = False
    try:
        async with asyncio.timeout(_READINESS_TIMEOUT_SECONDS):
            connectivity = await checker.check_database(db)
            database_ready = connectivity.healthy
    except Exception as exc:
        logger.warning("system_status_database_check_failed", error=redact_text(str(exc)))

    return {
        "status": "healthy" if database_ready else "degraded",
        "database": "ready" if database_ready else "unavailable",
        "timestamp": timestamp,
    }


@router.get("/health/detailed")
async def detailed_health_check(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """
    Detailed health check endpoint.

    Returns comprehensive health information for all components.
    """
    checker = get_health_checker()

    checks = [
        await checker.check_database(db),
        await checker.check_schema(db),
        await checker.check_database_migrations(db),
        checker.check_config(),
        checker.check_disk_space(),
        checker.check_memory(),
    ]

    all_healthy = all(check.healthy for check in checks)

    return {
        "status": "healthy" if all_healthy else "degraded",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "version": "0.1.0",
        "checks": [check.to_dict() for check in checks],
    }
