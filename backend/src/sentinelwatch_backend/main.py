"""
SentinelWatch Backend - Main FastAPI Application.

Entry point for the backend API server.
"""

import argparse
import asyncio
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .config import BackendConfig, get_config, set_config
from .database import close_database
from .db_init import initialize_database_and_verify, recover_database_in_background, reset_startup_state
from .health import router as health_router
from .api.v1 import agents, telemetry, alerts, rules, auth, audit, reports, suppression
from .api.v1.agent_communication import router as agent_comm_router
from .api.v1.ai_investigation import ai_status_router, router as ai_investigation_router
from .api.v1.enrollment_tokens import router as enrollment_tokens_router
from .api.v1.organizations import router as organizations_router
from .api.v1.notifications import router as notifications_router
from .api.v1.events import router as events_router
from .api.v1.investigations import router as investigations_router
from .logging import audit_log, get_logger, setup_logging, setup_audit_logging
from .observability import RequestObservabilityMiddleware
from .retention import RetentionScheduler
from .storage import router as storage_router
from .security.body_limit import BodySizeLimitMiddleware
from .security.database_isolation import redact_database_url, validate_database_target
from .security.headers import apply_security_headers, cache_control_for_path
from .security.rate_limit import RateLimitMiddleware


logger = get_logger(__name__)


async def _agent_liveness_loop(interval_seconds: int, threshold_seconds: int) -> None:
    """Periodically alert on agents that stop sending heartbeats."""
    from .database import get_background_session
    from .security.agent_integrity import check_agent_liveness

    while True:
        try:
            await asyncio.sleep(interval_seconds)
            session = await get_background_session()
            try:
                alerted = await check_agent_liveness(
                    session, threshold_seconds=threshold_seconds
                )
                if alerted:
                    logger.warning("agent_liveness_alerts_created", agent_ids=alerted)
            finally:
                await session.close()
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.warning("agent_liveness_check_failed", error=str(exc))


def _baseline_state_path(config):
    """Where to persist the process-local detection baseline.

    Tests/benchmarks must not pick up a developer or live baseline file, so
    persistence is disabled in explicit test environments. Operators can set
    SW_BACKEND_BASELINE_FILE to place the state outside the log directory.
    """
    import os
    from pathlib import Path

    environment = os.getenv("SW_BACKEND_ENVIRONMENT", "").strip().lower()
    if environment in {"test", "ci", "benchmark", "acceptance", "integration"}:
        return None
    configured = os.getenv("SW_BACKEND_BASELINE_FILE", "").strip()
    if configured:
        return Path(configured)
    log_file = getattr(getattr(config, "logging", None), "file", "") or ""
    base = Path(log_file).expanduser().resolve().parent if log_file else Path.cwd() / "logs"
    return base / "baseline.json"


async def _baseline_persistence_loop(path, interval_seconds: float = 60.0):
    """Periodically checkpoint the baseline so restarts do not re-seed hosts."""
    from .detection_rules.baseline import get_baseline_store

    while True:
        try:
            await asyncio.sleep(interval_seconds)
            await asyncio.to_thread(get_baseline_store().save, str(path))
        except asyncio.CancelledError:
            break
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("baseline_state_save_failed", error_type=type(exc).__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager."""
    config = get_config()
    validate_database_target(config.database.url, operation="migration")

    # Setup logging
    setup_logging(config)
    setup_audit_logging(config)

    started = time.monotonic()
    logger.info("application_starting", version="0.1.0")
    reset_startup_state()

    # Load the behavioural baseline before accepting telemetry. Without this
    # every backend restart re-seeded process/service/startup baselines and
    # produced a burst of "new" findings for entities the endpoint had run for
    # days. The store is isolated per environment (disabled under test envs).
    baseline_path = _baseline_state_path(config)
    baseline_task = None
    if baseline_path is not None:
        try:
            from .detection_rules.baseline import get_baseline_store

            loaded = await asyncio.to_thread(
                get_baseline_store().load, str(baseline_path)
            )
            logger.info(
                "baseline_state_loaded",
                loaded=bool(loaded),
                path=str(baseline_path),
            )
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("baseline_state_load_failed", error_type=type(exc).__name__)
        baseline_task = asyncio.create_task(
            _baseline_persistence_loop(baseline_path),
            name="sentinelwatch-baseline-persistence",
        )

    # Run migrations and verify the schema. A failure is recorded in the
    # readiness state rather than raised: /health still answers (liveness) and
    # /ready returns 503 with an actionable reason until the database recovers.
    startup = await initialize_database_and_verify()
    recovery_task = None
    if startup["ready"]:
        logger.info("schema_verified", tables=startup.get("tables_found", 0))
    else:
        logger.error(
            "database_not_ready",
            reason=startup.get("error"),
            detail=startup.get("detail"),
            migration_ok=startup.get("migration_ok"),
            schema_ok=startup.get("schema_ok"),
        )
        recovery_task = asyncio.create_task(
            recover_database_in_background(), name="sentinelwatch-database-recovery"
        )

    # Start monitoring in the background. Expiration requires explicit enablement.
    retention_scheduler = None
    if config.retention.enabled or config.retention.budget_gb or config.retention.reserve_gb:
        retention_scheduler = RetentionScheduler(config.retention)
        await retention_scheduler.start()

    # Missed-heartbeat monitoring for endpoint agents. The first check runs
    # after one interval, so startup is never delayed by it.
    liveness_task = None
    if config.agent_monitoring.liveness_check_enabled:
        liveness_task = asyncio.create_task(
            _agent_liveness_loop(
                config.agent_monitoring.liveness_check_interval_seconds,
                config.agent_monitoring.offline_alert_after_seconds,
            )
        )

    # Durable outbox delivery and scheduled digests. One loop per process; the
    # outbox lives in PostgreSQL on Render so restarts do not lose queued mail.
    notification_task = None
    if config.notifications.enabled and config.notifications.worker_enabled:
        from .notifications.worker import notification_worker_loop

        notification_task = asyncio.create_task(
            notification_worker_loop(config), name="sentinelwatch-notification-worker"
        )

    logger.info("application_started", duration_ms=round((time.monotonic() - started) * 1000, 2))

    try:
        yield
    finally:
        logger.info("application_stopping")
        for task in (recovery_task, liveness_task, notification_task, baseline_task):
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        if baseline_path is not None:
            try:
                from .detection_rules.baseline import get_baseline_store

                await asyncio.to_thread(
                    get_baseline_store().save, str(baseline_path)
                )
                logger.info("baseline_state_saved", path=str(baseline_path))
            except Exception as exc:  # pragma: no cover - defensive
                logger.warning("baseline_state_save_failed", error_type=type(exc).__name__)
        if retention_scheduler is not None:
            await retention_scheduler.stop()
        await close_database()
        logger.info("application_stopped")


class AllowedHostMiddleware:
    """Reject ambiguous authorities before routing, including preflight requests."""

    def __init__(self, app, hosts):
        self.app = app
        self.hosts = frozenset(hosts)

    async def __call__(self, scope, receive, send):
        if scope["type"] not in {"http", "websocket"}:
            return await self.app(scope, receive, send)
        headers = [v for k, v in scope["headers"] if k.lower() == b"host"]
        if len(headers) == 1 and self._allowed(headers[0]):
            return await self.app(scope, receive, send)
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        from starlette.responses import PlainTextResponse
        await PlainTextResponse("Invalid host", status_code=400)(scope, receive, send)

    def _allowed(self, raw):
        import ipaddress
        import re

        match = re.fullmatch(rb"(?:\[([0-9A-Fa-f:]+)\]|([a-zA-Z0-9.-]+))(?::([0-9]{1,5}))?", raw)
        if not match or (match[3] and not 1 <= int(match[3]) <= 65535):
            return False
        try:
            host = str(ipaddress.IPv6Address(match[1].decode())) if match[1] else match[2].decode().lower()
        except ValueError:
            return False
        return host in self.hosts


_PRIVATE_OPERATIONAL_PATHS = ("/ready", "/health/detailed", "/metrics")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _request_hostname(raw_host: str) -> str:
    value = raw_host.strip().lower()
    if value.startswith("["):
        end = value.find("]")
        return value[1:end] if end != -1 else value
    return value.rsplit(":", 1)[0] if ":" in value else value


def _private_operational_target(path: str, raw_path: bytes) -> bool:
    """Match private operational paths after decoding and normalizing variants."""
    import posixpath
    from urllib.parse import unquote

    candidates = [path]
    if raw_path:
        candidates.append(raw_path.decode("latin-1"))
    for _ in range(2):
        candidates.extend(unquote(value) for value in list(candidates))
    for value in candidates:
        normalized = value.replace("\\", "/")
        parts = [part for part in normalized.split("/") if part not in ("", ".")]
        resolved = posixpath.normpath("/" + "/".join(parts)) if parts else "/"
        lower = resolved.lower()
        for prefix in _PRIVATE_OPERATIONAL_PATHS:
            if lower == prefix or lower.startswith(prefix + "/"):
                return True
    return False


def _plain_local_operational_request(host: str, path: str, raw_path: bytes) -> bool:
    """Allow only plain loopback probes to local monitoring paths."""
    import os

    local_hosts = _LOOPBACK_HOSTS
    if os.getenv("SW_BACKEND_ENVIRONMENT") == "test":
        local_hosts = local_hosts | {"test", "testserver"}
    if host not in local_hosts:
        return False
    raw_text = raw_path.decode("latin-1") if raw_path else path
    if "%" in raw_text or "\\" in raw_text or "//" in raw_text:
        return False
    if "/./" in path or "/../" in path or path.startswith(("/./", "/../")):
        return False
    lower = path.lower()
    return any(
        lower == prefix or lower == prefix + "/"
        for prefix in _PRIVATE_OPERATIONAL_PATHS
    )


class PrivateOperationalPathMiddleware:
    """Defense in depth for private operational endpoints.

    The public edge must block these paths. This middleware also refuses
    encoded or alternate path forms and any public-host request, while plain
    loopback monitoring to 127.0.0.1:8001 remains available.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] in {"http", "websocket"}:
            path = scope.get("path", "") or ""
            raw_path = scope.get("raw_path") or b""
            headers = {key.lower(): value for key, value in scope.get("headers", [])}
            host = _request_hostname(headers.get(b"host", b"").decode("latin-1"))
            if _private_operational_target(path, raw_path) and not _plain_local_operational_request(
                host, path, raw_path
            ):
                if scope["type"] == "websocket":
                    await send({"type": "websocket.close", "code": 1008})
                    return
                from starlette.responses import JSONResponse

                response = JSONResponse({"detail": "Not Found"}, status_code=404)
                response.headers["Cache-Control"] = "no-store"
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


def create_app(config: Optional[BackendConfig] = None) -> FastAPI:
    """Create FastAPI application."""
    if config is None:
        config = get_config()

    set_config(config)

    app = FastAPI(
        title="SentinelWatch API",
        description="SentinelWatch Windows Endpoint Monitoring Platform API",
        version="0.1.0",
        docs_url="/docs" if config.server.debug else None,
        redoc_url="/redoc" if config.server.debug else None,
        openapi_url="/openapi.json" if config.server.debug else None,
        lifespan=lifespan,
    )

    # Enforce the configured body size limit before any route parses JSON.
    # Added first so it is the innermost middleware: 413 responses still pass
    # through rate limiting, CORS, security headers and observability.
    app.add_middleware(BodySizeLimitMiddleware, max_body_size=config.server.max_body_size)

    # Rate-limit responses retain CORS and security headers. Counters are
    # process-local; multi-worker deployments must enforce limits at a shared
    # reverse proxy or API gateway as well.
    app.add_middleware(RateLimitMiddleware, config=config.rate_limiting)

    # CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.cors.allowed_origins_list,
        allow_credentials=config.cors.allow_credentials,
        allow_methods=config.cors.allowed_methods_list,
        allow_headers=config.cors.allowed_headers_list,
        expose_headers=["Retry-After"],
    )

    import os
    from .config import ServerConfig

    hosts = set(config.server.allowed_hosts.split(","))
    external = os.getenv("RENDER_EXTERNAL_HOSTNAME")
    if external:
        hosts.add(ServerConfig(allowed_hosts=external).allowed_hosts)
    if os.getenv("SW_BACKEND_ENVIRONMENT") == "test":
        hosts.update(("test", "testserver"))
    app.add_middleware(AllowedHostMiddleware, hosts=hosts)
    app.add_middleware(PrivateOperationalPathMiddleware)

    # Security headers middleware (WP-09 / SW-401). The header contract lives in
    # ``security.headers`` so it can be asserted without building an application.
    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        apply_security_headers(
            response.headers,
            path=request.url.path,
            tls_enabled=bool(config.tls.enabled or config.tls.terminated_by_proxy),
        )
        if (
            request.method == "POST" and response.status_code >= 400
            and request.url.path in {"/api/v1/auth/register", "/api/v1/auth/register/code"}
        ):
            audit_log(
                action="auth.registration.rejected", actor_type="anonymous", actor_id="signup",
                result="failure", details={"path": request.url.path, "status": response.status_code},
            )
        # Token-bearing authentication responses must not be stored anywhere.
        cache_control = cache_control_for_path(request.url.path)
        if cache_control and "cache-control" not in response.headers:
            response.headers["Cache-Control"] = cache_control
        return response

    # Request correlation, access logging and Prometheus metrics (WP-09 / SW-402).
    # Added last so it is the outermost middleware: the request ID exists before
    # security headers, CORS and rate limiting run, and a 429 is still measured
    # and logged. This replaces the previous request-ID middleware, so
    # ``request.state.request_id`` remains available to handlers.
    app.add_middleware(RequestObservabilityMiddleware)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        # Pydantic includes invalid inputs in its errors, including passwords.
        if request.url.path.startswith("/api/v1/auth/"):
            return JSONResponse(status_code=422, content={"detail": "Invalid authentication input."})
        return await request_validation_exception_handler(request, exc)

    # Global exception handler
    @app.exception_handler(Exception)
    async def global_exception_handler(request: Request, exc: Exception):
        logger.error(
            "unhandled_exception",
            path=request.url.path,
            method=request.method,
            error=str(exc),
            request_id=getattr(request.state, "request_id", None),
            exc_info=True,
        )
        return JSONResponse(
            status_code=500,
            content={
                "error": "Internal server error",
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    # Include routers
    app.include_router(health_router)
    app.include_router(storage_router, prefix="/api/v1")

    # API v1 routers
    app.include_router(auth.router, prefix="/api/v1")
    app.include_router(agents.router, prefix="/api/v1")
    app.include_router(telemetry.router, prefix="/api/v1")
    app.include_router(alerts.router, prefix="/api/v1")
    app.include_router(rules.router, prefix="/api/v1")
    app.include_router(reports.router, prefix="/api/v1")
    app.include_router(audit.router, prefix="/api/v1")
    app.include_router(suppression.router, prefix="/api/v1")
    app.include_router(enrollment_tokens_router, prefix="/api/v1")
    app.include_router(organizations_router, prefix="/api/v1")
    app.include_router(notifications_router, prefix="/api/v1")
    app.include_router(events_router, prefix="/api/v1")
    app.include_router(investigations_router, prefix="/api/v1")

    # Agent communication router (prefix is already /agent/v1 in router definition)
    app.include_router(agent_comm_router)
    app.include_router(ai_investigation_router, prefix="/api/v1")
    app.include_router(ai_status_router, prefix="/api/v1")

    # Metrics endpoint
    if config.metrics.enabled:
        from prometheus_client import make_asgi_app
        metrics_app = make_asgi_app()
        app.mount(config.metrics.path, metrics_app)

    return app


def create_argument_parser() -> argparse.ArgumentParser:
    """Create command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="sentinelwatch-backend",
        description="SentinelWatch Backend API Server",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "-c", "--config",
        type=Path,
        help="Path to configuration file (default: config/backend.yaml)",
    )

    parser.add_argument(
        "--host",
        type=str,
        help="Host to bind to (overrides config)",
    )

    parser.add_argument(
        "--port",
        type=int,
        help="Port to listen on (overrides config)",
    )

    parser.add_argument(
        "--reload",
        action="store_true",
        help="Enable auto-reload (development)",
    )

    parser.add_argument(
        "--validate-config",
        action="store_true",
        help="Validate configuration and exit",
    )

    parser.add_argument(
        "--version",
        action="version",
        version="%(prog)s 0.1.0",
    )

    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # Database migration commands
    migrate_parser = subparsers.add_parser("migrate", help="Run database migrations")
    migrate_parser.add_argument("revision", nargs="?", default="head", help="Target revision")

    migrate_create_parser = subparsers.add_parser("migrate-create", help="Create new migration")
    migrate_create_parser.add_argument("message", help="Migration message")

    subparsers.add_parser("migrate-history", help="Show migration history")

    # Database lifecycle commands
    db_reset_parser = subparsers.add_parser("db-reset", help="Reset database (drops all data)")
    db_reset_parser.add_argument("--confirm", action="store_true", help="Confirm destructive operation")
    db_reset_parser.add_argument("--force", action="store_true", help="Force reset without prompts (CI)")
    db_reset_parser.add_argument("--environment", choices=["development", "test", "production"], help="Target environment")

    db_backup_parser = subparsers.add_parser("db-backup", help="Create database backup")
    db_backup_parser.add_argument("--suffix", default="backup", help="Backup file suffix")

    db_restore_parser = subparsers.add_parser("db-restore", help="Restore database from backup")
    db_restore_parser.add_argument("backup_path", help="Path to backup file")
    db_restore_parser.add_argument("--confirm", action="store_true", help="Confirm destructive operation")

    subparsers.add_parser("db-verify", help="Verify database integrity")

    subparsers.add_parser("db-info", help="Show database information")

    db_fresh_parser = subparsers.add_parser("db-fresh", help="Create fresh database for environment")
    db_fresh_parser.add_argument("--environment", choices=["development", "test", "production"], default="development", help="Target environment")

    db_retention_parser = subparsers.add_parser(
        "db-retention", help="Apply the configured data-retention policy now"
    )
    db_retention_parser.add_argument(
        "--dry-run", action="store_true", help="Report what would be deleted without deleting"
    )
    db_retention_parser.add_argument(
        "--batch-size", type=int, default=None, help="Rows deleted per committed batch"
    )

    return parser


def _alembic_config(config: BackendConfig):
    """Build an Alembic config anchored at the backend directory.

    The previous code read ``alembic.ini`` from the current working directory,
    so the CLI migration commands failed when started from the repo root.
    """
    from .db_init import _build_alembic_cfg

    return _build_alembic_cfg(config.database.url)


def run_migrations(config: BackendConfig, revision: str = "head") -> int:
    """Run database migrations."""
    from alembic import command

    alembic_cfg = _alembic_config(config)

    try:
        command.upgrade(alembic_cfg, revision)
        print(f"Migrations applied successfully to {revision}")
        return 0
    except Exception as e:
        print(f"Migration failed: {e}", file=sys.stderr)
        return 1


def create_migration(config: BackendConfig, message: str) -> int:
    """Create a new migration."""
    from alembic import command

    alembic_cfg = _alembic_config(config)

    try:
        command.revision(alembic_cfg, message=message, autogenerate=True)
        print(f"Migration created: {message}")
        return 0
    except Exception as e:
        print(f"Migration creation failed: {e}", file=sys.stderr)
        return 1


def show_migration_history(config: BackendConfig) -> int:
    """Show migration history."""
    from alembic import command

    alembic_cfg = _alembic_config(config)

    try:
        command.history(alembic_cfg)
        return 0
    except Exception as e:
        print(f"Failed to show history: {e}", file=sys.stderr)
        return 1


def reset_database_cli(config: BackendConfig, confirm: bool, force: bool, environment: Optional[str]) -> int:
    """Reset database via CLI."""
    import asyncio
    from .db_init import reset_database

    if not confirm and not force:
        print("ERROR: Database reset requires --confirm or --force flag", file=sys.stderr)
        print("WARNING: This will destroy ALL data in the database!", file=sys.stderr)
        return 1

    try:
        result = asyncio.run(reset_database(confirm=confirm, force=force, environment=environment))
        if result:
            print("Database reset completed successfully")
            return 0
        else:
            print("Database reset failed", file=sys.stderr)
            return 1
    except Exception as e:
        print(f"Database reset failed: {e}", file=sys.stderr)
        return 1


def backup_database_cli(config: BackendConfig, suffix: str) -> int:
    """Create database backup via CLI."""
    import asyncio
    from .db_init import backup_database

    try:
        backup_path = asyncio.run(backup_database(suffix))
        if backup_path:
            print(f"Backup created: {backup_path}")
            return 0
        else:
            print("Backup failed or not supported for this database type", file=sys.stderr)
            return 1
    except Exception as e:
        print(f"Backup failed: {e}", file=sys.stderr)
        return 1


def restore_database_cli(config: BackendConfig, backup_path: str, confirm: bool) -> int:
    """Restore database from backup via CLI."""
    import asyncio
    from pathlib import Path
    from .db_init import restore_database

    if not confirm:
        print("ERROR: Database restore requires --confirm flag", file=sys.stderr)
        print("WARNING: This will overwrite the current database!", file=sys.stderr)
        return 1

    try:
        result = asyncio.run(restore_database(Path(backup_path), confirm=True))
        if result:
            print("Database restored successfully")
            return 0
        else:
            print("Database restore failed", file=sys.stderr)
            return 1
    except Exception as e:
        print(f"Database restore failed: {e}", file=sys.stderr)
        return 1


def verify_database_cli(config: BackendConfig) -> int:
    """Verify database integrity via CLI."""
    import asyncio
    from .db_init import verify_database_integrity

    try:
        result = asyncio.run(verify_database_integrity())
        print(f"Foreign keys OK: {result.get('foreign_keys_ok', False)}")
        print(f"Checks passed: {result.get('checks_passed', False)}")

        if result.get('foreign_key_violations'):
            print(f"Foreign key violations: {result['foreign_key_violations']}")

        if result.get('orphaned_records'):
            print(f"Orphaned records: {result['orphaned_records']}")

        if result.get('checks_passed'):
            print("All integrity checks passed")
            return 0
        else:
            print("Integrity checks FAILED", file=sys.stderr)
            return 1
    except Exception as e:
        print(f"Verification failed: {e}", file=sys.stderr)
        return 1


def database_info_cli(config: BackendConfig) -> int:
    """Show database information via CLI."""
    from .db_init import get_database_info

    try:
        # get_database_info() is synchronous: it only inspects configuration and
        # file metadata. Wrapping it in asyncio.run() raised
        # "a coroutine was expected" and made `db-info` unusable.
        info = get_database_info()
        for key, value in info.items():
            print(f"{key}: {value}")
        return 0
    except Exception as e:
        print(f"Failed to get database info: {e}", file=sys.stderr)
        return 1


def retention_cli(config: BackendConfig, dry_run: bool, batch_size: Optional[int]) -> int:
    """Apply the retention policy from the command line."""
    import asyncio
    from .database import close_database, get_engine
    from .retention import run_retention_cleanup

    dry_run = dry_run or config.retention.dry_run or not config.retention.enabled

    async def _run():
        get_engine()
        try:
            return await run_retention_cleanup(
                policy=config.retention, dry_run=dry_run, batch_size=batch_size
            )
        finally:
            await close_database()

    try:
        report = asyncio.run(_run())
    except Exception as e:
        print(f"Retention run failed: {type(e).__name__}", file=sys.stderr)
        return 1

    for item in report.results:
        if item.skipped_reason:
            print(f"{item.table}: skipped ({item.skipped_reason})")
        else:
            print(
                f"{item.table}: {item.deleted if not dry_run else item.matched} "
                f"row(s) {'would be deleted' if dry_run else 'deleted'} "
                f"(older than {item.older_than_days}d, batches={item.batches})"
            )
    print(f"Total: {report.total_deleted if not dry_run else sum(r.matched for r in report.results)}")
    return 0


def fresh_database_cli(config: BackendConfig, environment: str) -> int:
    """Create fresh database for environment via CLI."""
    from .db_init import create_fresh_database

    try:
        result = create_fresh_database(environment)
        if result:
            print(f"Fresh {environment} database created successfully")
            return 0
        else:
            print("Fresh database creation failed", file=sys.stderr)
            return 1
    except Exception as e:
        print(f"Fresh database creation failed: {e}", file=sys.stderr)
        return 1


def main() -> int:
    """Main entry point."""
    parser = create_argument_parser()
    args = parser.parse_args()

    # Load configuration
    try:
        config = BackendConfig.load(args.config)
    except Exception as e:
        print(
            f"Failed to load configuration ({type(e).__name__}). "
            "Check configuration and isolated database settings.",
            file=sys.stderr,
        )
        return 1

    # Override config with CLI args
    if args.host:
        config.server.host = args.host
    if args.port:
        config.server.port = args.port
    if args.reload:
        config.server.debug = True

    # Publish the selected configuration before any CLI command or uvicorn
    # factory import. Without this, uvicorn imported create_app() with an
    # unset global config and silently loaded the default backend.yaml,
    # ignoring the -c/--config acceptance file.
    set_config(config)

    # Validate config
    if args.validate_config:
        print("Configuration valid!")
        print(f"Server: {config.server.host}:{config.server.port}")
        print(f"Database: {redact_database_url(config.database.url)}")
        print(f"Debug: {config.server.debug}")
        return 0

    # Handle migration commands
    if args.command == "migrate":
        return run_migrations(config, args.revision)
    elif args.command == "migrate-create":
        return create_migration(config, args.message)
    elif args.command == "migrate-history":
        return show_migration_history(config)
    elif args.command == "db-reset":
        return reset_database_cli(config, args.confirm, args.force, args.environment)
    elif args.command == "db-backup":
        return backup_database_cli(config, args.suffix)
    elif args.command == "db-restore":
        return restore_database_cli(config, args.backup_path, args.confirm)
    elif args.command == "db-verify":
        return verify_database_cli(config)
    elif args.command == "db-info":
        return database_info_cli(config)
    elif args.command == "db-fresh":
        return fresh_database_cli(config, args.environment)
    elif args.command == "db-retention":
        return retention_cli(config, args.dry_run, args.batch_size)

    # Run server
    import uvicorn

    uvicorn.run(
        "sentinelwatch_backend.main:create_app",
        factory=True,
        host=config.server.host,
        port=config.server.port,
        reload=config.server.debug,
        workers=config.server.workers if not config.server.debug else 1,
        log_config=None,  # We use structlog
    )

    return 0


if __name__ == "__main__":
    sys.exit(main())
