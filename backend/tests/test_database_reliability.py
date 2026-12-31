"""Phase 5: database consistency, retention and operational reliability.

Covers SW-015 (retention configuration was never applied) and SW-017 (SQLite
JSONB schema drift / api_keys model not registered), plus the database
behaviours Phase 5 is required to verify: foreign keys, transactions and
rollbacks, JSON round-trips, backup/restore, session lifecycle and the
migration-diff check that catches future schema drift.
"""

from __future__ import annotations

import sqlite3
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import event, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from sentinelwatch_backend import db_init
from sentinelwatch_backend.config import BackendConfig, RetentionConfig, set_config
from sentinelwatch_backend.database import Base, close_database, get_db_session
from sentinelwatch_backend.models import (
    Agent,
    Alert,
    ApiKey,
    AuditLog,
    Evidence,
    EventLogEntry,
    Organization,
    ProcessTelemetry,
    ServiceTelemetry,
    StartupInventory,
    User,
)
from sentinelwatch_backend.models.agent import AgentStatus
from sentinelwatch_backend.models.audit import AuditActorType, AuditResult
from sentinelwatch_backend.models.user import UserRole, UserStatus
from sentinelwatch_backend.retention import RetentionScheduler, run_retention_cleanup

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def days_ago(days: int) -> datetime:
    return utcnow() - timedelta(days=days)


# ---------------------------------------------------------------------------
# seed helpers
# ---------------------------------------------------------------------------


async def seed_org_and_agent(session, *, hostname="endpoint-1"):
    org = Organization(id=f"org-{uuid.uuid4().hex[:8]}", name="Org", slug=f"org-{uuid.uuid4().hex[:10]}")
    agent = Agent(
        id=f"agent-{uuid.uuid4().hex[:8]}",
        organization_id=org.id,
        hostname=hostname,
        machine_guid=f"machine-{uuid.uuid4().hex[:12]}",
        os_version="Windows 11",
        agent_version="test",
        status=AgentStatus.ONLINE,
    )
    session.add_all([org, agent])
    await session.commit()
    return org, agent


async def add_process(session, agent, when: datetime, sequence: int = 1):
    row = ProcessTelemetry(
        agent_id=agent.id,
        collected_at=when,
        sequence=sequence,
        pid=1000 + sequence,
        ppid=4,
        name="proc.exe",
    )
    session.add(row)
    return row


async def add_service(session, agent, when: datetime, sequence: int = 1):
    row = ServiceTelemetry(
        agent_id=agent.id,
        collected_at=when,
        sequence=sequence,
        name="svc",
        status="RUNNING",
        start_type="AUTO",
    )
    session.add(row)
    return row


async def add_startup(session, agent, when: datetime, sequence: int = 1):
    row = StartupInventory(
        agent_id=agent.id,
        collected_at=when,
        sequence=sequence,
        source="registry",
        name="startup",
    )
    session.add(row)
    return row


async def add_eventlog(session, agent, when: datetime, sequence: int = 1):
    row = EventLogEntry(
        agent_id=agent.id,
        collected_at=when,
        sequence=sequence,
        event_id=4688,
        record_id=sequence,
        source="Security",
        level="Information",
        computer="endpoint-1",
    )
    session.add(row)
    return row


async def add_alert(session, agent, when: datetime, *, summary="alert", evidence_when=None):
    alert = Alert(
        agent_id=agent.id,
        severity="high",
        status="new",
        summary=summary,
        created_at=when,
        updated_at=when,
    )
    session.add(alert)
    await session.flush()
    if evidence_when is not None:
        session.add(
            Evidence(
                alert_id=alert.id,
                telemetry_type="process",
                raw_records=[{"pid": 1, "name": "evil.exe"}],
                collected_at=evidence_when,
            )
        )
    return alert


async def add_audit(session, org, when: datetime):
    row = AuditLog(
        organization_id=org.id,
        actor_type=AuditActorType.SYSTEM,
        actor_id="test",
        action="test.action",
        result=AuditResult.SUCCESS,
        timestamp=when,
    )
    session.add(row)
    return row


def session_factory_for(session) -> async_sessionmaker:
    return async_sessionmaker(session.bind, class_=type(session), expire_on_commit=False)


# ---------------------------------------------------------------------------
# TASK 4 / SW-015 — retention
# ---------------------------------------------------------------------------


class TestRetentionEnforcement:
    async def test_only_rows_past_their_window_are_deleted(self, db_session):
        org, agent = await seed_org_and_agent(db_session)
        await add_process(db_session, agent, days_ago(40), sequence=1)   # > 30d
        await add_process(db_session, agent, days_ago(1), sequence=2)    # kept
        await add_service(db_session, agent, days_ago(120), sequence=1)  # > 90d
        await add_service(db_session, agent, days_ago(10), sequence=2)   # kept
        await add_startup(db_session, agent, days_ago(400), sequence=1)  # > 365d
        await add_eventlog(db_session, agent, days_ago(400), sequence=1)  # > 365d
        await add_eventlog(db_session, agent, days_ago(2), sequence=2)   # kept
        await db_session.commit()

        report = await run_retention_cleanup(session_factory_for(db_session))

        counts = {item.table: item.deleted for item in report.results}
        assert counts["process_telemetry"] == 1
        assert counts["service_telemetry"] == 1
        assert counts["startup_inventory"] == 1
        assert counts["event_log_entries"] == 1
        assert report.total_deleted == 4

        remaining_process = (
            await db_session.execute(select(func.count()).select_from(ProcessTelemetry))
        ).scalar_one()
        remaining_service = (
            await db_session.execute(select(func.count()).select_from(ServiceTelemetry))
        ).scalar_one()
        remaining_startup = (
            await db_session.execute(select(func.count()).select_from(StartupInventory))
        ).scalar_one()
        remaining_events = (
            await db_session.execute(select(func.count()).select_from(EventLogEntry))
        ).scalar_one()
        assert (remaining_process, remaining_service, remaining_startup, remaining_events) == (1, 1, 0, 1)

    async def test_dry_run_reports_without_deleting(self, db_session):
        _, agent = await seed_org_and_agent(db_session)
        for i in range(5):
            await add_process(db_session, agent, days_ago(60), sequence=i + 1)
        await db_session.commit()

        report = await run_retention_cleanup(session_factory_for(db_session), dry_run=True)

        process = next(item for item in report.results if item.table == "process_telemetry")
        assert process.deleted == 0
        assert process.matched == 5
        assert report.total_deleted == 0
        assert (
            await db_session.execute(select(func.count()).select_from(ProcessTelemetry))
        ).scalar_one() == 5

    async def test_evidence_inside_its_window_blocks_alert_purge(self, db_session):
        _, agent = await seed_org_and_agent(db_session)
        old_alert = await add_alert(
            db_session, agent, days_ago(500), summary="old-with-fresh-evidence",
            evidence_when=days_ago(10),
        )
        await db_session.commit()

        await run_retention_cleanup(session_factory_for(db_session))

        alert_ids = (await db_session.execute(select(Alert.id))).scalars().all()
        evidence_ids = (await db_session.execute(select(Evidence.id))).scalars().all()
        assert old_alert.id in alert_ids, "alert with retained evidence must be preserved"
        assert len(evidence_ids) == 1

    async def test_alert_and_evidence_within_no_window_are_both_purged(self, db_session):
        _, agent = await seed_org_and_agent(db_session)
        await add_alert(db_session, agent, days_ago(500), evidence_when=days_ago(500))
        await db_session.commit()

        report = await run_retention_cleanup(session_factory_for(db_session))
        counts = {item.table: item.deleted for item in report.results}
        assert counts["evidence"] == 1
        assert counts["alerts"] == 1
        assert (await db_session.execute(select(func.count()).select_from(Alert))).scalar_one() == 0
        assert (await db_session.execute(select(func.count()).select_from(Evidence))).scalar_one() == 0

    async def test_audit_retention_disabled_by_zero_days(self, db_session):
        org, _ = await seed_org_and_agent(db_session)
        await add_audit(db_session, org, days_ago(3000))
        await db_session.commit()

        policy = RetentionConfig(audit_logs_days=0)
        report = await run_retention_cleanup(session_factory_for(db_session), policy=policy)

        audit = next(item for item in report.results if item.table == "audit_log")
        assert audit.deleted == 0
        assert audit.skipped_reason == "retention-disabled"
        assert (
            await db_session.execute(select(func.count()).select_from(AuditLog))
        ).scalar_one() == 1

    async def test_audit_rows_past_policy_are_deleted(self, db_session):
        org, _ = await seed_org_and_agent(db_session)
        await add_audit(db_session, org, days_ago(2600))
        await add_audit(db_session, org, days_ago(10))
        await db_session.commit()

        report = await run_retention_cleanup(session_factory_for(db_session), policy=RetentionConfig(audit_deletion_approved=True))
        audit = next(item for item in report.results if item.table == "audit_log")
        assert audit.deleted == 1
        assert (
            await db_session.execute(select(func.count()).select_from(AuditLog))
        ).scalar_one() == 1

    async def test_batch_limit_stops_a_long_run(self, db_session):
        _, agent = await seed_org_and_agent(db_session)
        for i in range(10):
            await add_process(db_session, agent, days_ago(90), sequence=i + 1)
        await db_session.commit()

        policy = RetentionConfig(batch_size=3, max_batches_per_run=2)
        report = await run_retention_cleanup(session_factory_for(db_session), policy=policy)

        process = next(item for item in report.results if item.table == "process_telemetry")
        assert process.deleted == 6
        assert process.truncated is True
        assert (
            await db_session.execute(select(func.count()).select_from(ProcessTelemetry))
        ).scalar_one() == 4

    async def test_unrelated_tables_are_untouched(self, db_session):
        org, agent = await seed_org_and_agent(db_session)
        user = User(
            id=f"user-{uuid.uuid4().hex[:8]}",
            username=f"u{uuid.uuid4().hex[:6]}",
            email=f"{uuid.uuid4().hex[:6]}@example.test",
            password_hash="x",
            role=UserRole.ANALYST,
            status=UserStatus.ACTIVE,
        )
        db_session.add(user)
        await add_process(db_session, agent, days_ago(400), sequence=1)
        await db_session.commit()

        await run_retention_cleanup(session_factory_for(db_session))

        assert (await db_session.execute(select(func.count()).select_from(User))).scalar_one() == 1
        assert (await db_session.execute(select(func.count()).select_from(Agent))).scalar_one() == 1
        assert (await db_session.execute(select(func.count()).select_from(Organization))).scalar_one() == 1

    async def test_scheduler_starts_and_stops(self):
        scheduler = RetentionScheduler(RetentionConfig(interval_hours=1))
        await scheduler.start()
        assert scheduler.running is True
        await scheduler.start()  # idempotent
        await scheduler.stop()
        assert scheduler.running is False


# ---------------------------------------------------------------------------
# TASK 2 — SQLite behaviour
# ---------------------------------------------------------------------------


class TestSqliteBehaviour:
    async def test_foreign_keys_are_enforced_when_enabled(self, tmp_path):
        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'fk.db').as_posix()}",
            connect_args={"check_same_thread": False},
        )

        @event.listens_for(engine.sync_engine, "connect")
        def _fk_on(dbapi_connection, connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            session.add(
                Alert(
                    id=str(uuid.uuid4()),
                    agent_id="does-not-exist",
                    severity="high",
                    status="new",
                    summary="orphan",
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()

        await engine.dispose()

    async def test_transaction_rollback_discards_partial_writes(self, db_session):
        _, agent = await seed_org_and_agent(db_session)
        before = (await db_session.execute(select(func.count()).select_from(ProcessTelemetry))).scalar_one()

        await add_process(db_session, agent, days_ago(1), sequence=99)
        await db_session.rollback()

        after = (await db_session.execute(select(func.count()).select_from(ProcessTelemetry))).scalar_one()
        assert after == before

    async def test_json_columns_round_trip(self, db_session):
        _, agent = await seed_org_and_agent(db_session)
        alert = await add_alert(db_session, agent, utcnow())
        alert.mitre_techniques = ["T1059", "T1105"]
        alert.mitre_tactics = [{"id": "TA0002", "name": "Execution"}]
        user = User(
            id=f"user-{uuid.uuid4().hex[:8]}",
            username=f"u{uuid.uuid4().hex[:6]}",
            email=f"{uuid.uuid4().hex[:6]}@example.test",
            password_hash="x",
            role=UserRole.ADMIN,
            status=UserStatus.ACTIVE,
            permissions=["alerts.read"],
            mfa_backup_codes=["code-1"],
        )
        db_session.add(user)
        key = ApiKey(
            id=str(uuid.uuid4()),
            name="ci",
            key_hash=uuid.uuid4().hex,
            key_prefix="abcd1234",
            scopes=["alerts.read", "agents.read"],
            user_id=user.id,
        )
        db_session.add(key)
        await db_session.commit()
        db_session.expunge_all()

        stored_alert = (await db_session.execute(select(Alert).where(Alert.id == alert.id))).scalar_one()
        stored_key = (await db_session.execute(select(ApiKey).where(ApiKey.id == key.id))).scalar_one()
        assert stored_alert.mitre_techniques == ["T1059", "T1105"]
        assert stored_alert.mitre_tactics == [{"id": "TA0002", "name": "Execution"}]
        assert stored_key.scopes == ["alerts.read", "agents.read"]

    async def test_api_key_is_part_of_the_registered_schema(self):
        assert "api_keys" in Base.metadata.tables
        from sqlalchemy.dialects import sqlite

        scopes_type = Base.metadata.tables["api_keys"].c.scopes.type
        compiled = scopes_type.compile(dialect=sqlite.dialect())
        assert compiled.upper() == "JSON", f"api_keys.scopes must compile to JSON on SQLite, got {compiled}"


# ---------------------------------------------------------------------------
# TASK 1 / SW-017 — migrations and models agree
# ---------------------------------------------------------------------------


def _run_alembic(db_path: Path, *args: str) -> subprocess.CompletedProcess:
    from sentinelwatch_backend.security.database_isolation import sanitized_subprocess_env
    env = sanitized_subprocess_env(f"sqlite+aiosqlite:///{db_path.as_posix()}")
    env["PYTHONPATH"] = str(BACKEND_ROOT / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop("SW_ALEMBIC_DB_URL", None)
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "alembic",
            "-x",
            f"db_url=sqlite+aiosqlite:///{db_path.as_posix()}",
            *args,
        ],
        cwd=str(BACKEND_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )


class TestMigrationConsistency:
    def test_fresh_migration_matches_orm_metadata(self, tmp_path):
        from alembic.autogenerate import compare_metadata
        from alembic.migration import MigrationContext
        from sqlalchemy import create_engine

        db_path = tmp_path / "migrated.db"
        result = _run_alembic(db_path, "upgrade", "head")
        assert result.returncode == 0, result.stderr

        engine = create_engine(f"sqlite:///{db_path.as_posix()}")
        with engine.connect() as conn:
            diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
        engine.dispose()

        assert diff == [], f"migrations and ORM models disagree: {diff}"

    def test_api_keys_table_exists_after_migration(self, tmp_path):
        db_path = tmp_path / "migrated_keys.db"
        assert _run_alembic(db_path, "upgrade", "head").returncode == 0

        con = sqlite3.connect(str(db_path))
        ddl = con.execute("SELECT sql FROM sqlite_master WHERE name='api_keys'").fetchone()[0]
        con.close()
        assert "scopes JSON NOT NULL" in ddl

    def test_migrations_pending_reports_head_state(self, tmp_path):
        db_path = tmp_path / "pending.db"
        url = f"sqlite+aiosqlite:///{db_path.as_posix()}"
        assert db_init.migrations_pending(url) is True
        assert _run_alembic(db_path, "upgrade", "head").returncode == 0
        assert db_init.migrations_pending(url) is False


# ---------------------------------------------------------------------------
# TASK 5 — operational reliability
# ---------------------------------------------------------------------------


class TestOperationalReliability:
    async def test_postgresql_startup_does_not_resolve_a_sqlite_path(self, monkeypatch):
        config = BackendConfig(
            database={"url": "postgresql+asyncpg://user@localhost/sentinelwatch"},
            server={"debug": True},
        )
        set_config(config)

        def reject_sqlite_path(_url):
            pytest.fail("PostgreSQL startup must not resolve a local SQLite file")

        async def migrations_succeed(url):
            assert url == config.database.url
            return True

        # Both the revision probe and the migration must be simulated. No network access.
        async def pending(url):
            assert url == config.database.url
            return True

        monkeypatch.setenv("SW_BACKEND_ENVIRONMENT", "development")
        monkeypatch.setattr(db_init, "_postgres_migrations_pending", pending)
        monkeypatch.setattr(db_init, "_resolve_sqlite_path", reject_sqlite_path)
        monkeypatch.setattr(db_init, "_run_migrations_via_subprocess", migrations_succeed)

        assert await db_init.initialize_database_safe(skip_backup=True) is True

    async def test_backup_and_restore_round_trip(self, tmp_path):
        db_path = tmp_path / "ops.db"
        config = BackendConfig(
            database={"url": f"sqlite+aiosqlite:///{db_path.as_posix()}"},
            server={"debug": True},
        )
        set_config(config)
        try:
            assert (await db_init.initialize_database_safe()) is True
            assert db_path.exists()

            con = sqlite3.connect(str(db_path))
            con.execute(
                "INSERT INTO organizations (id, name, slug, status, created_at, updated_at) "
                "VALUES ('org-1', 'Org', 'org', 'active', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
            )
            con.commit()
            con.close()

            backup = await db_init.backup_database("phase5_test")
            assert backup is not None and backup.exists()

            con = sqlite3.connect(str(db_path))
            con.execute("DELETE FROM organizations")
            con.commit()
            assert con.execute("SELECT COUNT(*) FROM organizations").fetchone()[0] == 0
            con.close()

            assert await db_init.restore_database(backup, confirm=False) is False
            assert await db_init.restore_database(backup, confirm=True) is True

            con = sqlite3.connect(str(db_path))
            restored_ids = [r[0] for r in con.execute("SELECT id FROM organizations")]
            con.close()
            # The tenant migration seeds one "legacy" organization, so the
            # restored copy must contain it plus the row inserted before backup.
            assert "org-1" in restored_ids
            assert len(restored_ids) == 2

            integrity = await db_init.verify_database_integrity()
            assert integrity["checks_passed"] is True, integrity
        finally:
            await close_database()

    async def test_connection_failure_is_reported_not_raised(self, tmp_path):
        config = BackendConfig(
            database={"url": "sqlite+aiosqlite:////definitely/not/a/directory/sw.db"},
            server={"debug": True},
        )
        set_config(config)
        await close_database()
        try:
            from sentinelwatch_backend.database import check_database_connection

            assert await check_database_connection() is False
        finally:
            await close_database()

    async def test_session_dependency_commits_and_rolls_back(self, tmp_path):
        db_path = tmp_path / "session.db"
        set_config(
            BackendConfig(
                database={"url": f"sqlite+aiosqlite:///{db_path.as_posix()}"},
                server={"debug": True},
            )
        )
        await close_database()
        try:
            assert await db_init.initialize_database_safe() is True

            async with get_db_session() as session:
                session.add(
                    Organization(id="org-commit", name="Org", slug="org-commit")
                )
            async with get_db_session() as session:
                ids_after_commit = (await session.execute(select(Organization.id))).scalars().all()
            assert "org-commit" in ids_after_commit

            with pytest.raises(RuntimeError):
                async with get_db_session() as session:
                    session.add(Organization(id="org-rollback", name="Org", slug="org-rollback"))
                    await session.flush()
                    raise RuntimeError("boom")

            async with get_db_session() as session:
                ids = (await session.execute(select(Organization.id))).scalars().all()
            assert "org-commit" in ids
            assert "org-rollback" not in ids
        finally:
            await close_database()

    async def test_schema_verification_ignores_alembic_bookkeeping(self, tmp_path):
        db_path = tmp_path / "schema.db"
        set_config(
            BackendConfig(
                database={"url": f"sqlite+aiosqlite:///{db_path.as_posix()}"},
                server={"debug": True},
            )
        )
        try:
            assert await db_init.initialize_database_safe() is True
            info = await db_init.verify_database_schema()
            assert info["schema_ok"] is True, info
            assert "alembic_version" not in info["extra_tables"]
        finally:
            await close_database()
