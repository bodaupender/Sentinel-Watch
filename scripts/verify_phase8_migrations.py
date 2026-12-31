"""Phase 8 database verification against isolated temporary SQLite databases.

Runs the real Alembic chain (never the user's primary database) and checks:

* fresh empty-database upgrade,
* ORM/metadata agreement after migration,
* populated-database upgrade including the agent-status normalisation,
* preservation of telemetry dedup keys, UTC timestamps and foreign keys,
* downgrade and re-upgrade of the status migration.

Every database lives under a temporary directory and is removed afterwards.
PostgreSQL is reported separately; see scripts/phase8_postgres_schema_check.py.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1] / "backend"
SRC = BACKEND / "src"
sys.path.insert(0, str(SRC))

ALEMBIC_INI = BACKEND / "alembic.ini"
STATUS_MIGRATION = "a8e2d5c41f77"
PRE_STATUS_REVISION = "c1f4a7d92b30"


def run_alembic(db_path: Path, *args: str) -> subprocess.CompletedProcess:
    from sentinelwatch_backend.security.database_isolation import sanitized_subprocess_env

    url = f"sqlite+aiosqlite:///{db_path.as_posix()}"
    env = sanitized_subprocess_env(url, {**os.environ, "SW_TEST_DATABASE_ISOLATION": "1",
                                          "SW_TEST_DATABASE_URL": url})
    return subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(ALEMBIC_INI), *args],
        cwd=str(BACKEND),
        env=env,
        capture_output=True,
        text=True,
    )


def require_upgrade(db_path: Path, *args: str) -> None:
    result = run_alembic(db_path, *args)
    if result.returncode != 0:
        raise AssertionError(
            f"alembic {' '.join(args)} failed:\n{result.stderr[-4000:]}"
        )


def sqlite_tables(db_path: Path) -> set[str]:
    con = sqlite3.connect(str(db_path))
    try:
        rows = con.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
        return {row[0] for row in rows}
    finally:
        con.close()


def sqlite_indexes(db_path: Path, table: str) -> set[str]:
    con = sqlite3.connect(str(db_path))
    try:
        return {row[1] for row in con.execute(f"PRAGMA index_list('{table}')")}
    finally:
        con.close()


def sqlite_columns(db_path: Path, table: str) -> dict[str, dict]:
    con = sqlite3.connect(str(db_path))
    try:
        return {
            row[1]: {"type": row[2], "notnull": bool(row[3]), "default": row[4]}
            for row in con.execute(f"PRAGMA table_info('{table}')")
        }
    finally:
        con.close()


def verify_fresh_sqlite(workdir: Path) -> dict:
    db_path = workdir / "fresh.db"
    require_upgrade(db_path, "upgrade", "head")

    from sqlalchemy import create_engine, func, select
    from sqlalchemy.orm import Session
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    from sentinelwatch_backend.models import Agent, Organization, ProcessTelemetry
    from sentinelwatch_backend.models.base import Base

    tables = sqlite_tables(db_path)
    expected = set(Base.metadata.tables)
    missing = sorted(expected - tables)

    engine = create_engine(f"sqlite:///{db_path.as_posix()}")
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)

    # Application smoke test against the migrated database.
    now = datetime.now(timezone.utc)
    with Session(engine) as session:
        session.add(Organization(id="org-fresh", name="Fresh", slug="fresh"))
        session.add(
            Agent(
                id="agent-fresh",
                organization_id="org-fresh",
                hostname="fresh-host",
                machine_guid="fresh-guid",
                os_version="Windows 11",
                agent_version="test",
                status="online",
                last_seen=now,
                last_heartbeat=now,
            )
        )
        session.add(
            ProcessTelemetry(
                id="process-fresh",
                agent_id="agent-fresh",
                collected_at=now,
                sequence=1,
                pid=10,
                ppid=1,
                name="fresh.exe",
                dedup_key="a" * 64,
            )
        )
        session.commit()
        stored = session.execute(
            select(Agent.status, Agent.created_at).where(Agent.id == "agent-fresh")
        ).one()
        process_count = session.execute(
            select(func.count(ProcessTelemetry.id))
        ).scalar_one()

    assert missing == [], f"missing tables after fresh migration: {missing}"
    assert diff == [], f"ORM/metadata disagreement: {diff}"
    assert stored.status == "online"
    assert stored.created_at.tzinfo is not None
    assert process_count == 1

    indexes = sqlite_indexes(db_path, "process_telemetry")
    assert "uq_process_telemetry_agent_dedup" in indexes
    assert "ix_process_telemetry_dedup_key" in indexes
    status_columns = sqlite_columns(db_path, "agents")
    assert status_columns["status"]["notnull"] is True

    with engine.connect() as conn:
        revision = conn.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one()
    engine.dispose()
    return {
        "database": "fresh-sqlite",
        "tables": len(tables),
        "missing_tables": missing,
        "metadata_diff": len(diff),
        "dedup_unique_index": True,
        "utc_timestamp_roundtrip": True,
        "application_smoke": "passed",
        "alembic_revision": revision,
    }


def verify_populated_sqlite(workdir: Path) -> dict:
    db_path = workdir / "populated.db"
    # Build the schema as it existed before the status normalisation.
    require_upgrade(db_path, "upgrade", PRE_STATUS_REVISION)

    from sqlalchemy import create_engine, func, select, text
    from sqlalchemy.orm import Session
    from sqlalchemy.exc import IntegrityError

    from sentinelwatch_backend.models import (
        Agent,
        ProcessTelemetry,
    )

    engine = create_engine(f"sqlite:///{db_path.as_posix()}")
    past = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    # Populate the historical schema directly. Current ORM inserts reference
    # snapshot and detection fields that do not exist before the upgrade.
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO organizations (id, name, slug, created_at, updated_at) "
            "VALUES ('org-phase8', 'Phase 8 Legacy', 'phase8-legacy', :stamp, :stamp)"
        ), {"stamp": past.isoformat()})
        for agent_id in ("agent-upper", "agent-lower", "agent-stale", "agent-weird"):
            conn.execute(text(
                "INSERT INTO agents (id, organization_id, hostname, machine_guid, os_version, "
                "agent_version, status, config_version, created_at, updated_at, "
                "re_enrollment_count, credential_version, last_seen, last_heartbeat) "
                "VALUES (:id, 'org-phase8', :id, :guid, 'Windows 10', '0.0.9', 'online', "
                "1, :stamp, :stamp, 0, 1, :stamp, :stamp)"
            ), {"id": agent_id, "guid": f"guid-{agent_id}", "stamp": past.isoformat()})
        conn.execute(text(
            "INSERT INTO process_telemetry "
            "(id, agent_id, collected_at, sequence, pid, ppid, name, dedup_key) "
            "VALUES ('process-legacy', 'agent-lower', :stamp, 7, 1234, 1, 'legacy.exe', :key)"
        ), {"stamp": past.isoformat(), "key": "b" * 64})
    engine.dispose()

    # Simulate the historical enum-name spelling and unexpected values.
    con = sqlite3.connect(str(db_path))
    con.execute("UPDATE agents SET status='ONLINE' WHERE id='agent-upper'")
    con.execute("UPDATE agents SET status='online' WHERE id='agent-lower'")
    con.execute("UPDATE agents SET status='Stale' WHERE id='agent-stale'")
    con.execute("UPDATE agents SET status='NOT_A_STATUS' WHERE id='agent-weird'")
    con.commit()
    con.close()

    require_upgrade(db_path, "upgrade", "head")

    with Session(engine) as session:
        statuses = dict(
            session.execute(select(Agent.id, Agent.status)).all()
        )
        process = session.execute(
            select(ProcessTelemetry.dedup_key, ProcessTelemetry.collected_at).where(
                ProcessTelemetry.id == "process-legacy"
            )
        ).one()
        total_agents = session.execute(select(func.count(Agent.id))).scalar_one()
        total_processes = session.execute(
            select(func.count(ProcessTelemetry.id))
        ).scalar_one()

        # Unique dedup index still rejects a duplicate for the same agent.
        session.add(
            ProcessTelemetry(
                id="process-duplicate",
                agent_id="agent-lower",
                collected_at=past,
                sequence=8,
                pid=5678,
                ppid=1,
                name="duplicate.exe",
                dedup_key="b" * 64,
            )
        )
        duplicate_rejected = False
        try:
            session.commit()
        except IntegrityError:
            duplicate_rejected = True
            session.rollback()

        fk_violations = session.execute(text("PRAGMA foreign_key_check")).all()

    assert total_agents == 4, total_agents
    assert total_processes == 1, total_processes
    assert statuses == {
        "agent-upper": "online",
        "agent-lower": "online",
        "agent-stale": "stale",
        "agent-weird": "offline",
    }, statuses
    assert process.dedup_key == "b" * 64
    assert process.collected_at.replace(tzinfo=None) == past.replace(tzinfo=None)
    assert duplicate_rejected is True
    assert fk_violations == []

    engine.dispose()

    # Downgrade / re-upgrade safety for the status migration.
    require_upgrade(db_path, "downgrade", PRE_STATUS_REVISION)
    con = sqlite3.connect(str(db_path))
    downgraded = dict(
        con.execute("SELECT id, status FROM agents WHERE id='agent-upper'").fetchall()
    )
    con.close()
    require_upgrade(db_path, "upgrade", "head")
    con = sqlite3.connect(str(db_path))
    reupgraded = dict(
        con.execute("SELECT id, status FROM agents WHERE id='agent-upper'").fetchall()
    )
    count_after = con.execute("SELECT COUNT(*) FROM agents").fetchone()[0]
    con.close()

    assert downgraded["agent-upper"] == "ONLINE", downgraded
    assert reupgraded["agent-upper"] == "online", reupgraded
    assert count_after == 4

    return {
        "database": "populated-sqlite",
        "rows_preserved": True,
        "status_normalisation": statuses,
        "dedup_key_preserved": True,
        "duplicate_rejected_by_unique_index": duplicate_rejected,
        "utc_timestamp_preserved": True,
        "foreign_key_violations": 0,
        "downgrade_status": downgraded["agent-upper"],
        "reupgrade_status": reupgraded["agent-upper"],
        "rows_after_roundtrip": count_after,
    }


def main() -> int:
    workdir = Path(tempfile.mkdtemp(prefix="sw_phase8_migrations_"))
    results = {"sqlite": [], "postgresql": None}
    try:
        results["sqlite"].append(verify_fresh_sqlite(workdir))
        results["sqlite"].append(verify_populated_sqlite(workdir))
        results["postgresql"] = {
            "status": "NOT TESTED",
            "reason": "SQLite only. Use the isolated PostgreSQL verification separately.",
        }
        results["status"] = "passed"
    except Exception as exc:  # noqa: BLE001 - report the real failure
        results["status"] = "failed"
        results["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
        print(json.dumps(results, indent=2, default=str))
    return 0 if results["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
