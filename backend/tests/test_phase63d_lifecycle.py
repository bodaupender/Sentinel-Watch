"""Use only the fixture SQLite database and a disposable migrated PostgreSQL database."""

import asyncio
import os
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from test_phase7_ingestion import ingestion_client, _proc, _post  # noqa: F401
from fastapi import HTTPException
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import create_async_engine

from sentinelwatch_backend import retention as r
from sentinelwatch_backend.config import RetentionConfig
from sentinelwatch_backend.models import (
    Agent,
    AgentCredential,
    Alert,
    AuditLog,
    Evidence,
    NotificationOutbox,
    OneTimeToken,
    Organization,
    ProcessTelemetry,
    ServiceTelemetry,
)
from sentinelwatch_backend.storage import Controller, GB, pressure, set_hold
from sentinelwatch_backend.snapshots import promote
from sentinelwatch_backend.api.v1.telemetry import _latest_snapshot_window
from sentinelwatch_backend.api.v1 import agent_communication as comm
from test_database_reliability import (
    seed_org_and_agent,
    session_factory_for,
    add_process,
    add_service,
    add_alert,
    add_audit,
    days_ago,
)

pytestmark = pytest.mark.asyncio


def policy(**options):
    return RetentionConfig(hosted=True, dry_run=False, **options)


async def count(db, model):
    return await db.scalar(select(func.count()).select_from(model))


async def test_cutoff_replay_and_identity(db_session, monkeypatch):
    db = db_session
    org, a = await seed_org_and_agent(db)
    now = datetime.now(timezone.utc)
    monkeypatch.setattr(r, "_utcnow", lambda: now)
    for n in (-1, 0, 1):
        await add_process(db, a, now - timedelta(hours=72, seconds=n), n + 2)
    db.add(
        AgentCredential(
            agent_id=a.id,
            token_hash="f" * 64,
            credential_version=1,
            expires_at=now + timedelta(days=1),
            created_at=now,
            rotated_at=now,
        )
    )
    await db.commit()
    factory = session_factory_for(db)
    result = await r.run_retention_cleanup(factory, policy=RetentionConfig(hosted=True))
    assert result.dry_run and await count(db, ProcessTelemetry) == 3
    assert sum(t.matched for t in result.results) == 1
    for expected in (1, 0):
        assert (await r.run_retention_cleanup(factory, policy=policy())).total_deleted == expected
    for model in (Agent, AgentCredential, Organization):
        assert await count(db, model) == 1


async def test_holds_release_and_cross_tenant(db_session):
    db = db_session
    org, a = await seed_org_and_agent(db)
    other, b = await seed_org_and_agent(db, hostname="b")
    old = days_ago(5)
    held = await add_alert(db, a, old, evidence_when=old)
    active = await add_alert(db, b, old, evidence_when=old)
    active.status = "investigating"
    await add_alert(db, a, old, evidence_when=old)
    await db.commit()
    user = SimpleNamespace(id="reviewer")
    with pytest.raises(HTTPException) as denied:
        await set_hold(held.id, True, other, user, db)
    assert denied.value.status_code == 404
    await set_hold(held.id, True, org, user, db)
    for remaining in (2, 1):
        await r.run_retention_cleanup(session_factory_for(db), policy=policy())
        assert await count(db, Alert) == await count(db, Evidence) == remaining
        if remaining == 2:
            await set_hold(held.id, False, org, user, db)


async def test_security_and_queue(db_session):
    db = db_session
    org, _ = await seed_org_and_agent(db)
    old = days_ago(40)
    await add_audit(db, org, old)
    for i, status in enumerate(["processing", "pending", "retry", "sent", "suppressed", "failed"]):
        db.add(
            NotificationOutbox(
                to_email="test@example.test",
                kind="test",
                subject="fixture",
                html_body="",
                text_body="",
                idempotency_key=str(i),
                status=status,
                created_at=old,
                updated_at=old,
            )
        )
    for i, exp in enumerate((old, days_ago(-2))):
        db.add(
            OneTimeToken(
                purpose="test", email="test@example.test", token_hash=str(i), expires_at=exp
            )
        )
    await db.commit()
    await r.run_retention_cleanup(session_factory_for(db), policy=policy())
    assert set((await db.scalars(select(NotificationOutbox.status))).all()) == {
        "processing",
        "pending",
        "retry",
    }
    assert await count(db, OneTimeToken) == await count(db, AuditLog) == 1
    await r.run_retention_cleanup(
        session_factory_for(db), policy=policy(audit_deletion_approved=True)
    )
    assert await count(db, AuditLog) == 0


@pytest.mark.parametrize(
    "model,add", [(ProcessTelemetry, add_process), (ServiceTelemetry, add_service)]
)
async def test_partial_and_stale(db_session, model, add):
    db = db_session
    org, a = await seed_org_and_agent(db)
    old = days_ago(5)
    for i in range(3):
        row = await add(db, a, old + timedelta(hours=i), i + 1)
        row.snapshot_slot = 0
        row.snapshot_size = 2 if i == 2 else 1
        row.snapshot_complete = False
        await db.flush()
        await promote(db, model, a.id, [row])
    await db.commit()
    _, stamp, stale, _, _ = await _latest_snapshot_window(db, model, org.id)
    assert stamp == old + timedelta(hours=1) and stale
    await r.run_retention_cleanup(session_factory_for(db), policy=policy())
    assert await count(db, model) == 1


async def test_budget():
    p = policy()
    assert p.interval_seconds == 900
    for level, used in enumerate([1, 22.5, 33.75, 40.5, 45]):
        assert pressure(p, {"database": used * GB, "free": 100 * GB}) == level
    for level, free in enumerate([35, 30, 25], 2):
        assert pressure(p, {"database": GB, "free": free * GB}) == level
    assert pressure(p, {}) == 2
    assert pressure(p, {"database": 44 * GB, "free": 100 * GB}, 4) == 4
    assert pressure(p, {"database": 40 * GB, "free": 100 * GB}, 4) == 3
    assert pressure(RetentionConfig(), {"database": 500 * GB}) == 0


async def test_emergency_and_fairness(db_session, monkeypatch):
    from sentinelwatch_backend import storage

    c = Controller()
    monkeypatch.setattr(storage, "controller", c)
    p = policy(tenant_rows_per_minute=1000)
    monkeypatch.setattr(comm, "get_config", lambda: SimpleNamespace(retention=p))
    _, a = await seed_org_and_agent(db_session)

    async def auth(*args):
        return a

    monkeypatch.setattr(comm, "get_agent_from_token", auth)
    c.observe(p, {"database": 46 * GB})
    request = comm.TelemetryBatchRequest(
        agent_id=a.id, telemetry_type="process", batch=[{}], sequence=1
    )
    with pytest.raises(HTTPException) as err:
        await comm.submit_telemetry(request, db=db_session, authorization="Bearer fixture")
    assert err.value.status_code == 503 and err.value.headers["Retry-After"]
    assert await count(db_session, ProcessTelemetry) == 0
    c.observe(p, {"database": GB, "free": 100 * GB})
    c.admit(p, a, "service", 1000)
    with pytest.raises(HTTPException) as throttle:
        c.admit(p, a, "process", 1)
    assert throttle.value.status_code == 429
    c.admit(p, SimpleNamespace(id="b", organization_id="other"), "process", 1)


async def test_lease_and_recovery(db_session, monkeypatch):
    factory = session_factory_for(db_session)
    async with r._lease(factory):
        report = await r.run_retention_cleanup(factory, policy=policy())
        assert report.results[0].skipped_reason == "busy"
    _, a = await seed_org_and_agent(db_session)
    await add_process(db_session, a, days_ago(7))
    await db_session.commit()

    async def broken(*args):
        raise RuntimeError("must not surface this detail")

    with monkeypatch.context() as ctx:
        ctx.setattr(r, "_batch", broken)
        result = await r.run_retention_cleanup(factory, policy=policy())
        assert "must not" not in str(result.as_dict())
    scheduler = r.RetentionScheduler(policy(enabled=True), factory)
    await scheduler.start()
    try:
        for _ in range(100):
            if not await count(db_session, ProcessTelemetry):
                break
            await asyncio.sleep(0.03)
        assert await count(db_session, ProcessTelemetry) == 0
    finally:
        await scheduler.stop()


@pytest.mark.skipif(
    not os.getenv("SENTINELWATCH_TEST_POSTGRES_URL"),
    reason="requires disposable migrated PostgreSQL",
)
async def test_postgres_staging_label():
    from sentinelwatch_backend.security.database_isolation import (
        assert_safe_cleanup_target,
        verify_test_database_identity,
    )

    url = os.environ["SENTINELWATCH_TEST_POSTGRES_URL"]
    assert_safe_cleanup_target(url, action="enum probe")
    engine = create_async_engine(url)
    try:
        async with engine.connect() as c:
            await verify_test_database_identity(c, url)
            assert await c.scalar(text("SELECT CAST('STAGING' AS rulestatus)::text")) == "STAGING"
    finally:
        await engine.dispose()


async def test_real_ingest_split_replay_and_compaction(ingestion_client):  # noqa: F811
    from sentinelwatch_backend.config import get_config

    client, db, agent = ingestion_client
    get_config().retention = policy(enabled=True)
    now = datetime.now(timezone.utc) - timedelta(seconds=60)

    async def send(batch):
        response = await _post(client, agent.id, "process", batch)
        assert response.status_code == 200
        return response.json()

    def snap(i, n):
        return [
            dict(
                _proc(
                    pid=j + 100,
                    sequence=10 * i + j,
                    collected_at=(now + timedelta(seconds=i * 20)).isoformat(),
                ),
                snapshot_size=n,
                snapshot_slot=j,
            )
            for j in range(n)
        ]

    async def visible():
        filters, *_ = await _latest_snapshot_window(db, ProcessTelemetry, agent.organization_id)
        return (await db.scalars(select(ProcessTelemetry.pid).where(*filters))).all()

    first = snap(0, 2)
    assert (await send(first))["accepted"] == 2
    assert (await send(first))["duplicates"] == 2
    second = snap(1, 2)
    await send(second[:1])
    assert sorted(await visible()) == [100, 101]
    await send(second[1:])
    assert await count(db, ProcessTelemetry) == 2
    await send(snap(2, 1))
    assert await visible() == [100]
    assert await count(db, ProcessTelemetry) == 3


async def test_cleanup_does_not_reseed_startup(db_session):
    from sentinelwatch_backend.detection_rules.baseline import BaselineStore
    from test_database_reliability import add_startup

    _, agent = await seed_org_and_agent(db_session)
    store = BaselineStore()
    store.observe_batch(agent.id, "startup", ["known"])
    await add_startup(db_session, agent, days_ago(4))
    await db_session.commit()
    result = await r.run_retention_cleanup(session_factory_for(db_session), policy=policy())
    assert result.total_deleted == 1
    assert not store.observe_batch(agent.id, "startup", ["known"]).new_keys
    assert store.observe_batch(agent.id, "startup", ["different"]).new_keys == {"different"}


async def test_remote_volume_is_not_local(tmp_path):
    from sqlalchemy.engine import make_url
    from sentinelwatch_backend.storage import _filesystem, _provider
    import json
    import time

    (tmp_path / "PG_VERSION").write_text("18")
    assert (
        _filesystem(
            policy(local_data_directory=str(tmp_path)),
            make_url("postgresql://db.example.test/test"),
        )
        == {}
    )
    f = tmp_path / "metrics.json"
    f.write_text(json.dumps({"timestamp": time.time() - 300, "free": 10}))
    assert not _provider(f)
    f.write_text(json.dumps({"timestamp": time.time(), "free": 10, "password": "excluded"}))
    assert _provider(f) == {"free": 10}


async def test_storage_detail_not_org_admin_by_default(db_session):
    from sentinelwatch_backend.storage import storage_status

    with pytest.raises(HTTPException) as denied:
        await storage_status(SimpleNamespace(id="unlisted"), db_session)
    assert denied.value.status_code == 403


async def test_sqlite_file_worker_exclusion(tmp_path):
    from sqlalchemy.ext.asyncio import async_sessionmaker

    url = "sqlite+aiosqlite:///" + (tmp_path / "isolated.db").as_posix()
    engines = [create_async_engine(url) for _ in range(2)]
    try:
        async with r._lease(async_sessionmaker(engines[0])) as first:
            assert first
            async with r._lease(async_sessionmaker(engines[1])) as second:
                assert not second
        async with r._lease(async_sessionmaker(engines[1])) as recovered:
            assert recovered
    finally:
        for engine in engines:
            await engine.dispose()
