"""Snapshot-window, inventory, export and investigation regression tests.

These cover the multi-endpoint AND bug in ``_latest_snapshot_window`` and the
completed-snapshot semantics added for services/processes.
"""

from __future__ import annotations

import csv
import io
import os
from datetime import datetime, timedelta, timezone
from typing import Iterable

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from sentinelwatch_backend.api.deps import get_current_analyst, get_current_organization
from sentinelwatch_backend.api.v1.telemetry import (
    SNAPSHOT_BOUNDARY_TOLERANCE_SECONDS,
    _latest_snapshot_window,
)
from sentinelwatch_backend.config import BackendConfig
from sentinelwatch_backend.database import Base, get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import (
    Agent,
    Organization,
    ProcessTelemetry,
    ServiceTelemetry,
    User,
)
from sentinelwatch_backend.models.agent import AgentStatus
from sentinelwatch_backend.models.user import UserRole, UserStatus


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _agent(agent_id: str, org_id: str, hostname: str) -> Agent:
    return Agent(
        id=agent_id,
        organization_id=org_id,
        hostname=hostname,
        machine_guid=f"machine-{agent_id}",
        os_version="Windows 11",
        agent_version="test",
        status=AgentStatus.ONLINE,
    )


def _process(
    row_id: str,
    agent_id: str,
    collected_at: datetime,
    pid: int,
    name: str,
    *,
    terminated_at: datetime | None = None,
    create_time: datetime | None = None,
    sequence: int = 1,
) -> ProcessTelemetry:
    return ProcessTelemetry(
        id=row_id,
        agent_id=agent_id,
        collected_at=collected_at,
        sequence=sequence,
        pid=pid,
        ppid=1,
        name=name,
        exe=f"C:\\Program Files\\Test\\{name}",
        username="tester",
        create_time=create_time or collected_at - timedelta(minutes=5),
        terminated_at=terminated_at,
    )


def _service(
    row_id: str,
    agent_id: str,
    collected_at: datetime,
    name: str,
    *,
    status: str = "running",
    start_type: str = "auto",
) -> ServiceTelemetry:
    return ServiceTelemetry(
        id=row_id,
        agent_id=agent_id,
        collected_at=collected_at,
        sequence=1,
        name=name,
        display_name=name.title(),
        status=status,
        start_type=start_type,
        binary_path=f"C:\\Program Files\\Test\\{name}.exe",
    )


async def _seed_tenant_rows(db: AsyncSession, rows: Iterable[object]) -> None:
    items = list(rows)
    # Insert parents before telemetry because explicit IDs do not populate the
    # ORM relationships used for flush ordering.
    db.add_all([row for row in items if isinstance(row, (Organization, User))])
    await db.commit()
    db.add_all([row for row in items if isinstance(row, Agent)])
    await db.commit()
    db.add_all([
        row for row in items
        if not isinstance(row, (Organization, User, Agent))
    ])
    await db.commit()


def _make_app(db_session: AsyncSession, viewer: User, org: Organization):
    app = create_app(BackendConfig(
        database={"url": "sqlite+aiosqlite:///:memory:"},
        server={"debug": True},
        auth={"jwt_secret": "test-secret-key-for-testing-only"},
    ))

    async def override_db():
        yield db_session

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_analyst] = lambda: viewer
    app.dependency_overrides[get_current_organization] = lambda: org
    return app


def _viewer() -> User:
    return User(
        id="viewer-a",
        username="viewer-a",
        email="viewer-a@example.test",
        password_hash="not-used",
        role=UserRole.ANALYST,
        status=UserStatus.ACTIVE,
    )


async def _get(client: AsyncClient, path: str):
    response = await client.get(path)
    assert response.status_code == 200, response.text
    return response


@pytest.mark.asyncio
async def test_two_fresh_endpoints_are_combined_with_or_and_old_snapshots_excluded(
    test_config, db_session
):
    now = _now()
    org = Organization(id="org-a", name="Org A", slug="org-a")
    org_b = Organization(id="org-b", name="Org B", slug="org-b")
    viewer = _viewer()
    rows = [
        org,
        org_b,
        viewer,
        _agent("agent-a", org.id, "endpoint-a"),
        _agent("agent-b", org.id, "endpoint-b"),
        # Current completed snapshot on both endpoints (same timestamp window).
        _process("pa-1", "agent-a", now - timedelta(seconds=8), 100, "a-one.exe"),
        _process("pa-2", "agent-a", now - timedelta(seconds=8), 101, "a-two.exe"),
        _process("pb-1", "agent-b", now - timedelta(seconds=6), 200, "b-one.exe"),
        # Historical snapshot older than the 15-second boundary tolerance.
        _process(
            "pa-old", "agent-a", now - timedelta(seconds=60), 999, "a-old.exe",
            terminated_at=now - timedelta(seconds=58),
        ),
        _service("sa-1", "agent-a", now - timedelta(seconds=8), "ServiceA1"),
        _service("sa-2", "agent-a", now - timedelta(seconds=8), "ServiceA2"),
        _service("sb-1", "agent-b", now - timedelta(seconds=6), "ServiceB1"),
        _service(
            "sa-old", "agent-a", now - timedelta(seconds=60), "OldService",
            status="stopped", start_type="disabled",
        ),
        # Cross-tenant endpoint whose fresh data must never be returned.
        _agent("agent-foreign", "org-b", "endpoint-foreign"),
        _process("pf-1", "agent-foreign", now - timedelta(seconds=4), 300, "foreign.exe"),
        _service("sf-1", "agent-foreign", now - timedelta(seconds=4), "ForeignService"),
    ]
    await _seed_tenant_rows(db_session, rows)

    app = _make_app(db_session, viewer, org)
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            processes = (await _get(client, "/api/v1/telemetry/processes?limit=100")).json()
            assert processes["total"] == 3
            assert {p["name"] for p in processes["data"]} == {
                "a-one.exe", "a-two.exe", "b-one.exe",
            }
            assert processes["is_stale"] is False
            assert processes["reporting_agents"] == 2

            services = (await _get(client, "/api/v1/telemetry/services?limit=100")).json()
            assert services["total"] == 3
            assert {s["name"] for s in services["data"]} == {
                "ServiceA1", "ServiceA2", "ServiceB1",
            }
            assert services["is_stale"] is False
            assert services["reporting_agents"] == 2
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_three_or_more_fresh_endpoints_and_pagination_sorting(
    test_config, db_session
):
    now = _now()
    org = Organization(id="org-a", name="Org A", slug="org-a")
    viewer = _viewer()
    rows = [org, viewer]
    for index in range(4):
        agent_id = f"agent-{index}"
        rows.append(_agent(agent_id, org.id, f"endpoint-{index}"))
        for item in range(2):
            rows.append(
                _process(
                    f"p-{index}-{item}",
                    agent_id,
                    now - timedelta(seconds=5),
                    pid=1000 + index * 10 + item,
                    name=f"proc-{index}-{item}.exe",
                )
            )
        rows.append(_service(f"s-{index}-0", agent_id, now - timedelta(seconds=5), f"svc-{index}-a"))
        rows.append(_service(f"s-{index}-1", agent_id, now - timedelta(seconds=5), f"svc-{index}-b"))
    await _seed_tenant_rows(db_session, rows)

    app = _make_app(db_session, viewer, org)
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            processes = (await _get(client, "/api/v1/telemetry/processes?limit=100")).json()
            assert processes["reporting_agents"] == 4
            assert processes["total"] == 8

            first = (await _get(
                client, "/api/v1/telemetry/processes?limit=3&page=1&sort=pid&order=asc"
            )).json()
            second = (await _get(
                client, "/api/v1/telemetry/processes?limit=3&page=2&sort=pid&order=asc"
            )).json()
            third = (await _get(
                client, "/api/v1/telemetry/processes?limit=3&page=3&sort=pid&order=asc"
            )).json()
            assert first["total_pages"] == 3
            assert [p["pid"] for p in first["data"]] == [1000, 1001, 1010]
            assert [p["pid"] for p in second["data"]] == [1011, 1020, 1021]
            assert [p["pid"] for p in third["data"]] == [1030, 1031]

            services = (await _get(
                client, "/api/v1/telemetry/services?limit=3&page=2&sort=name&order=asc"
            )).json()
            assert services["reporting_agents"] == 4
            assert services["total"] == 8
            assert services["total_pages"] == 3
            assert len(services["data"]) == 3
            assert services["page"] == 2

            csv_processes = await _get(client, "/api/v1/telemetry/processes/export")
            rows_csv = list(csv.reader(io.StringIO(csv_processes.text)))
            assert rows_csv[0][0] == "Collected At"
            exported_names = {row[4] for row in rows_csv[1:]}
            assert len(rows_csv) - 1 == 8
            assert "proc-0-0.exe" in exported_names
            assert "proc-3-1.exe" in exported_names

            csv_services = await _get(client, "/api/v1/telemetry/services/export")
            service_rows = list(csv.reader(io.StringIO(csv_services.text)))
            assert service_rows[0][0] == "Endpoint"
            assert len(service_rows) - 1 == 8
            assert {row[1] for row in service_rows[1:]} == {
                f"svc-{index}-{suffix}" for index in range(4) for suffix in ("a", "b")
            }
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_one_fresh_and_one_stale_endpoint_hides_stale_rows_only(
    test_config, db_session
):
    now = _now()
    org = Organization(id="org-a", name="Org A", slug="org-a")
    viewer = _viewer()
    await _seed_tenant_rows(db_session, [
        org, viewer,
        _agent("fresh", org.id, "fresh-host"),
        _agent("stale", org.id, "stale-host"),
        _process("p-fresh", "fresh", now - timedelta(seconds=10), 1, "fresh.exe"),
        _process("p-stale", "stale", now - timedelta(seconds=301), 2, "stale.exe"),
        _service("s-fresh", "fresh", now - timedelta(seconds=10), "FreshService"),
        _service("s-stale", "stale", now - timedelta(seconds=301), "StaleService"),
    ])
    app = _make_app(db_session, viewer, org)
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            processes = (await _get(client, "/api/v1/telemetry/processes?limit=100")).json()
            assert processes["total"] == 1
            assert [p["name"] for p in processes["data"]] == ["fresh.exe"]
            assert processes["is_stale"] is False
            assert processes["reporting_agents"] == 1
            assert processes["stale_agents"] == 1

            services = (await _get(client, "/api/v1/telemetry/services?limit=100")).json()
            assert services["total"] == 1
            assert [s["name"] for s in services["data"]] == ["FreshService"]
            assert services["stale_agents"] == 1
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_all_endpoints_stale_returns_empty_inventory_and_csv_header_only(
    test_config, db_session
):
    now = _now()
    org = Organization(id="org-a", name="Org A", slug="org-a")
    viewer = _viewer()
    await _seed_tenant_rows(db_session, [
        org, viewer,
        _agent("stale-1", org.id, "stale-1"),
        _agent("stale-2", org.id, "stale-2"),
        _process("p1", "stale-1", now - timedelta(seconds=400), 1, "old.exe"),
        _process("p2", "stale-2", now - timedelta(seconds=500), 2, "older.exe"),
        _service("s1", "stale-1", now - timedelta(seconds=400), "OldService"),
    ])
    app = _make_app(db_session, viewer, org)
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            processes = (await _get(client, "/api/v1/telemetry/processes?limit=100")).json()
            assert processes["total"] == 0
            assert processes["data"] == []
            assert processes["is_stale"] is True
            assert processes["reporting_agents"] == 0
            assert processes["stale_agents"] == 2

            services = (await _get(client, "/api/v1/telemetry/services?limit=100")).json()
            assert services["total"] == 0
            assert services["data"] == []
            assert services["is_stale"] is True

            csv_processes = await _get(client, "/api/v1/telemetry/processes/export")
            assert len(list(csv.reader(io.StringIO(csv_processes.text)))) == 1
            csv_services = await _get(client, "/api/v1/telemetry/services/export")
            assert len(list(csv.reader(io.StringIO(csv_services.text)))) == 1
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_explicit_endpoint_filter_and_cross_tenant_filter(
    test_config, db_session
):
    now = _now()
    org = Organization(id="org-a", name="Org A", slug="org-a")
    org_b = Organization(id="org-b", name="Org B", slug="org-b")
    viewer = _viewer()
    await _seed_tenant_rows(db_session, [
        org, org_b, viewer,
        _agent("agent-a", org.id, "endpoint-a"),
        _agent("agent-b", org.id, "endpoint-b"),
        _agent("agent-other", "org-b", "endpoint-other"),
        _process("pa", "agent-a", now - timedelta(seconds=5), 10, "a.exe"),
        _process("pb", "agent-b", now - timedelta(seconds=5), 20, "b.exe"),
        _process("po", "agent-other", now - timedelta(seconds=5), 30, "other.exe"),
        _service("sa", "agent-a", now - timedelta(seconds=5), "SvcA"),
        _service("sb", "agent-b", now - timedelta(seconds=5), "SvcB"),
        _service("so", "agent-other", now - timedelta(seconds=5), "SvcOther"),
    ])
    app = _make_app(db_session, viewer, org)
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            selected_processes = (await _get(
                client, "/api/v1/telemetry/processes?agent_id=agent-b&limit=100"
            )).json()
            assert selected_processes["total"] == 1
            assert [p["name"] for p in selected_processes["data"]] == ["b.exe"]
            assert selected_processes["reporting_agents"] == 1

            selected_services = (await _get(
                client, "/api/v1/telemetry/services?agent_id=agent-b&limit=100"
            )).json()
            assert selected_services["total"] == 1
            assert [s["name"] for s in selected_services["data"]] == ["SvcB"]
            assert selected_services["reporting_agents"] == 1

            foreign_processes = (await _get(
                client, "/api/v1/telemetry/processes?agent_id=agent-other&limit=100"
            )).json()
            assert foreign_processes["total"] == 0
            assert foreign_processes["data"] == []

            foreign_services = (await _get(
                client, "/api/v1/telemetry/services?agent_id=agent-other&limit=100"
            )).json()
            assert foreign_services["total"] == 0
            assert foreign_services["data"] == []
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_process_termination_and_service_deduplication_in_same_window(
    test_config, db_session
):
    now = _now()
    org = Organization(id="org-a", name="Org A", slug="org-a")
    viewer = _viewer()
    create_time = now - timedelta(minutes=3)
    await _seed_tenant_rows(db_session, [
        org, viewer,
        _agent("agent-a", org.id, "endpoint-a"),
        # Active process plus a newer termination record for the same PID.
        _process("active", "agent-a", now - timedelta(seconds=6), 500, "alive.exe", create_time=create_time),
        _process(
            "terminated", "agent-a", now - timedelta(seconds=2), 500, "alive.exe",
            create_time=create_time, terminated_at=now - timedelta(seconds=2),
        ),
        # Another process terminated before this snapshot: must stay excluded.
        _process(
            "gone", "agent-a", now - timedelta(seconds=4), 501, "gone.exe",
            create_time=create_time, terminated_at=now - timedelta(seconds=4),
        ),
        # Two service rows for the same endpoint/service inside one completed
        # snapshot window (legacy per-record timestamps). Latest row must win.
        _service("svc-dup-old", "agent-a", now - timedelta(seconds=12), "SharedSvc", status="stopped"),
        _service("svc-dup-new", "agent-a", now - timedelta(seconds=3), "SharedSvc", status="running"),
    ])
    app = _make_app(db_session, viewer, org)
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            processes = (await _get(client, "/api/v1/telemetry/processes?limit=100")).json()
            assert processes["total"] == 1
            item = processes["data"][0]
            assert item["id"] == "active"
            assert item["terminated_at"] is None
            assert item["pid"] == 500

            exported = await _get(client, "/api/v1/telemetry/processes/export")
            exported_rows = list(csv.reader(io.StringIO(exported.text)))
            assert [row[4] for row in exported_rows[1:]] == ["alive.exe"]

            services = (await _get(client, "/api/v1/telemetry/services?limit=100")).json()
            assert services["total"] == 1
            assert services["data"][0]["id"] == "svc-dup-new"
            assert services["data"][0]["status"] == "running"

            exported_services = await _get(client, "/api/v1/telemetry/services/export")
            service_rows = list(csv.reader(io.StringIO(exported_services.text)))
            assert len(service_rows) == 2
            assert service_rows[1][1] == "SharedSvc"
            assert service_rows[1][3] == "running"
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_snapshot_boundary_tolerance_is_fifteen_seconds():
    assert SNAPSHOT_BOUNDARY_TOLERANCE_SECONDS == 15

    class FakeResult:
        def __init__(self, rows):
            self._rows = rows

        def all(self):
            return self._rows

    class FakeDb:
        def __init__(self, rows):
            self._rows = rows

        async def execute(self, statement):
            return FakeResult([(agent, ts, None) for agent, ts in self._rows])

    now = _now()
    fake_db = FakeDb([("agent-a", now - timedelta(seconds=5)), ("agent-b", now - timedelta(seconds=4))])
    snapshot_filters, _, is_stale, reporting, stale = await _latest_snapshot_window(
        fake_db, ProcessTelemetry, "org-a"
    )
    assert is_stale is False
    assert reporting == 2
    assert stale == 0
    assert len(snapshot_filters) == 1

    compiled = str(snapshot_filters[0].compile(dialect=postgresql.dialect()))
    assert " OR " in compiled
    assert "process_telemetry.agent_id = %(agent_id_1)s" in compiled
    assert "process_telemetry.agent_id = %(agent_id_2)s" in compiled
    assert "process_telemetry.agent_id = %(agent_id_1)s AND " not in compiled.replace(
        "process_telemetry.agent_id = %(agent_id_1)s AND process_telemetry.collected_at",
        "",
    )
    # PostgreSQL compiles the relaxed collected_at boundary with parameters.
    assert "process_telemetry.collected_at >=" in compiled

    # No fresh endpoints compiles to false(), not an unfiltered scan.
    fake_db_stale = FakeDb([("agent-a", now - timedelta(seconds=301))])
    stale_filters, _, stale_flag, reporting, stale_count = await _latest_snapshot_window(
        fake_db_stale, ServiceTelemetry, "org-a"
    )
    assert stale_flag is True
    assert reporting == 0
    assert stale_count == 1
    assert "false" in str(stale_filters[0].compile(dialect=postgresql.dialect())).lower()


@pytest.mark.asyncio
@pytest.mark.skipif(
    not os.environ.get("SENTINELWATCH_TEST_POSTGRES_URL"),
    reason="Set SENTINELWATCH_TEST_POSTGRES_URL to an async PostgreSQL URL to run live multi-endpoint SQL tests",
)
async def test_postgresql_runtime_snapshot_window_when_configured():
    url = os.environ["SENTINELWATCH_TEST_POSTGRES_URL"]
    if url.startswith("postgresql://"):
        url = url.replace("postgresql://", "postgresql+asyncpg://", 1)
    from sentinelwatch_backend.security.database_isolation import (
        assert_safe_cleanup_target,
        verify_test_database_identity,
    )

    assert_safe_cleanup_target(url)
    engine = create_async_engine(url)
    now = _now()
    org_id = f"pg-org-{int(now.timestamp())}"
    agent_a = f"pg-agent-a-{int(now.timestamp())}"
    agent_b = f"pg-agent-b-{int(now.timestamp())}"
    try:
        async with engine.begin() as conn:
            await verify_test_database_identity(conn, url)
            await conn.run_sync(Base.metadata.create_all)
        factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        async with factory() as session:
            session.add_all([
                Organization(id=org_id, name="PG Org", slug=org_id),
                _agent(agent_a, org_id, "pg-a"),
                _agent(agent_b, org_id, "pg-b"),
                _process(f"{agent_a}-p", agent_a, now - timedelta(seconds=5), 1, "pg-a.exe"),
                _process(f"{agent_b}-p", agent_b, now - timedelta(seconds=4), 2, "pg-b.exe"),
                _service(f"{agent_a}-s", agent_a, now - timedelta(seconds=5), "pg-a-svc"),
                _service(f"{agent_b}-s", agent_b, now - timedelta(seconds=4), "pg-b-svc"),
            ])
            await session.commit()

            process_filters, _, stale, reporting, _ = await _latest_snapshot_window(
                session, ProcessTelemetry, org_id
            )
            assert stale is False and reporting == 2
            process_rows = (await session.execute(
                select(ProcessTelemetry.name).where(
                    ProcessTelemetry.agent_id.in_(
                        select(Agent.id).where(Agent.organization_id == org_id)
                    ),
                    *process_filters,
                )
            )).scalars().all()
            assert set(process_rows) == {"pg-a.exe", "pg-b.exe"}

            service_filters, _, _, _, _ = await _latest_snapshot_window(
                session, ServiceTelemetry, org_id
            )
            service_rows = (await session.execute(
                select(ServiceTelemetry.name).where(
                    ServiceTelemetry.agent_id.in_(
                        select(Agent.id).where(Agent.organization_id == org_id)
                    ),
                    *service_filters,
                )
            )).scalars().all()
            assert set(service_rows) == {"pg-a-svc", "pg-b-svc"}
    finally:
        async with engine.begin() as conn:
            await verify_test_database_identity(conn, url)
            await conn.execute(text("DELETE FROM process_telemetry WHERE agent_id IN (:a, :b)"), {"a": agent_a, "b": agent_b})
            await conn.execute(text("DELETE FROM service_telemetry WHERE agent_id IN (:a, :b)"), {"a": agent_a, "b": agent_b})
            await conn.execute(text("DELETE FROM agents WHERE id IN (:a, :b)"), {"a": agent_a, "b": agent_b})
            await conn.execute(text("DELETE FROM organizations WHERE id = :o"), {"o": org_id})
        await engine.dispose()



@pytest.mark.asyncio
async def test_newest_inventory_before_pagination_and_numeric_search(test_config, db_session):
    now = _now() - timedelta(seconds=35)
    org = Organization(id="org-a", name="Org A", slug="org-a")
    viewer = _viewer()
    rows = [org, viewer, _agent("agent-a", org.id, "endpoint-a")]
    for slot, name in enumerate(("alpha.exe", "zed.exe")):
        process = _process(f"p{slot}", "agent-a", now, 101 + slot, name,
                           create_time=now - timedelta(seconds=80 - slot * 70))
        process.snapshot_complete = True
        process.snapshot_slot = slot
        rows.append(process)
    for scan in range(4):
        for slot, name in enumerate(("Alpha", "Bravo", "Zulu")):
            state = "stopped" if slot and scan >= 3 - slot or scan == 3 else "running"
            service = _service(f"s{scan}-{slot}", "agent-a",
                               now - timedelta(seconds=30 * (2 - scan)), name, status=state)
            service.snapshot_complete = scan < 3
            service.snapshot_slot = slot
            rows.append(service)
    await _seed_tenant_rows(db_session, rows)
    app = _make_app(db_session, viewer, org)
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            path = "/api/v1/telemetry/processes?sort=create_time&order=desc&limit=1"
            assert (await _get(client, path)).json()["data"][0]["pid"] == 102
            assert (await _get(client, path + "&search=101")).json()["data"][0]["pid"] == 101
            services = "/api/v1/telemetry/services?sort=changed_at&order=desc"
            data = (await _get(client, services)).json()["data"]
            assert [row["name"] for row in data] == ["Bravo", "Zulu", "Alpha"]
            assert data[0]["changed_at"] and data[1]["changed_at"]
            assert data[2]["changed_at"] is None
            assert (await _get(client, services + "&limit=1&page=2")).json()["data"][0]["name"] == "Zulu"
    finally:
        app.dependency_overrides.clear()
