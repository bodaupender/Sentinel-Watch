"""Phase 8: server-side tenant isolation across list and object endpoints."""

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from httpx import ASGITransport, AsyncClient

from sentinelwatch_backend.api.deps import (
    get_current_analyst,
    get_current_organization,
    get_current_user,
)
from sentinelwatch_backend.database import get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import (
    Agent,
    Alert,
    AuditLog,
    Organization,
    ProcessTelemetry,
)
from sentinelwatch_backend.models.agent import AgentStatus
from sentinelwatch_backend.models.audit import AuditActorType, AuditResult


def _agent(agent_id, organization_id):
    now = datetime.now(timezone.utc)
    return Agent(
        id=agent_id,
        organization_id=organization_id,
        hostname=f"host-{agent_id}",
        machine_guid=f"guid-{agent_id}",
        os_version="Windows 11",
        agent_version="test",
        status=AgentStatus.ONLINE,
        last_seen=now,
        last_heartbeat=now,
    )


@pytest.fixture()
async def two_tenant_rows(db_session):
    now = datetime.now(timezone.utc)
    # Parents first: with ``PRAGMA foreign_keys=ON`` (WP-06 / SW-214) a single
    # add_all() cannot rely on insertion order for rows joined only by a plain
    # foreign-key column.
    db_session.add_all(
        [
            Organization(id="org-a", name="Org A", slug="org-a"),
            Organization(id="org-b", name="Org B", slug="org-b"),
            _agent("agent-a", "org-a"),
            _agent("agent-b", "org-b"),
        ]
    )
    await db_session.flush()
    db_session.add_all(
        [
            Alert(
                id="alert-a",
                agent_id="agent-a",
                severity="high",
                status="new",
                summary="Alert owned by tenant A",
            ),
            Alert(
                id="alert-b",
                agent_id="agent-b",
                severity="critical",
                status="new",
                summary="Alert owned by tenant B",
            ),
            AuditLog(
                id="audit-a",
                organization_id="org-a",
                actor_type=AuditActorType.USER,
                actor_id="user-a",
                action="alert.triage",
                result=AuditResult.SUCCESS,
            ),
            AuditLog(
                id="audit-b",
                organization_id="org-b",
                actor_type=AuditActorType.USER,
                actor_id="user-b",
                action="alert.resolve",
                result=AuditResult.SUCCESS,
            ),
            ProcessTelemetry(
                id="process-a",
                agent_id="agent-a",
                collected_at=now,
                sequence=1,
                pid=100,
                ppid=1,
                name="process-a.exe",
            ),
            ProcessTelemetry(
                id="process-b",
                agent_id="agent-b",
                collected_at=now,
                sequence=1,
                pid=200,
                ppid=1,
                name="process-b.exe",
            ),
        ]
    )
    await db_session.commit()
    return db_session


async def _client_for_org(db_session, test_config):
    organization = Organization(id="org-a", name="Org A", slug="org-a")
    app = create_app(test_config)

    async def override_db():
        yield db_session

    app.dependency_overrides[get_db] = override_db
    analyst = SimpleNamespace(id="user-a", username="analyst-a")
    app.dependency_overrides[get_current_user] = lambda: analyst
    app.dependency_overrides[get_current_analyst] = lambda: analyst
    app.dependency_overrides[get_current_organization] = lambda: organization
    return app


@pytest.mark.asyncio
async def test_cross_tenant_objects_are_invisible_and_not_found(
    two_tenant_rows, test_config
):
    app = await _client_for_org(two_tenant_rows, test_config)
    try:
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Agents: list + detail
            agents = (await client.get("/api/v1/agents")).json()
            assert [row["id"] for row in agents["data"]] == ["agent-a"]
            assert (await client.get("/api/v1/agents/agent-b")).status_code == 404

            # Alerts: list + detail + evidence
            alerts = (await client.get("/api/v1/alerts")).json()
            assert [row["id"] for row in alerts["data"]] == ["alert-a"]
            assert (await client.get("/api/v1/alerts/alert-b")).status_code == 404
            assert (
                await client.get("/api/v1/alerts/alert-b/evidence")
            ).status_code == 404

            # Audit: list + detail
            audit = (await client.get("/api/v1/audit")).json()
            assert [row["id"] for row in audit["data"]] == ["audit-a"]
            assert (await client.get("/api/v1/audit/audit-b")).status_code == 404

            # Telemetry: a foreign agent_id cannot widen the tenant filter.
            processes = (
                await client.get("/api/v1/telemetry/processes?agent_id=agent-b")
            ).json()
            assert processes["total"] == 0
            assert processes["data"] == []

            # Reports are tenant-scoped too.
            endpoints = (await client.get("/api/v1/reports/endpoints")).json()
            assert endpoints["total_endpoints"] == 1
            assert endpoints["enrolled_endpoints"] == 0
            assert endpoints["by_status"].get("online") == 1

            alert_report = (await client.get("/api/v1/reports/alerts")).json()
            assert alert_report["total_alerts"] == 1
            assert alert_report["by_agent"] == {"host-agent-a": 1}
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_foreign_alert_cannot_be_triaged_or_resolved(
    two_tenant_rows, test_config
):
    app = await _client_for_org(two_tenant_rows, test_config)
    try:
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            triage = await client.post(
                "/api/v1/alerts/alert-b/triage",
                json={"status": "investigating", "notes": "cross-tenant attempt"},
            )
            resolve = await client.post(
                "/api/v1/alerts/alert-b/resolve",
                json={"resolution": "true_positive", "notes": "cross-tenant attempt"},
            )

            assert triage.status_code == 404
            assert resolve.status_code == 404
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_bulk_triage_ignores_foreign_ids(two_tenant_rows, test_config):
    app = await _client_for_org(two_tenant_rows, test_config)
    try:
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            mixed = await client.post(
                "/api/v1/alerts/bulk/triage",
                json={"alert_ids": ["alert-a", "alert-b"], "status": "triaged"},
            )
            # A request that names a foreign alert is rejected outright; it must
            # not partially mutate the caller's own alert either.
            assert mixed.status_code == 404

            own = await client.post(
                "/api/v1/alerts/bulk/triage",
                json={"alert_ids": ["alert-a"], "status": "investigating"},
            )
            assert own.status_code == 200
            assert [row["id"] for row in own.json()] == ["alert-a"]
    finally:
        app.dependency_overrides.clear()
