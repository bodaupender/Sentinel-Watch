"""WP-06 sub-task 2 (SW-102 / SW-212): authenticated cross-tenant matrix.

Every probe authenticates as a real user of tenant A (login over the app, no
dependency overrides for identity or tenant resolution), then asks for tenant
B's objects and identifiers. This exercises both layers: the membership-scoped
organisation dependency and the query-level tenant filters of each endpoint.

Resources covered (roadmap wording -> endpoint): telemetry (processes,
services, startup, event logs, CSV exports), rules, reports (alerts, endpoints,
CSV), audit (list, detail, CSV), tokens (enrollment tokens), settings (the
organisation-admin surface: members and organisation listing; there is no
separate settings resource in this API).
"""

from datetime import datetime, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from sentinelwatch_backend.auth import hash_password
from sentinelwatch_backend.config import BackendConfig, set_config
from sentinelwatch_backend.database import Base, get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import (
    Agent,
    Alert,
    AuditLog,
    EnrollmentToken,
    EventLogEntry,
    Organization,
    OrganizationMembership,
    OrganizationRole,
    ProcessTelemetry,
    Rule,
    ServiceTelemetry,
    StartupInventory,
    User,
)
from sentinelwatch_backend.models.agent import AgentStatus
from sentinelwatch_backend.models.audit import AuditActorType, AuditResult
from sentinelwatch_backend.models.detection_rule import RuleSeverity, RuleStatus
from sentinelwatch_backend.models.enrollment_token import EnrollmentTokenStatus
from sentinelwatch_backend.models.user import UserRole, UserStatus

PASSWORD = "Unit-Test-Only-Password-2026!"


def _agent(agent_id: str, org_id: str) -> Agent:
    return Agent(
        id=agent_id,
        organization_id=org_id,
        hostname=f"host-{agent_id}",
        machine_guid=f"guid-{agent_id}",
        os_version="Windows 11",
        agent_version="test",
        status=AgentStatus.ONLINE,
    )


@pytest_asyncio.fixture()
async def tenant_env(tmp_path):
    config = BackendConfig(
        database={"url": f"sqlite+aiosqlite:///{tmp_path / 'wp06-matrix.db'}"},
        server={"debug": True},
        auth={"jwt_secret": "test-only-jwt-secret-not-for-production-2026"},
        rate_limiting={"enabled": False},
    )
    set_config(config)

    engine = create_async_engine(config.database.url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    now = datetime.now(timezone.utc)
    org_a = Organization(id="org-a", name="Tenant A", slug="tenant-a")
    org_b = Organization(id="org-b", name="Tenant B", slug="tenant-b")
    user_a = User(
        id="user-a", username="matrix-a", email="a@example.test",
        password_hash=hash_password(PASSWORD), role=UserRole.ADMIN,
        status=UserStatus.ACTIVE,
    )
    user_b = User(
        id="user-b", username="matrix-b", email="b@example.test",
        password_hash=hash_password(PASSWORD), role=UserRole.ADMIN,
        status=UserStatus.ACTIVE,
    )
    async with factory() as session:
        session.add_all(
            [
                org_a, org_b, user_a, user_b,
                OrganizationMembership(
                    id="membership-a", organization_id="org-a",
                    user_id="user-a", role=OrganizationRole.OWNER,
                ),
                OrganizationMembership(
                    id="membership-b", organization_id="org-b",
                    user_id="user-b", role=OrganizationRole.OWNER,
                ),
                _agent("agent-a", "org-a"),
                _agent("agent-b", "org-b"),
                ProcessTelemetry(
                    id="process-a", agent_id="agent-a", collected_at=now, sequence=1,
                    pid=100, ppid=1, name="process-a.exe", create_time=now,
                ),
                ProcessTelemetry(
                    id="process-b", agent_id="agent-b", collected_at=now, sequence=1,
                    pid=200, ppid=1, name="process-b.exe", create_time=now,
                ),
                ServiceTelemetry(
                    id="service-a", agent_id="agent-a", collected_at=now, sequence=1,
                    name="service-a", status="running", start_type="auto",
                ),
                ServiceTelemetry(
                    id="service-b", agent_id="agent-b", collected_at=now, sequence=1,
                    name="service-b", status="running", start_type="auto",
                ),
                StartupInventory(
                    id="startup-a", agent_id="agent-a", collected_at=now, sequence=1,
                    source="registry", name="startup-a",
                ),
                StartupInventory(
                    id="startup-b", agent_id="agent-b", collected_at=now, sequence=1,
                    source="registry", name="startup-b",
                ),
                EventLogEntry(
                    id="event-a", agent_id="agent-a", collected_at=now, sequence=1,
                    event_id=4688, record_id=1, source="Security", level="Information",
                    computer="host-agent-a", message="tenant A event",
                    event_timestamp=now,
                ),
                EventLogEntry(
                    id="event-b", agent_id="agent-b", collected_at=now, sequence=1,
                    event_id=4688, record_id=2, source="Security", level="Information",
                    computer="host-agent-b", message="tenant B event",
                    event_timestamp=now,
                ),
                Alert(
                    id="alert-a", agent_id="agent-a", severity="high", status="new",
                    summary="Tenant A alert",
                ),
                Alert(
                    id="alert-b", agent_id="agent-b", severity="critical", status="new",
                    summary="Tenant B alert",
                ),
                AuditLog(
                    id="audit-a", organization_id="org-a", actor_type=AuditActorType.USER,
                    actor_id="user-a", actor_name="matrix-a", action="rule.update",
                    result=AuditResult.SUCCESS,
                ),
                AuditLog(
                    id="audit-b", organization_id="org-b", actor_type=AuditActorType.USER,
                    actor_id="user-b", actor_name="matrix-b", action="rule.update",
                    result=AuditResult.SUCCESS,
                ),
                Rule(
                    id="rule-a", organization_id="org-a", name="rule-a",
                    display_name="Rule A", description="tenant A rule",
                    rule_type="condition", condition="pid > 0",
                    severity=RuleSeverity.MEDIUM, status=RuleStatus.ACTIVE,
                    mitre_techniques=[], mitre_tactics=[], tags=[],
                ),
                Rule(
                    id="rule-b", organization_id="org-b", name="rule-b",
                    display_name="Rule B", description="tenant B rule",
                    rule_type="condition", condition="pid > 0",
                    severity=RuleSeverity.MEDIUM, status=RuleStatus.ACTIVE,
                    mitre_techniques=[], mitre_tactics=[], tags=[],
                ),
                EnrollmentToken(
                    id="token-a", organization_id="org-a",
                    token_hash=EnrollmentToken.hash_token("wp06-token-a"),
                    token_prefix="wp06toke", name="Token A",
                    status=EnrollmentTokenStatus.ACTIVE, max_uses=5,
                    created_by="matrix-a",
                ),
                EnrollmentToken(
                    id="token-b", organization_id="org-b",
                    token_hash=EnrollmentToken.hash_token("wp06-token-b"),
                    token_prefix="wp06toke", name="Token B",
                    status=EnrollmentTokenStatus.ACTIVE, max_uses=5,
                    created_by="matrix-b",
                ),
            ]
        )
        await session.commit()

    app = create_app(config)

    async def override_db():
        async with factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_db

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        login = await client.post(
            "/api/v1/auth/login", data={"username": "matrix-a", "password": PASSWORD}
        )
        assert login.status_code == 200, login.text
        token = login.json()["access_token"]

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
        headers={"Authorization": f"Bearer {token}"},
    ) as authorized:
        yield authorized, factory

    app.dependency_overrides.clear()
    await engine.dispose()
    set_config(None)


@pytest.mark.asyncio
async def test_telemetry_is_tenant_scoped(tenant_env):
    client, _ = tenant_env

    processes = (await client.get("/api/v1/telemetry/processes?limit=100")).json()
    assert processes["total"] == 1
    assert [row["name"] for row in processes["data"]] == ["process-a.exe"]
    assert (await client.get("/api/v1/telemetry/processes/process-b")).status_code == 404

    services = (await client.get("/api/v1/telemetry/services?limit=100")).json()
    assert [row["name"] for row in services["data"]] == ["service-a"]
    assert (await client.get("/api/v1/telemetry/services/service-b")).status_code == 404

    startup = (await client.get("/api/v1/telemetry/startup")).json()
    assert [row["name"] for row in startup] == ["startup-a"]
    assert (await client.get("/api/v1/telemetry/startup/startup-b")).status_code == 404

    events = (await client.get("/api/v1/telemetry/events?limit=100")).json()
    assert events["total"] == 1
    assert [row["id"] for row in events["data"]] == ["event-a"]
    assert (await client.get("/api/v1/telemetry/events/event-b")).status_code == 404

    # A caller-supplied foreign agent id cannot widen the tenant filter.
    foreign_filtered = (
        await client.get("/api/v1/telemetry/events?agent_id=agent-b")
    ).json()
    assert foreign_filtered["total"] == 0


@pytest.mark.asyncio
async def test_telemetry_exports_do_not_contain_foreign_rows(tenant_env):
    client, _ = tenant_env

    process_csv = await client.get("/api/v1/telemetry/processes/export")
    assert process_csv.status_code == 200
    assert "process-a.exe" in process_csv.text
    assert "process-b.exe" not in process_csv.text

    service_csv = await client.get("/api/v1/telemetry/services/export")
    assert service_csv.status_code == 200
    assert "service-a" in service_csv.text
    assert "service-b" not in service_csv.text


@pytest.mark.asyncio
async def test_rules_are_tenant_scoped_for_reads_and_writes(tenant_env):
    client, factory = tenant_env

    listing = (await client.get("/api/v1/rules")).json()
    assert [row["id"] for row in listing["data"]] == ["rule-a"]
    assert (await client.get("/api/v1/rules/rule-a")).status_code == 200
    assert (await client.get("/api/v1/rules/rule-b")).status_code == 404

    update = await client.put("/api/v1/rules/rule-b", json={"display_name": "hijacked"})
    assert update.status_code == 404
    delete = await client.delete("/api/v1/rules/rule-b")
    assert delete.status_code == 404

    async with factory() as session:
        stored = (
            await session.execute(select(Rule).where(Rule.id == "rule-b"))
        ).scalar_one()
    assert stored.display_name == "Rule B"
    assert stored.deleted_at is None


@pytest.mark.asyncio
async def test_reports_are_tenant_scoped(tenant_env):
    client, _ = tenant_env

    alerts = await client.get("/api/v1/reports/alerts")
    assert alerts.status_code == 200
    payload = alerts.json()
    assert payload["total_alerts"] == 1
    assert payload["by_agent"] == {"host-agent-a": 1}
    assert all("Tenant B" not in str(key) for key in payload["by_agent"])

    endpoints = await client.get("/api/v1/reports/endpoints")
    assert endpoints.status_code == 200
    assert endpoints.json()["total_endpoints"] == 1



@pytest.mark.asyncio
async def test_alerts_csv_export_is_tenant_scoped(tenant_env):
    client, _ = tenant_env

    export = await client.get("/api/v1/reports/alerts/export")
    assert export.status_code == 200
    assert "host-agent-a" in export.text
    assert "host-agent-b" not in export.text


@pytest.mark.asyncio
async def test_investigation_report_is_tenant_scoped(tenant_env):
    client, _ = tenant_env

    own = await client.get("/api/v1/reports/investigation/alert-a")
    assert own.status_code == 200
    foreign = await client.get("/api/v1/reports/investigation/alert-b")
    assert foreign.status_code == 404


@pytest.mark.asyncio
async def test_audit_is_tenant_scoped(tenant_env):
    client, _ = tenant_env

    listing = (await client.get("/api/v1/audit")).json()
    assert [row["id"] for row in listing["data"]] == ["audit-a"]
    assert (await client.get("/api/v1/audit/audit-b")).status_code == 404

    export = await client.get("/api/v1/audit/export/csv")
    assert export.status_code == 200
    assert "matrix-a" in export.text
    assert "matrix-b" not in export.text


@pytest.mark.asyncio
async def test_enrollment_tokens_are_tenant_scoped(tenant_env):
    client, factory = tenant_env

    listing = await client.get("/api/v1/enrollment-tokens")
    assert listing.status_code == 200
    assert [row["id"] for row in listing.json()] == ["token-a"]

    assert (await client.get("/api/v1/enrollment-tokens/token-a")).status_code == 200
    assert (await client.get("/api/v1/enrollment-tokens/token-b")).status_code == 404
    assert (
        await client.patch(
            "/api/v1/enrollment-tokens/token-b", json={"name": "hijacked"}
        )
    ).status_code == 404
    assert (
        await client.post(
            "/api/v1/enrollment-tokens/token-b/revoke", json={"reason": "x"}
        )
    ).status_code == 404
    assert (await client.delete("/api/v1/enrollment-tokens/token-b")).status_code == 404

    async with factory() as session:
        stored = (
            await session.execute(
                select(EnrollmentToken).where(EnrollmentToken.id == "token-b")
            )
        ).scalar_one()
    assert stored.name == "Token B"
    assert stored.status == EnrollmentTokenStatus.ACTIVE
    assert stored.deleted_at is None


@pytest.mark.asyncio
async def test_organization_settings_surface_is_tenant_scoped(tenant_env):
    client, factory = tenant_env

    organizations = (await client.get("/api/v1/organizations")).json()
    assert [row["id"] for row in organizations] == ["org-a"]

    assert (await client.get("/api/v1/organizations/org-a/members")).status_code == 200
    assert (await client.get("/api/v1/organizations/org-b/members")).status_code == 404
    assert (
        await client.patch(
            "/api/v1/organizations/org-b/members/user-b", json={"role": "viewer"}
        )
    ).status_code == 404
    assert (
        await client.delete("/api/v1/organizations/org-b/members/user-b")
    ).status_code == 404

    async with factory() as session:
        membership = (
            await session.execute(
                select(OrganizationMembership).where(
                    OrganizationMembership.id == "membership-b"
                )
            )
        ).scalar_one()
    assert membership.role == OrganizationRole.OWNER


@pytest.mark.asyncio
async def test_foreign_organization_header_is_rejected(tenant_env):
    client, _ = tenant_env

    response = await client.get(
        "/api/v1/rules", headers={"X-Organization-ID": "org-b"}
    )
    assert response.status_code == 403
    assert "No active organization membership" in response.text
