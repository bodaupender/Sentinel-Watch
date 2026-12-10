"""SW-215: the reports exports must use the async SQLAlchemy API.

Both exports were written against a synchronous ``Session`` while the request
dependency (``get_db``) yields an ``AsyncSession``, so every call raised
``AttributeError: 'AsyncSession' object has no attribute 'query'`` and the
endpoint answered 500. The relationship reads (``alert.agent``,
``alert.evidence``) that followed the query would also have failed, because a
lazy load cannot run on an AsyncSession outside a greenlet context.

These tests pin the corrected behaviour over HTTP and against a real
AsyncSession object.
"""

import csv
import io
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from sentinelwatch_backend.api.v1.reports import export_alerts_csv, export_investigation
from sentinelwatch_backend.auth import hash_password
from sentinelwatch_backend.config import BackendConfig, set_config
from sentinelwatch_backend.database import Base, get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import (
    Agent,
    Alert,
    AuditLog,
    Evidence,
    EventLogEntry,
    Organization,
    OrganizationMembership,
    OrganizationRole,
    User,
)
from sentinelwatch_backend.models.agent import AgentStatus
from sentinelwatch_backend.models.audit import AuditActorType, AuditResult
from sentinelwatch_backend.models.user import UserRole, UserStatus

PASSWORD = "Unit-Test-Only-Password-2026!"

CSV_COLUMNS = [
    "Alert ID", "Rule ID", "Rule Name", "Severity", "Status",
    "Agent", "Summary", "Created At", "Updated At",
    "Resolved At", "Resolution", "Assignee",
]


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


def _user(user_id: str, username: str) -> User:
    return User(
        id=user_id,
        username=username,
        email=f"{username}@example.test",
        password_hash=hash_password(PASSWORD),
        role=UserRole.ADMIN,
        status=UserStatus.ACTIVE,
    )


@pytest_asyncio.fixture()
async def reports_env(tmp_path):
    config = BackendConfig(
        database={"url": f"sqlite+aiosqlite:///{tmp_path / 'sw215-reports.db'}"},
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
    async with factory() as session:
        session.add_all(
            [
                Organization(id="org-a", name="Tenant A", slug="tenant-a"),
                Organization(id="org-b", name="Tenant B", slug="tenant-b"),
                Organization(id="org-c", name="Tenant C", slug="tenant-c"),
                _user("user-a", "sw215-a"),
                _user("user-b", "sw215-b"),
                _user("user-c", "sw215-c"),
                OrganizationMembership(
                    id="membership-a", organization_id="org-a",
                    user_id="user-a", role=OrganizationRole.OWNER,
                ),
                OrganizationMembership(
                    id="membership-b", organization_id="org-b",
                    user_id="user-b", role=OrganizationRole.OWNER,
                ),
                OrganizationMembership(
                    id="membership-c", organization_id="org-c",
                    user_id="user-c", role=OrganizationRole.OWNER,
                ),
                _agent("agent-a", "org-a"),
                _agent("agent-b", "org-b"),
                Alert(
                    id="alert-a", agent_id="agent-a", rule_id="rule-1",
                    rule_name="Suspicious Child Process", severity="high",
                    status="new", summary="Tenant A alert",
                    created_at=now, updated_at=now,
                ),
                Alert(
                    id="alert-b", agent_id="agent-b", severity="critical",
                    status="new", summary="Tenant B alert",
                    created_at=now, updated_at=now,
                ),
                Evidence(
                    id="evidence-a", alert_id="alert-a", telemetry_type="process",
                    raw_records=[{"pid": 4242, "name": "evil.exe"}],
                    collected_at=now, size_bytes=24,
                ),
                EventLogEntry(
                    id="event-a", agent_id="agent-a", collected_at=now, sequence=1,
                    event_id=4688, record_id=1, source="Security", level="Information",
                    computer="host-agent-a", message="tenant A event",
                    event_timestamp=now,
                ),
                EventLogEntry(
                    id="event-a-old", agent_id="agent-a", collected_at=now, sequence=2,
                    event_id=4624, record_id=2, source="Security", level="Information",
                    computer="host-agent-a", message="outside the +/-1h window",
                    event_timestamp=now - timedelta(hours=5),
                ),
                EventLogEntry(
                    id="event-b", agent_id="agent-b", collected_at=now, sequence=1,
                    event_id=4688, record_id=3, source="Security", level="Information",
                    computer="host-agent-b", message="tenant B event",
                    event_timestamp=now,
                ),
                AuditLog(
                    id="note-a", organization_id="org-a",
                    actor_type=AuditActorType.USER, actor_id="user-a",
                    actor_name="sw215-a", action="alert.triage",
                    resource_type="alert", resource_id="alert-a",
                    result=AuditResult.SUCCESS, timestamp=now,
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

    yield app, factory

    app.dependency_overrides.clear()
    await engine.dispose()
    set_config(None)


@asynccontextmanager
async def _client(app, username=None):
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        if username is not None:
            login = await client.post(
                "/api/v1/auth/login",
                data={"username": username, "password": PASSWORD},
            )
            assert login.status_code == 200, login.text
            client.headers["Authorization"] = f"Bearer {login.json()['access_token']}"
        yield client


@pytest.mark.asyncio
async def test_alerts_export_succeeds_and_is_tenant_scoped(reports_env):
    app, _ = reports_env

    async with _client(app, "sw215-a") as client:
        response = await client.get("/api/v1/reports/alerts/export")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert response.headers["content-disposition"].startswith(
        "attachment; filename=alerts_"
    )

    rows = list(csv.reader(io.StringIO(response.text)))
    assert rows[0] == CSV_COLUMNS
    assert len(rows) == 2  # header + the single tenant A alert
    assert rows[1][0] == "alert-a"
    assert rows[1][5] == "host-agent-a"
    assert "Tenant B alert" not in response.text
    assert "host-agent-b" not in response.text


@pytest.mark.asyncio
async def test_alerts_export_is_empty_for_tenant_without_alerts(reports_env):
    app, _ = reports_env

    async with _client(app, "sw215-c") as client:
        response = await client.get("/api/v1/reports/alerts/export")

    assert response.status_code == 200
    rows = list(csv.reader(io.StringIO(response.text)))
    assert rows == [CSV_COLUMNS]


@pytest.mark.asyncio
async def test_investigation_export_succeeds(reports_env):
    app, _ = reports_env

    async with _client(app, "sw215-a") as client:
        response = await client.get("/api/v1/reports/investigation/alert-a")

    assert response.status_code == 200
    payload = response.json()
    assert payload["alert_id"] == "alert-a"
    assert payload["alert_data"]["summary"] == "Tenant A alert"
    assert payload["alert_data"]["agent_hostname"] == "host-agent-a"
    assert payload["evidence"] == [{"pid": 4242, "name": "evil.exe"}]
    # Only the event inside the +/-1h window is returned.
    assert [event["event_id"] for event in payload["related_events"]] == [4688]
    assert [note["action"] for note in payload["investigation_notes"]] == ["alert.triage"]


@pytest.mark.asyncio
async def test_investigation_export_returns_404_for_unknown_alert(reports_env):
    app, _ = reports_env

    async with _client(app, "sw215-a") as client:
        response = await client.get("/api/v1/reports/investigation/does-not-exist")

    assert response.status_code == 404
    assert response.json()["detail"] == "Alert not found"


@pytest.mark.asyncio
async def test_reports_exports_require_authentication(reports_env):
    app, _ = reports_env

    async with _client(app) as client:
        export = await client.get("/api/v1/reports/alerts/export")
        investigation = await client.get("/api/v1/reports/investigation/alert-a")

    assert export.status_code == 401
    assert investigation.status_code == 401


@pytest.mark.asyncio
async def test_investigation_export_denies_foreign_tenant(reports_env):
    app, _ = reports_env

    async with _client(app, "sw215-a") as client:
        response = await client.get("/api/v1/reports/investigation/alert-b")

    assert response.status_code == 404


@pytest.mark.asyncio
async def test_endpoints_execute_with_a_real_async_session(reports_env):
    """Both handlers must run against AsyncSession, not a sync Session."""
    _, factory = reports_env
    organization = SimpleNamespace(id="org-a")

    async with factory() as session:
        assert isinstance(session, AsyncSession)

        csv_response = await export_alerts_csv(
            start_time=None,
            end_time=None,
            severity=None,
            status_filter=None,
            db=session,
            current_user=None,
            organization=organization,
        )
        body = b"".join([chunk async for chunk in csv_response.body_iterator]).decode()
        assert "alert-a" in body
        assert "host-agent-a" in body

        investigation = await export_investigation(
            alert_id="alert-a",
            db=session,
            current_user=None,
            organization=organization,
        )

    assert investigation["alert_data"]["agent_hostname"] == "host-agent-a"


@pytest.mark.asyncio
async def test_investigation_response_shape_is_unchanged(reports_env):
    app, _ = reports_env

    async with _client(app, "sw215-a") as client:
        payload = (await client.get("/api/v1/reports/investigation/alert-a")).json()

    assert set(payload) == {
        "alert_id", "alert_data", "evidence", "related_events",
        "investigation_notes", "generated_at",
    }
    assert set(payload["alert_data"]) == {
        "id", "summary", "severity", "status", "rule_name",
        "created_at", "agent_hostname",
    }
    assert set(payload["related_events"][0]) == {
        "event_id", "timestamp", "source", "message",
    }
    assert set(payload["investigation_notes"][0]) == {
        "timestamp", "action", "actor", "details",
    }
