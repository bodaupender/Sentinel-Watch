"""Phase 66 focused checks: CSV safety, exports, alert summaries and storage authorization."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from sentinelwatch_backend.api.deps import (
    get_current_admin,
    get_current_analyst,
    get_current_organization,
    get_current_user,
)
from sentinelwatch_backend.config import BackendConfig, set_config
from sentinelwatch_backend.database import get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import (
    Agent,
    Alert,
    AuditLog,
    EventLogEntry,
    Organization,
    ProcessTelemetry,
    ServiceTelemetry,
)
from sentinelwatch_backend.models.agent import AgentStatus
from sentinelwatch_backend.security.csv_safety import sanitize_csv_row, sanitize_csv_value


def _now() -> datetime:
    return datetime.now(timezone.utc)


def test_csv_safety_prefixes_formula_markers_and_keeps_numbers():
    assert sanitize_csv_value("=cmd") == "'=cmd"
    assert sanitize_csv_value("+SUM(A1)") == "'+SUM(A1)"
    assert sanitize_csv_value("-2+3") == "'-2+3"
    assert sanitize_csv_value("@SUM(1,1)") == "'@SUM(1,1)"
    assert sanitize_csv_value("\ttext") == "'\ttext"
    assert sanitize_csv_value("plain") == "plain"
    assert sanitize_csv_value(42) == 42
    assert sanitize_csv_value(None) == ""
    assert sanitize_csv_row(["=x", 7]) == ["'=x", 7]


def _agent(agent_id: str, org_id: str) -> Agent:
    now = _now()
    return Agent(
        id=agent_id,
        organization_id=org_id,
        hostname=f"host-{agent_id}",
        machine_guid=f"guid-{agent_id}",
        os_version="Windows 11",
        agent_version="1.0.0",
        ip_address="10.0.0.10",
        status=AgentStatus.ONLINE,
        last_heartbeat=now,
        last_seen=now,
    )


@pytest.mark.asyncio
async def test_alert_summary_and_exports_sanitize_untrusted_cells(db_session):
    now = _now()
    org_a = Organization(id="org-a", name="Org A", slug="org-a")
    org_b = Organization(id="org-b", name="Org B", slug="org-b")
    user = SimpleNamespace(id="user-a", username="analyst-a")
    agent_a = _agent("agent-a", org_a.id)
    agent_b = _agent("agent-b", org_b.id)
    alias = SimpleNamespace(hostname=agent_a.hostname, last_heartbeat=now, last_seen=now,
                            status=AgentStatus.ONLINE, id=agent_a.id)
    db_session.add_all([org_a, org_b])
    await db_session.commit()
    db_session.add_all([agent_a, agent_b])
    await db_session.commit()

    def alert(alert_id: str, agent_id: str, **kwargs):
        return Alert(
            id=alert_id,
            agent_id=agent_id,
            rule_id=kwargs.get("rule_id", "PR-004"),
            rule_name=kwargs.get("rule_name", "Rule"),
            severity=kwargs.get("severity", "high"),
            status=kwargs.get("status", "new"),
            summary=kwargs.get("summary", "summary"),
            description="Synthetic fixture",
            assignee=kwargs.get("assignee"),
            finding_count=1,
            occurrence_count=kwargs.get("occurrence_count", 1),
            created_at=now,
            updated_at=now,
        )

    db_session.add_all([
        alert("alert-a", agent_a.id, summary='=HYPERLINK("http://example.invalid")',
              rule_name="+cmd", assignee="@SUM(A1)", occurrence_count=3, severity="critical"),
        alert("alert-b", agent_a.id, summary="normal alert", status="investigating",
              occurrence_count=2, assignee=None),
        alert("alert-foreign", agent_b.id, summary="foreign secret summary", occurrence_count=9),
    ])
    db_session.add_all([
        EventLogEntry(
            id="event-a", agent_id=agent_a.id, collected_at=now, sequence=1,
            event_id=4688, record_id=1, source="Security", level="warning",
            computer="host-a", message="=cmd|' /C calc'!A0", extracted={"provider_name": "Microsoft-Windows-Security-Auditing"},
            event_timestamp=now,
        ),
        EventLogEntry(
            id="event-b", agent_id=agent_b.id, collected_at=now, sequence=1,
            event_id=4688, record_id=1, source="Security", level="warning",
            computer="host-b", message="foreign event", extracted={}, event_timestamp=now,
        ),
    ])
    db_session.add_all([
        ProcessTelemetry(
            id="proc-a", agent_id=agent_a.id, collected_at=now, sequence=1,
            snapshot_complete=True, pid=100, ppid=1, name="tool.exe",
            cmdline="=powershell -enc AAA", username="user",
        ),
        ProcessTelemetry(
            id="proc-b", agent_id=agent_b.id, collected_at=now, sequence=1,
            snapshot_complete=True, pid=200, ppid=1, name="foreign.exe",
            cmdline="foreign command", username="other",
        ),
    ])
    db_session.add_all([
        ServiceTelemetry(
            id="svc-a", agent_id=agent_a.id, collected_at=now, sequence=1,
            snapshot_complete=True, name="svc-a", display_name="+malicious display",
            status="RUNNING", start_type="AUTO",
        ),
        ServiceTelemetry(
            id="svc-b", agent_id=agent_b.id, collected_at=now, sequence=1,
            snapshot_complete=True, name="svc-b", display_name="foreign service",
            status="RUNNING", start_type="AUTO",
        ),
    ])
    await db_session.commit()

    config = BackendConfig(
        database={"url": "sqlite+aiosqlite:///:memory:"},
        server={"debug": True},
        auth={"jwt_secret": "test-secret-key-for-testing-only"},
        rate_limiting={"enabled": False},
    )
    set_config(config)
    app = create_app(config)

    async def override_db():
        yield db_session

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_analyst] = lambda: user
    app.dependency_overrides[get_current_organization] = lambda: org_a
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            summary = await client.get("/api/v1/alerts/stats/summary")
            assert summary.status_code == 200
            body = summary.json()
            assert body["total"] == 2
            assert body["unique_alerts"] == 2
            assert body["total_occurrences"] == 5
            assert body["unassigned_active"] == 1

            inv = await client.get("/api/v1/investigations/stats")
            assert inv.status_code == 200
            assert inv.json()["total_occurrences"] == 5

            alerts_csv = await client.get("/api/v1/reports/alerts/export")
            assert alerts_csv.status_code == 200
            text = alerts_csv.text
            assert "'=HYPERLINK" in text
            assert "'+cmd" in text
            assert "'@SUM(A1)" in text
            assert "foreign secret summary" not in text

            endpoints_csv = await client.get("/api/v1/reports/endpoints/export")
            assert endpoints_csv.status_code == 200
            assert "host-agent-a" in endpoints_csv.text
            assert "host-agent-b" not in endpoints_csv.text

            events_csv = await client.get("/api/v1/reports/events/export")
            assert events_csv.status_code == 200
            assert "'=cmd|" in events_csv.text
            assert "foreign event" not in events_csv.text

            processes_csv = await client.get("/api/v1/telemetry/processes/export")
            assert processes_csv.status_code == 200
            assert "'=powershell" in processes_csv.text
            assert "foreign.exe" not in processes_csv.text

            services_csv = await client.get("/api/v1/telemetry/services/export")
            assert services_csv.status_code == 200
            assert "'+malicious display" in services_csv.text
            assert "foreign service" not in services_csv.text
    finally:
        app.dependency_overrides.clear()

    actions = set((await db_session.execute(
        select(AuditLog.action).where(AuditLog.organization_id == org_a.id)
    )).scalars().all())
    assert {"report.alerts.export", "report.endpoints.export", "report.events.export"} <= actions
    assert alias.hostname == "host-agent-a"


@pytest.mark.asyncio
async def test_storage_status_requires_configured_operator_and_org_admin(db_session):
    config = BackendConfig(
        database={"url": "sqlite+aiosqlite:///:memory:"},
        server={"debug": True},
        auth={"jwt_secret": "test-secret-key-for-testing-only"},
        rate_limiting={"enabled": False},
        retention={
            "enabled": True,
            "hosted": True,
            "dry_run": False,
            "budget_gb": 45.0,
            "reserve_gb": 25.0,
            "operator_ids": ["operator-1"],
            "audit_deletion_approved": False,
        },
    )
    set_config(config)

    async def override_db():
        yield db_session

    # Unauthenticated requests must be rejected before any measurement runs.
    async with AsyncClient(transport=ASGITransport(app=create_app(config)), base_url="http://test") as anon:
        for path in (
            "/api/v1/storage/status",
            "/api/v1/storage/policy",
            "/api/v1/reports/endpoints/export",
            "/api/v1/reports/events/export",
        ):
            response = await anon.get(path)
            assert response.status_code == 401, path

    operator = SimpleNamespace(id="operator-1", username="operator-1")
    ordinary_admin = SimpleNamespace(id="admin-2", username="admin-2")
    app = create_app(config)
    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_user] = lambda: ordinary_admin
    app.dependency_overrides[get_current_admin] = lambda: operator

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        policy = await client.get("/api/v1/storage/policy")
        assert policy.status_code == 200
        assert policy.json()["scheduled"] is True
        assert policy.json()["audit_deletion"] is False

        status_response = await client.get("/api/v1/storage/status")
        assert status_response.status_code == 200
        status = status_response.json()
        assert status["budget_gb"] == 45.0
        assert status["reserve_gb"] == 25.0
        assert status["state"] in {"normal", "monitoring", "active", "critical", "emergency"}
        assert isinstance(status["bytes_and_counters"], dict)
        # The SQLite test database has no measured PostgreSQL database size; the
        # endpoint must not fabricate one.
        assert status["bytes_and_counters"].get("database") is None

        app.dependency_overrides[get_current_admin] = lambda: ordinary_admin
        denied = await client.get("/api/v1/storage/status")
        assert denied.status_code == 403

    app.dependency_overrides.clear()
