"""Server-side investigation aggregates and paginated workspaces."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from httpx import ASGITransport, AsyncClient

from sentinelwatch_backend.api.deps import get_current_analyst, get_current_organization
from sentinelwatch_backend.config import BackendConfig
from sentinelwatch_backend.database import get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import Agent, Alert, Organization, User
from sentinelwatch_backend.models.agent import AgentStatus
from sentinelwatch_backend.models.user import UserRole, UserStatus


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _alert(
    alert_id: str,
    agent_id: str,
    *,
    status: str = "new",
    severity: str = "medium",
    assignee: str | None = None,
    summary: str | None = None,
    created_offset_minutes: int = 0,
    resolved_offset_minutes: int | None = None,
    deleted: bool = False,
) -> Alert:
    created = _now() - timedelta(minutes=created_offset_minutes)
    return Alert(
        id=alert_id,
        agent_id=agent_id,
        rule_id="PR-004",
        rule_name="Process Path Anomaly",
        severity=severity,
        status=status,
        summary=summary or f"Alert {alert_id}",
        description="Synthetic investigation fixture",
        assignee=assignee,
        finding_count=1,
        occurrence_count=1,
        created_at=created,
        updated_at=created,
        resolved_at=(
            created + timedelta(minutes=resolved_offset_minutes)
            if resolved_offset_minutes is not None else None
        ),
        deleted_at=created if deleted else None,
    )


@pytest.mark.asyncio
async def test_investigation_stats_use_all_org_alerts_and_list_is_paginated(
    test_config, db_session
):
    org_a = Organization(id="org-a", name="Org A", slug="org-a")
    org_b = Organization(id="org-b", name="Org B", slug="org-b")
    viewer = User(
        id="viewer-a", username="viewer-a", email="viewer-a@example.test",
        password_hash="unused", role=UserRole.ANALYST, status=UserStatus.ACTIVE,
    )
    agent_a = Agent(
        id="agent-a", organization_id=org_a.id, hostname="finance-laptop",
        machine_guid="machine-a", os_version="Windows 11", agent_version="test",
        status=AgentStatus.ONLINE,
    )
    agent_b = Agent(
        id="agent-b", organization_id=org_b.id, hostname="other-tenant-host",
        machine_guid="machine-b", os_version="Windows 11", agent_version="test",
        status=AgentStatus.ONLINE,
    )

    # 505 org-A alerts prove aggregates are not limited to a 500-alert page.
    alerts = [
        _alert(
            "bulk-new", agent_a.id, status="new", severity="critical",
            assignee=None, summary="Critical unassigned alert",
            created_offset_minutes=10,
        ),
        _alert(
            "bulk-investigating", agent_a.id, status="investigating",
            severity="medium", assignee="alice@example.test",
            summary="Investigating alert", created_offset_minutes=20,
        ),
        _alert(
            "resolved-1h", agent_a.id, status="resolved", severity="low",
            assignee="alice@example.test", summary="Resolved one",
            created_offset_minutes=120, resolved_offset_minutes=60,
        ),
        _alert(
            "resolved-3h", agent_a.id, status="resolved", severity="high",
            assignee="bob@example.test", summary="Resolved two",
            created_offset_minutes=300, resolved_offset_minutes=180,
        ),
        _alert(
            "suppressed", agent_a.id, status="suppressed", severity="info",
            summary="Suppressed alert", created_offset_minutes=5,
        ),
        _alert(
            "deleted", agent_a.id, status="new", severity="critical",
            summary="Deleted alert", created_offset_minutes=1, deleted=True,
        ),
        _alert(
            "foreign", agent_b.id, status="new", severity="critical",
            summary="Foreign tenant alert", created_offset_minutes=1,
        ),
    ] + [
        _alert(f"bulk-{index}", agent_a.id, status="new", severity="low",
               summary=f"Bulk alert {index:03d}", created_offset_minutes=30 + index)
        for index in range(500)
    ]
    db_session.add_all([org_a, org_b, viewer])
    await db_session.commit()
    db_session.add_all([agent_a, agent_b])
    await db_session.commit()
    db_session.add_all(alerts)
    await db_session.commit()

    app = create_app(BackendConfig(
        database={"url": "sqlite+aiosqlite:///:memory:"},
        server={"debug": True},
        auth={"jwt_secret": "test-secret-key-for-testing-only"},
    ))

    async def override_db():
        yield db_session

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_analyst] = lambda: viewer
    app.dependency_overrides[get_current_organization] = lambda: org_a
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            stats = await client.get("/api/v1/investigations/stats")
            assert stats.status_code == 200, stats.text
            payload = stats.json()
            assert payload["total"] == 505
            assert payload["active"] == 502
            assert payload["new"] == 501
            assert payload["investigating"] == 1
            assert payload["unassigned"] == 501
            assert payload["critical_active"] == 1
            assert payload["resolved"] == 2
            assert payload["suppressed"] == 1
            assert payload["mean_time_to_resolve_hours"] == 2.0
            assert payload["resolved_sample_size"] == 2
            assert payload["by_status"]["new"] == 501
            assert "one alert record" in payload["evidence_note"]

            first_page = await client.get(
                "/api/v1/investigations?status=all&page=1&limit=25&sort=created_at&order=desc"
            )
            assert first_page.status_code == 200, first_page.text
            page_payload = first_page.json()
            assert page_payload["total"] == 505
            assert page_payload["page"] == 1
            assert page_payload["page_size"] == 25
            assert page_payload["total_pages"] == 21
            assert len(page_payload["data"]) == 25
            assert page_payload["source"] == "alert_lifecycle"
            assert "one alert record" in page_payload["evidence_note"]
            assert all(item["id"] != "foreign" and item["id"] != "deleted" for item in page_payload["data"])

            last_page = await client.get(
                "/api/v1/investigations?status=all&page=21&limit=25&sort=created_at&order=desc"
            )
            last_payload = last_page.json()
            assert last_payload["page"] == 21
            assert len(last_payload["data"]) == 5

            active = await client.get(
                "/api/v1/investigations?status=active&severity=critical&limit=25"
            )
            active_payload = active.json()
            assert active_payload["total"] == 1
            assert [item["id"] for item in active_payload["data"]] == ["bulk-new"]
            assert active_payload["data"][0]["agent_hostname"] == "finance-laptop"

            by_hostname = await client.get(
                "/api/v1/investigations?status=all&search=finance-laptop&limit=5"
            )
            assert by_hostname.json()["total"] == 505

            by_summary = await client.get(
                "/api/v1/investigations?status=all&search=Resolved%20two&limit=5"
            )
            assert by_summary.json()["total"] == 1
            assert by_summary.json()["data"][0]["id"] == "resolved-3h"

            foreign_agent = await client.get(
                "/api/v1/investigations?status=all&agent_id=agent-b&limit=5"
            )
            assert foreign_agent.json()["total"] == 0
            assert foreign_agent.json()["data"] == []

            ascending = await client.get(
                "/api/v1/investigations?status=all&sort=created_at&order=asc&limit=3"
            )
            ascending_payload = ascending.json()
            # Oldest org-A alert is bulk-499 (30 + 499 minutes ago); deleted and
            # foreign rows are excluded before pagination.
            assert ascending_payload["data"][0]["id"] == "bulk-499"
    finally:
        app.dependency_overrides.clear()
