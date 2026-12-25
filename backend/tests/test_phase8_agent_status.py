"""Phase 8: canonical agent status contract and dashboard aggregation."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text

from sentinelwatch_backend.api.deps import (
    get_current_analyst,
    get_current_organization,
    get_current_user,
)
from sentinelwatch_backend.api.v1.agents import _reported_status
from sentinelwatch_backend.database import get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import Agent, Organization
from sentinelwatch_backend.models.agent import AgentStatus
from sentinelwatch_backend.models.agent_status import (
    CANONICAL_AGENT_STATUSES,
    normalize_agent_status,
)


def _agent(agent_id, organization_id, status=AgentStatus.ONLINE, heartbeat=None):
    now = datetime.now(timezone.utc)
    return Agent(
        id=agent_id,
        organization_id=organization_id,
        hostname=f"host-{agent_id}",
        machine_guid=f"guid-{agent_id}",
        os_version="Windows 11",
        agent_version="test",
        status=status,
        last_seen=heartbeat or now,
        last_heartbeat=heartbeat or now,
    )


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("online", "online"),
        ("ONLINE", "online"),
        (" online ", "online"),
        ("Stale", "stale"),
        ("OFFLINE", "offline"),
        ("UNREGISTERED", "unregistered"),
        ("PENDING", "pending"),
        ("Degraded", "degraded"),
        ("unknown", "unknown"),
        (AgentStatus.ONLINE, "online"),
        (None, "offline"),
        ("", "offline"),
        ("something-else", "offline"),
    ],
)
def test_normalisation_covers_every_historical_spelling(raw, expected):
    assert normalize_agent_status(raw) == expected


def test_canonical_status_set_matches_the_product():
    assert CANONICAL_AGENT_STATUSES == {
        "pending", "online", "degraded", "offline", "unknown", "stale", "unregistered"
    }


def test_reported_status_normalises_legacy_uppercase():
    now = datetime.now(timezone.utc)

    fresh = SimpleNamespace(status="ONLINE", last_heartbeat=now, last_seen=now)
    stale = SimpleNamespace(
        status="ONLINE", last_heartbeat=now - timedelta(minutes=5), last_seen=now
    )
    offline = SimpleNamespace(
        status="ONLINE", last_heartbeat=now - timedelta(minutes=30), last_seen=now
    )
    pending = SimpleNamespace(status="UNREGISTERED", last_heartbeat=None, last_seen=None)
    weird = SimpleNamespace(status="NOT_A_STATUS", last_heartbeat=None, last_seen=None)

    assert _reported_status(fresh) == "online"
    assert _reported_status(stale) == "degraded"
    assert _reported_status(offline) == "offline"
    assert _reported_status(pending) == "pending"
    # Unknown values fail closed: never reported as online on their own.
    assert _reported_status(weird) == "offline"


@pytest.mark.asyncio
async def test_column_persists_the_enum_value_not_its_name(db_session):
    db_session.add(Organization(id="org-a", name="Org A", slug="org-a"))
    db_session.add(_agent("agent-a", "org-a", status=AgentStatus.ONLINE))
    await db_session.commit()

    stored = (
        await db_session.execute(text("SELECT status FROM agents WHERE id='agent-a'"))
    ).scalar_one()

    assert stored == "online"


@pytest.mark.asyncio
async def test_api_list_and_detail_report_legacy_uppercase_rows_correctly(
    db_session, test_config
):
    db_session.add(Organization(id="org-a", name="Org A", slug="org-a"))
    db_session.add(_agent("agent-a", "org-a", status=AgentStatus.ONLINE))
    await db_session.commit()
    # Simulate a row written by a pre-migration build.
    await db_session.execute(text("UPDATE agents SET status='ONLINE' WHERE id='agent-a'"))
    await db_session.commit()

    organization = Organization(id="org-a", name="Org A", slug="org-a")
    app = create_app(test_config)

    async def override_db():
        yield db_session

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id="user-a")
    app.dependency_overrides[get_current_organization] = lambda: organization
    app.dependency_overrides[get_current_analyst] = lambda: SimpleNamespace(id="user-a")

    try:
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            listing = await client.get("/api/v1/agents?status=online")
            assert listing.status_code == 200
            body = listing.json()
            assert body["total"] == 1
            assert body["data"][0]["status"] == "online"

            detail = await client.get("/api/v1/agents/agent-a")
            assert detail.status_code == 200
            assert detail.json()["status"] == "online"

            report = await client.get("/api/v1/reports/endpoints")
            assert report.status_code == 200
            payload = report.json()
            assert payload["by_status"].get("online") == 1
            assert payload["by_status"].get("stale", 0) == 0
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_status_filters_use_heartbeat_freshness(db_session, test_config):
    now = datetime.now(timezone.utc)
    db_session.add(Organization(id="org-a", name="Org A", slug="org-a"))
    db_session.add_all(
        [
            _agent("fresh", "org-a", heartbeat=now),
            _agent("stale", "org-a", heartbeat=now - timedelta(minutes=5)),
            _agent("gone", "org-a", heartbeat=now - timedelta(minutes=30)),
        ]
    )
    await db_session.commit()

    organization = Organization(id="org-a", name="Org A", slug="org-a")
    app = create_app(test_config)

    async def override_db():
        yield db_session

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id="user-a")
    app.dependency_overrides[get_current_analyst] = lambda: SimpleNamespace(id="user-a")
    app.dependency_overrides[get_current_organization] = lambda: organization

    try:
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            online = (await client.get("/api/v1/agents?status=online")).json()
            stale = (await client.get("/api/v1/agents?status=stale")).json()
            offline = (await client.get("/api/v1/agents?status=offline")).json()

            assert [row["id"] for row in online["data"]] == ["fresh"]
            assert [row["id"] for row in stale["data"]] == ["stale"]
            assert {row["id"] for row in offline["data"]} == {"gone"}

            report = (await client.get("/api/v1/reports/endpoints")).json()
            assert report["by_status"] == {"online": 1, "degraded": 1, "offline": 1}
    finally:
        app.dependency_overrides.clear()
