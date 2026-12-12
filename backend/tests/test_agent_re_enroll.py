"""Regression: POST /agent/v1/re-enroll must succeed for an enrolled agent.

The handler used to reference ``config_version`` without ever assigning it,
so every re-enrollment raised ``NameError`` and returned HTTP 500. The only
earlier coverage checked that the route existed in the OpenAPI document.
"""
from datetime import datetime, timedelta, timezone

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from sentinelwatch_backend.database import get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import Agent, EnrollmentToken, Organization
from sentinelwatch_backend.models.agent import AgentStatus
from sentinelwatch_backend.models.enrollment_token import EnrollmentTokenStatus

RAW_TOKEN = "re-enroll-regression-token"  # synthetic, in-memory database only


async def _seed(db_session, *, credential_version=0, config_version=0):
    organization = Organization(id="org-a", name="Org A", slug="org-a")
    agent = Agent(
        id="agent-a",
        organization_id=organization.id,
        hostname="host-a",
        machine_guid="guid-a",
        os_version="Windows 11",
        agent_version="1.0.0",
        status=AgentStatus.ONLINE,
        credential_version=credential_version,
        config_version=config_version,
    )
    token = EnrollmentToken(
        organization_id=organization.id,
        token_hash=EnrollmentToken.hash_token(RAW_TOKEN),
        token_prefix=EnrollmentToken.get_token_prefix(RAW_TOKEN),
        name="re-enroll",
        status=EnrollmentTokenStatus.ACTIVE,
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        max_uses=5,
    )
    db_session.add_all([organization, agent, token])
    await db_session.commit()
    return organization, agent


def _client(db_session, test_config):
    app = create_app(test_config)

    async def override_db():
        yield db_session

    app.dependency_overrides[get_db] = override_db
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


def _request(agent_id="agent-a", machine_guid="guid-a"):
    return {
        "agent_id": agent_id,
        "machine_guid": machine_guid,
        "hostname": "host-a",
        "os_version": "Windows 11",
        "agent_version": "1.0.1",
        "enrollment_token": RAW_TOKEN,
    }


@pytest.mark.asyncio
async def test_re_enroll_returns_a_signed_config_for_the_enrolled_agent(
    db_session, test_config
):
    await _seed(db_session)

    async with _client(db_session, test_config) as client:
        response = await client.post("/agent/v1/re-enroll", json=_request())

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["agent_id"] == "agent-a"
    assert body["agent_token"]
    assert body["agent_refresh_token"]
    assert isinstance(body["config"], dict) and body["config"]
    # The signature must be a real HMAC over the returned version, not a placeholder.
    assert body["config_version"] >= 1
    assert body["config_signature"] not in ("", "placeholder")


@pytest.mark.asyncio
async def test_re_enroll_rotates_credentials_and_consumes_one_token_use(
    db_session, test_config
):
    await _seed(db_session, credential_version=2)

    async with _client(db_session, test_config) as client:
        response = await client.post("/agent/v1/re-enroll", json=_request())
    assert response.status_code == 200, response.text

    agent = (
        await db_session.execute(select(Agent).where(Agent.id == "agent-a"))
    ).scalar_one()
    token = (
        await db_session.execute(
            select(EnrollmentToken).where(
                EnrollmentToken.token_hash == EnrollmentToken.hash_token(RAW_TOKEN)
            )
        )
    ).scalar_one()
    assert agent.credential_version == 3
    assert agent.agent_version == "1.0.1"
    assert token.used_count == 1
    # Three uses remain, so the token is still active.
    assert token.status == EnrollmentTokenStatus.ACTIVE


@pytest.mark.asyncio
async def test_re_enroll_rejects_an_agent_id_that_does_not_match_the_guid(
    db_session, test_config
):
    await _seed(db_session)

    async with _client(db_session, test_config) as client:
        response = await client.post(
            "/agent/v1/re-enroll", json=_request(agent_id="agent-other")
        )

    assert response.status_code == 409
