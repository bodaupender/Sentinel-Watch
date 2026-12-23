"""Input-handling regression tests for telemetry ingestion.

The compressed flag used to enter a zstd branch that could never receive bytes
(the schema requires a list of records) and had no bound on expanded output.
The endpoint now rejects compressed batches explicitly.
"""

from datetime import timedelta

import pytest
from httpx import ASGITransport, AsyncClient

from sentinelwatch_backend.auth import create_access_token
from sentinelwatch_backend.auth.jwt import AGENT_TOKEN_TYPE
from sentinelwatch_backend.database import get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import Agent, Organization
from sentinelwatch_backend.models.agent import AgentStatus
from sentinelwatch_backend.telemetry_validation import MAX_BATCH_RECORDS


@pytest.fixture
async def ingest_client(test_config, db_session):
    org = Organization(id="org-harden", name="Harden", slug="org-harden")
    agent = Agent(
        id="agent-harden",
        organization_id=org.id,
        hostname="host-harden",
        machine_guid="guid-harden",
        os_version="Windows 11",
        agent_version="0.1.0",
        status=AgentStatus.ONLINE,
        credential_version=0,
    )
    db_session.add_all([org, agent])
    await db_session.commit()

    app = create_app(test_config)

    async def override_db():
        yield db_session

    app.dependency_overrides[get_db] = override_db
    token = create_access_token(
        {"sub": agent.id, "role": "agent", "credential_version": 0},
        expires_delta=timedelta(minutes=5),
        token_type=AGENT_TOKEN_TYPE,
    )
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        yield client, token
    app.dependency_overrides.clear()


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _record(sequence: int = 1) -> dict:
    return {
        "pid": 4242,
        "ppid": 1,
        "name": "notepad.exe",
        "exe": "C:\\Windows\\System32\\notepad.exe",
        "collected_at": "2026-12-21T10:00:00Z",
        "sequence": sequence,
    }


@pytest.mark.asyncio
async def test_compressed_batch_is_rejected(ingest_client):
    client, token = ingest_client

    response = await client.post(
        "/agent/v1/telemetry",
        headers=_headers(token),
        json={
            "agent_id": "agent-harden",
            "telemetry_type": "process",
            "batch": [_record()],
            "compressed": True,
            "sequence": 1,
        },
    )

    assert response.status_code == 400
    assert "not supported" in response.json()["detail"]


@pytest.mark.asyncio
async def test_non_array_batch_is_rejected_by_schema(ingest_client):
    client, token = ingest_client

    response = await client.post(
        "/agent/v1/telemetry",
        headers=_headers(token),
        json={
            "agent_id": "agent-harden",
            "telemetry_type": "process",
            "batch": "not-a-list",
            "compressed": False,
            "sequence": 1,
        },
    )

    assert response.status_code == 422


@pytest.mark.asyncio
async def test_batch_over_record_limit_is_rejected(ingest_client):
    client, token = ingest_client

    response = await client.post(
        "/agent/v1/telemetry",
        headers=_headers(token),
        json={
            "agent_id": "agent-harden",
            "telemetry_type": "process",
            "batch": [_record(index) for index in range(MAX_BATCH_RECORDS + 1)],
            "compressed": False,
            "sequence": 1,
        },
    )

    assert response.status_code == 413
    assert str(MAX_BATCH_RECORDS) in response.json()["detail"]
