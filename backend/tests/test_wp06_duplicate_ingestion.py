"""WP-06 sub-task 1 (SW-101): duplicate ingestion when an acknowledgement is lost.

The agent requeues any batch whose HTTP response is missing. The question this
module answers with measurements rather than expectation is: after the backend
has committed a batch but the response never reaches the agent, does the retry
create duplicate rows, and does it report the already-stored records as
``duplicates``?

The proxy below is a real ASGI proxy: it runs the backend application (so the
transaction commits) and then raises instead of returning the response, which
is exactly what a dropped network response does to the client. The retry is the
same payload with the same sequences, as the agent's requeue guarantees.
"""

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

from sentinelwatch_backend.api.deps import get_current_analyst, get_current_organization
from sentinelwatch_backend.auth import create_access_token
from sentinelwatch_backend.auth.jwt import AGENT_TOKEN_TYPE
from sentinelwatch_backend.database import get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import Agent, Organization, ProcessTelemetry
from sentinelwatch_backend.models.agent import AgentStatus


class DroppedResponseProxy:
    """Run the app, then lose the response. The backend commit still happened."""

    def __init__(self, app):
        self.app = app
        self.dropped = 0

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def _discard(message):
            return None

        await self.app(scope, receive, _discard)
        self.dropped += 1
        raise ConnectionResetError("simulated response loss after the backend committed")


def _agent_token(agent_id: str) -> str:
    return create_access_token(
        {"sub": agent_id, "role": "agent", "credential_version": 0},
        token_type=AGENT_TOKEN_TYPE,
    )


def _body(agent_id: str, sequences, base_pid=4200):
    return {
        "agent_id": agent_id,
        "telemetry_type": "process",
        "batch": [
            {
                "pid": base_pid + sequence,
                "ppid": 1,
                "name": f"wp06-{sequence}.exe",
                "exe": "C:\\Windows\\System32\\wp06.exe",
                "collected_at": "2026-12-01T09:00:00Z",
                "sequence": sequence,
            }
            for sequence in sequences
        ],
        "compressed": False,
        "sequence": min(sequences),
    }


async def _post(client: AsyncClient, agent_id: str, sequences, base_pid=4200):
    return await client.post(
        "/agent/v1/telemetry",
        headers={"Authorization": f"Bearer {_agent_token(agent_id)}"},
        json=_body(agent_id, sequences, base_pid),
    )


async def _row_count(session, agent_id: str) -> int:
    return (
        await session.execute(
            select(func.count())
            .select_from(ProcessTelemetry)
            .where(ProcessTelemetry.agent_id == agent_id)
        )
    ).scalar_one()


@pytest.fixture()
async def ingestion_app(test_config, db_session):
    organization = Organization(id="org-wp06", name="WP-06", slug="org-wp06")
    agent = Agent(
        id="agent-wp06",
        organization_id=organization.id,
        hostname="host-wp06",
        machine_guid="guid-wp06",
        os_version="Windows 11",
        agent_version="0.1.0",
        status=AgentStatus.ONLINE,
        credential_version=0,
    )
    db_session.add_all([organization, agent])
    await db_session.commit()

    app = create_app(test_config)

    async def override_db():
        yield db_session

    app.dependency_overrides[get_db] = override_db
    try:
        yield app, db_session, agent
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_lost_acknowledgement_then_retry_does_not_duplicate_rows(ingestion_app):
    """Backend commits, response is lost, agent retries: one row per record."""
    app, session, agent = ingestion_app
    sequences = [1, 2, 3]
    proxy = DroppedResponseProxy(app)

    async with AsyncClient(
        transport=ASGITransport(app=proxy), base_url="http://test"
    ) as dropping_client:
        with pytest.raises(ConnectionResetError):
            await _post(dropping_client, agent.id, sequences)

    assert proxy.dropped == 1
    # The insert committed even though the client never saw a response.
    assert await _row_count(session, agent.id) == 3

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as retrying_client:
        retry = await _post(retrying_client, agent.id, sequences)

    assert retry.status_code == 200, retry.text
    body = retry.json()
    assert body["received"] == 3
    assert body["accepted"] == 0
    assert body["duplicates"] == 3
    assert body["rejected"] == 0
    assert body["accepted"] + body["duplicates"] + body["rejected"] == body["received"]
    # No duplicate rows were written by the retry.
    assert await _row_count(session, agent.id) == 3


@pytest.mark.asyncio
async def test_partial_overlap_ingests_only_the_new_records(ingestion_app):
    """A retry after a partial backlog re-send stores only unseen sequences."""
    app, session, agent = ingestion_app

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        first = await _post(client, agent.id, [1, 2])
        assert first.status_code == 200
        assert first.json()["accepted"] == 2

        second = await _post(client, agent.id, [2, 3])
        assert second.status_code == 200
        body = second.json()

    assert body["received"] == 2
    assert body["accepted"] == 1
    assert body["duplicates"] == 1
    assert body["rejected"] == 0
    assert await _row_count(session, agent.id) == 3


@pytest.mark.asyncio
async def test_duplicate_sequence_inside_one_batch_is_stored_once(ingestion_app):
    """The unique constraint, not only the pre-check, deduplicates a batch."""
    app, session, agent = ingestion_app

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await _post(client, agent.id, [7, 7])

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["received"] == 2
    assert body["accepted"] == 1
    assert body["duplicates"] == 1
    assert body["rejected"] == 0
    assert await _row_count(session, agent.id) == 1


@pytest.mark.asyncio
async def test_repeated_delivery_of_the_same_batch_is_idempotent(ingestion_app):
    """Enough retries cannot grow the row count."""
    app, session, agent = ingestion_app
    sequences = [11, 12]

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        first = await _post(client, agent.id, sequences)
        for _ in range(3):
            retry = await _post(client, agent.id, sequences)
            assert retry.status_code == 200
            body = retry.json()
            assert body["accepted"] == 0
            assert body["duplicates"] == len(sequences)

    assert first.status_code == 200
    assert await _row_count(session, agent.id) == len(sequences)
