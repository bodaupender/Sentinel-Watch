"""Phase 60: verified endpoint presence, recovery and idempotent event logs."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

from sentinelwatch_backend.api.v1.agents import _reported_status
from sentinelwatch_backend.auth import create_access_token
from sentinelwatch_backend.auth.jwt import AGENT_TOKEN_TYPE
from sentinelwatch_backend.database import get_db
from sentinelwatch_backend.detection_rules import ALL_RULES, DetectionEngine
from sentinelwatch_backend.detection_rules.baseline import BaselineStore
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import Agent, EventLogEntry, Organization
from sentinelwatch_backend.models.agent import AgentStatus
from sentinelwatch_backend.security.agent_integrity import check_agent_liveness
from sentinelwatch_backend.telemetry_validation import compute_dedup_key


RULES_BY_ID = {rule.rule_id: rule for rule in ALL_RULES}


def _agent(agent_id: str, org_id: str, *, status=AgentStatus.PENDING, heartbeat=None) -> Agent:
    return Agent(
        id=agent_id,
        organization_id=org_id,
        hostname=f"host-{agent_id}",
        machine_guid=f"guid-{agent_id}",
        os_version="Windows 11",
        agent_version="0.1.0",
        status=status,
        last_seen=heartbeat,
        last_heartbeat=heartbeat,
        credential_version=0,
    )


def _token(agent_id: str) -> str:
    return create_access_token(
        {"sub": agent_id, "role": "agent", "credential_version": 0},
        expires_delta=timedelta(minutes=5),
        token_type=AGENT_TOKEN_TYPE,
    )


def _eventlog_record(record_id=42, event_id=4624, sequence=1, channel="Security"):
    return {
        "event_id": event_id,
        "record_id": record_id,
        "level": "information",
        "computer": "HOST1",
        "channel": channel,
        "event_timestamp": "2026-12-25T10:00:00Z",
        "collected_at": "2026-12-25T10:00:05Z",
        "sequence": sequence,
        "message": "logon",
    }


class TestReportedPresence:
    def test_pending_agent_is_not_online_even_with_registration_last_seen(self):
        now = datetime.now(timezone.utc)
        agent = SimpleNamespace(status="pending", last_heartbeat=None, last_seen=now)
        assert _reported_status(agent) == "pending"

    def test_degraded_requires_fresh_heartbeat(self):
        now = datetime.now(timezone.utc)
        fresh = SimpleNamespace(status="degraded", last_heartbeat=now, last_seen=now)
        old = SimpleNamespace(
            status="degraded",
            last_heartbeat=now - timedelta(minutes=30),
            last_seen=now,
        )
        assert _reported_status(fresh) == "degraded"
        assert _reported_status(old) == "offline"

    def test_unknown_without_heartbeat_fails_closed_offline(self):
        agent = SimpleNamespace(status="unknown", last_heartbeat=None, last_seen=None)
        assert _reported_status(agent) == "offline"


@pytest.fixture
async def api_client(test_config, db_session):
    org = Organization(id="org-p60", name="Phase 60", slug="org-p60")
    agent = _agent("agent-p60", org.id)
    db_session.add_all([org, agent])
    await db_session.commit()
    app = create_app(test_config)

    async def override_db():
        yield db_session

    app.dependency_overrides[get_db] = override_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        yield client, db_session, agent
    app.dependency_overrides.clear()


class TestHeartbeatPresence:
    @pytest.mark.asyncio
    async def test_pending_becomes_online_only_after_authenticated_heartbeat(self, api_client):
        client, db, agent = api_client
        assert _reported_status(agent) == "pending"
        response = await client.post(
            "/agent/v1/heartbeat",
            headers={"Authorization": f"Bearer {_token(agent.id)}"},
            json={"agent_id": agent.id, "health": {"cpu_percent": 1.0}, "version": "0.1.0"},
        )
        assert response.status_code == 200, response.text
        await db.refresh(agent)
        assert agent.status == "online"
        assert agent.last_heartbeat is not None
        assert _reported_status(agent) == "online"

    @pytest.mark.asyncio
    async def test_heartbeat_with_impaired_collection_marks_degraded(self, api_client):
        client, db, agent = api_client
        response = await client.post(
            "/agent/v1/heartbeat",
            headers={"Authorization": f"Bearer {_token(agent.id)}"},
            json={
                "agent_id": agent.id,
                "health": {
                    "degraded": True,
                    "persistent_queue": {"dropped_records": 3},
                },
                "version": "0.1.0",
            },
        )
        assert response.status_code == 200, response.text
        await db.refresh(agent)
        assert agent.status == "degraded"
        assert _reported_status(agent) == "degraded"

    @pytest.mark.asyncio
    async def test_unauthenticated_heartbeat_does_not_mark_online(self, api_client):
        client, db, agent = api_client
        response = await client.post(
            "/agent/v1/heartbeat",
            json={"agent_id": agent.id, "health": {}, "version": "0.1.0"},
        )
        assert response.status_code == 401
        await db.refresh(agent)
        assert agent.status == "pending"


class TestEventLogIdempotency:
    def test_replay_with_new_sequence_has_same_identity(self):
        first = compute_dedup_key("eventlog", "agent-a", _eventlog_record(sequence=1))
        replay = compute_dedup_key("eventlog", "agent-a", _eventlog_record(sequence=7))
        other_channel = compute_dedup_key(
            "eventlog", "agent-a", _eventlog_record(sequence=1, channel="System")
        )
        assert first == replay
        assert first != other_channel

    @pytest.mark.asyncio
    async def test_eventlog_replay_with_new_sequence_is_deduplicated(self, api_client):
        client, db, agent = api_client
        headers = {"Authorization": f"Bearer {_token(agent.id)}"}
        first = _eventlog_record(sequence=1)
        response = await client.post(
            "/agent/v1/telemetry",
            headers=headers,
            json={
                "agent_id": agent.id,
                "telemetry_type": "eventlog",
                "batch": [first],
                "compressed": False,
                "sequence": 1,
            },
        )
        assert response.status_code == 200, response.text
        assert response.json()["accepted"] == 1

        replay = _eventlog_record(sequence=2)
        response = await client.post(
            "/agent/v1/telemetry",
            headers=headers,
            json={
                "agent_id": agent.id,
                "telemetry_type": "eventlog",
                "batch": [replay],
                "compressed": False,
                "sequence": 2,
            },
        )
        assert response.status_code == 200, response.text
        assert response.json()["accepted"] == 0
        assert response.json()["duplicates"] == 1
        count = (
            await db.execute(select(func.count()).select_from(EventLogEntry))
        ).scalar_one()
        assert count == 1


class TestLivenessState:
    @pytest.mark.asyncio
    async def test_liveness_persists_offline_state(self, db_session):
        now = datetime.now(timezone.utc)
        org = Organization(id="org-live", name="Live", slug="org-live")
        agent = Agent(
            id="agent-live",
            organization_id=org.id,
            hostname="host-live",
            machine_guid="guid-live",
            os_version="Windows 11",
            agent_version="0.1.0",
            status=AgentStatus.ONLINE,
            last_seen=now - timedelta(hours=2),
            last_heartbeat=now - timedelta(hours=2),
        )
        db_session.add_all([org, agent])
        await db_session.commit()

        alerted = await check_agent_liveness(db_session, now=now, threshold_seconds=900)
        assert alerted == ["agent-live"]
        await db_session.refresh(agent)
        assert agent.status == "offline"


class TestPR009ServiceAccounts:
    def test_svchost_under_service_accounts_is_not_flagged_as_baseline_deviation(self):
        engine = DetectionEngine([RULES_BY_ID["PR-009"]], baseline=BaselineStore())
        seed = {
            "source": "process",
            "process_name": "svchost.exe",
            "process_exe": r"C:\Windows\System32\svchost.exe",
        }
        engine.evaluate_batch(
            [
                dict(seed, process_username="LOCAL SERVICE"),
                dict(seed, process_username="NETWORK SERVICE"),
                dict(seed, process_username="SYSTEM"),
            ],
            agent_id="agent-1",
        )
        for account in ("LOCAL SERVICE", "NETWORK SERVICE", "SYSTEM"):
            telemetry = dict(seed, process_username=account)
            eval_engine = DetectionEngine([RULES_BY_ID["PR-009"]], baseline=engine.baseline)
            assert [
                result.rule_id for result in eval_engine.evaluate_batch([telemetry], agent_id="agent-1")
            ] == []

    def test_svchost_under_user_account_is_still_flagged(self):
        engine = DetectionEngine([RULES_BY_ID["PR-009"]], baseline=BaselineStore())
        seed = {
            "source": "process",
            "process_name": "svchost.exe",
            "process_exe": r"C:\Windows\System32\svchost.exe",
            "process_username": "CORP\\bob",
        }
        results = engine.evaluate_batch([seed], agent_id="agent-1")
        assert [result.rule_id for result in results] == ["PR-009"]
