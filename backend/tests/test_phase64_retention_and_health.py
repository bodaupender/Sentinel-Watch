"""Phase 64 regression tests: retention interval and heartbeat diagnostics."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from httpx import ASGITransport, AsyncClient

from sentinelwatch_backend.api.v1.agents import _reported_status
from sentinelwatch_backend.auth import create_access_token
from sentinelwatch_backend.auth.jwt import AGENT_TOKEN_TYPE
from sentinelwatch_backend.config import RetentionConfig
from sentinelwatch_backend.database import get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import Agent, Organization
from sentinelwatch_backend.models.agent import AgentStatus


def test_hosted_retention_effective_interval_is_fifteen_minutes():
    policy = RetentionConfig(hosted=True)
    assert policy.interval_seconds == 900
    assert policy.effective_interval_seconds(0) == 900
    assert policy.effective_interval_seconds(1) == 450
    assert policy.effective_interval_seconds(2) == 225
    assert policy.effective_interval_seconds(3) == 112.5
    assert policy.effective_interval_seconds(4) == 90


def test_legacy_interval_hours_only_configuration_keeps_working():
    policy = RetentionConfig(interval_hours=1)
    assert policy.interval_seconds is None
    assert policy.effective_interval_seconds(0) == 3600
    assert policy.effective_interval_seconds(1) == 1800
    assert policy.interval_hours == 1


def test_effective_interval_clamps_invalid_or_out_of_range_pressure_levels():
    policy = RetentionConfig(interval_seconds=900)
    assert policy.effective_interval_seconds(-1) == 900
    assert policy.effective_interval_seconds(99) == 90
    assert policy.effective_interval_seconds("not-a-level") == 900


def _token(agent_id: str) -> str:
    return create_access_token(
        {"sub": agent_id, "role": "agent", "credential_version": 0},
        expires_delta=timedelta(minutes=5),
        token_type=AGENT_TOKEN_TYPE,
    )


@pytest.fixture
async def api_client(test_config, db_session):
    org = Organization(id="org-p64", name="Phase 64", slug="org-p64")
    agent = Agent(
        id="agent-p64",
        organization_id=org.id,
        hostname="host-p64",
        machine_guid="guid-p64",
        os_version="Windows 11",
        agent_version="0.1.0",
        status=AgentStatus.PENDING,
        credential_version=0,
    )
    db_session.add_all([org, agent])
    await db_session.commit()
    app = create_app(test_config)

    async def override_db():
        yield db_session

    app.dependency_overrides[get_db] = override_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        yield client, db_session, agent
    app.dependency_overrides.clear()


class TestHeartbeatDiagnostics:
    @pytest.mark.asyncio
    async def test_heartbeat_persists_and_exposes_resource_and_capability_fields(self, api_client):
        client, db, agent = api_client
        auth = {"Authorization": f"Bearer {_token(agent.id)}"}
        health = {
            "agent_id": agent.id,
            "degraded": False,
            "disk_free_gb": 321.5,
            "disk_total_gb": 500.0,
            "disk_usage_percent": 4.2,
            "network_bytes_sent": 1000,
            "network_bytes_recv": 2000,
            "network_packets_sent": 10,
            "network_packets_recv": 20,
            "queue_depth": 3,
            "queue_bytes": 4096,
            "records_dropped": 0,
            "collectors": {"process": {"status": "healthy"}},
            "collector_capabilities": {
                "process": {"supported": True, "available": True, "reason": None},
                "eventlog": {"supported": True, "available": True, "reason": None},
            },
            "eventlog_channels": {"Security": {"available": True}},
            "persistent_queue": {"enabled": True, "spooled_batches": 1},
            "system": {"hostname": "host-p64", "system": "Windows"},
            "host": {"cpu_percent": 12.5, "process_count": 42},
            "health_metrics": {"session": {"records_generated": 12}},
            "endpoint_uptime_seconds": 100.0,
            "batches_sent": 2,
            "events_sent": 12,
        }
        response = await client.post(
            "/agent/v1/heartbeat",
            headers=auth,
            json={"agent_id": agent.id, "health": health, "version": "0.1.0"},
        )
        assert response.status_code == 200, response.text
        await db.refresh(agent)
        assert agent.status == AgentStatus.ONLINE.value
        assert agent.health_data["disk_free_gb"] == 321.5
        assert agent.health_data["collector_capabilities"]["eventlog"]["available"] is True

        health_response = await client.get(f"/agent/v1/health?agent_id={agent.id}", headers=auth)
        assert health_response.status_code == 200, health_response.text
        body = health_response.json()
        assert body["agent_id"] == agent.id
        assert body["disk_free_gb"] == 321.5
        assert body["disk_total_gb"] == 500.0
        assert body["network_bytes_sent"] == 1000
        assert body["network_bytes_recv"] == 2000
        assert body["network_packets_sent"] == 10
        assert body["network_packets_recv"] == 20
        assert body["collector_capabilities"]["process"]["supported"] is True
        assert body["collectors"]["process"]["status"] == "healthy"
        assert body["eventlog_channels"]["Security"]["available"] is True
        assert body["persistent_queue"]["spooled_batches"] == 1
        assert body["system"]["hostname"] == "host-p64"
        assert body["host"]["cpu_percent"] == 12.5
        assert body["health_metrics"]["session"]["records_generated"] == 12

    @pytest.mark.asyncio
    async def test_supported_but_unavailable_capability_marks_endpoint_degraded(self, api_client):
        client, db, agent = api_client
        response = await client.post(
            "/agent/v1/heartbeat",
            headers={"Authorization": f"Bearer {_token(agent.id)}"},
            json={
                "agent_id": agent.id,
                "health": {
                    "degraded": False,
                    "collector_capabilities": {
                        "eventlog": {
                            "supported": True,
                            "available": False,
                            "reason": "Windows Event Log API unavailable",
                        }
                    },
                },
                "version": "0.1.0",
            },
        )
        assert response.status_code == 200, response.text
        await db.refresh(agent)
        assert agent.status == AgentStatus.DEGRADED.value
        assert _reported_status(agent) == AgentStatus.DEGRADED.value

    @pytest.mark.asyncio
    async def test_heartbeat_health_identity_mismatch_marks_endpoint_degraded(self, api_client):
        client, db, agent = api_client
        response = await client.post(
            "/agent/v1/heartbeat",
            headers={"Authorization": f"Bearer {_token(agent.id)}"},
            json={
                "agent_id": agent.id,
                "health": {"agent_id": "some-other-agent", "degraded": False},
                "version": "0.1.0",
            },
        )
        assert response.status_code == 200, response.text
        await db.refresh(agent)
        assert agent.status == AgentStatus.DEGRADED.value

    @pytest.mark.asyncio
    async def test_old_agent_heartbeat_without_new_fields_remains_compatible(self, api_client):
        client, db, agent = api_client
        response = await client.post(
            "/agent/v1/heartbeat",
            headers={"Authorization": f"Bearer {_token(agent.id)}"},
            json={"agent_id": agent.id, "health": {"cpu_percent": 1.0}, "version": "0.1.0"},
        )
        assert response.status_code == 200, response.text
        health_response = await client.get(
            f"/agent/v1/health?agent_id={agent.id}",
            headers={"Authorization": f"Bearer {_token(agent.id)}"},
        )
        assert health_response.status_code == 200
        body = health_response.json()
        assert body["agent_id"] == agent.id
        assert body["disk_free_gb"] == 0
        assert body["collector_capabilities"] == {}
        assert body["degraded"] is False
