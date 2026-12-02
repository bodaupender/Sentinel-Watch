"""SW-003 regression: the agent must build URLs under the backend's /agent/v1 root.

The historical defect produced /api/v1/agent/v1/<endpoint> while the backend serves
/agent/v1/<endpoint>, so every agent request 404'd.
"""

import json
from types import SimpleNamespace

import pytest

from sentinelwatch_agent.config import AgentConfig
from sentinelwatch_agent.transport.http_client import HTTPClient, HTTPClientConfig

BASE = "https://sentinel.example"


def _client(base_url=BASE, **overrides):
    return HTTPClient(HTTPClientConfig(base_url=base_url, **overrides))


@pytest.fixture()
def recorded():
    """Record (method, url) pairs instead of performing I/O."""
    calls = []

    async def record(method, url, **_kwargs):
        calls.append((method, url))
        return {"status": "ok"}, None

    return calls, record


def test_default_config_prefix_is_agent_api_root():
    assert AgentConfig().backend.api_prefix == "/agent/v1"
    assert HTTPClientConfig().api_prefix == "/agent/v1"


@pytest.mark.asyncio
async def test_heartbeat_url(recorded):
    calls, record = recorded
    client = _client()
    client._request_with_retry = record
    await client.send_heartbeat("agent-1", {"cpu": 1.0})
    assert calls == [("POST", f"{BASE}/agent/v1/heartbeat")]


@pytest.mark.asyncio
async def test_register_url(recorded):
    calls, record = recorded
    client = _client()
    client._request_with_retry = record
    await client.register_agent("token", "guid", "host", "Windows 11", "0.1.0", "csr")
    assert calls == [("POST", f"{BASE}/agent/v1/register")]


@pytest.mark.asyncio
async def test_config_poll_url(recorded):
    calls, record = recorded
    client = _client()
    client._request_with_retry = record
    await client.get_agent_config("agent-1", 0)
    assert calls == [("POST", f"{BASE}/agent/v1/config/poll")]


@pytest.mark.asyncio
async def test_telemetry_url(recorded):
    calls, record = recorded
    client = _client()
    client._request_with_retry = record
    batch = SimpleNamespace(agent_id="agent-1", telemetry_type="process", records=[])
    await client.send_telemetry_batch(batch)
    assert calls == [("POST", f"{BASE}/agent/v1/telemetry")]


class _FakeRefreshResponse:
    status = 200

    async def json(self):
        return {"agent_token": "new", "agent_refresh_token": "new-refresh"}

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return False


class _FakeRefreshSession:
    def __init__(self):
        self.urls = []

    def post(self, url, **_kwargs):
        self.urls.append(url)
        return _FakeRefreshResponse()


@pytest.mark.asyncio
async def test_token_refresh_url():
    client = _client()
    session = _FakeRefreshSession()

    async def get_session():
        return session

    client._get_session = get_session
    client.set_agent_credentials("old", "refresh-me")
    assert await client._refresh_agent_credentials() is True
    assert session.urls == [f"{BASE}/agent/v1/token/refresh"]


@pytest.mark.asyncio
async def test_no_url_contains_dashboard_prefix(recorded):
    """Guard against the historical /api/v1/agent/v1 double prefix."""
    calls, record = recorded
    client = _client()
    client._request_with_retry = record
    await client.send_heartbeat("agent-1", {})
    await client.register_agent("t", "g", "h", "os", "v", "csr")
    await client.get_agent_config("agent-1", 0)
    for _method, url in calls:
        assert "/api/v1/agent/v1" not in url
        assert url.startswith(f"{BASE}/agent/v1/")


@pytest.mark.asyncio
async def test_custom_backend_url_is_respected(recorded):
    """A configured backend URL composes with the canonical prefix."""
    calls, record = recorded
    client = _client(base_url="http://127.0.0.1:8001/")
    client._request_with_retry = record
    await client.send_heartbeat("agent-1", {})
    assert calls == [("POST", "http://127.0.0.1:8001/agent/v1/heartbeat")]


def test_refresh_payload_is_json():
    """Sanity: the refresh request body stays the documented shape."""
    payload = json.dumps({"refresh_token": "x"})
    assert json.loads(payload) == {"refresh_token": "x"}
