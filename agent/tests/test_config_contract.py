"""P7-05: the shipped example configuration must match the real API contract.

The backend mounts the agent router at ``/agent/v1``; dashboard routes live
under ``/api/v1``. The example file used to say ``/api/v1``, so an agent
configured from it built ``/api/v1/register`` and could never enroll.
"""

from pathlib import Path

import pytest

from sentinelwatch_agent.config import AgentConfig, BackendConfig
from sentinelwatch_agent.transport.http_client import HTTPClientConfig

AGENT_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = AGENT_ROOT.parent

ENDPOINTS = ("register", "telemetry", "heartbeat", "token/refresh", "config/poll")


def _join(base_url: str, prefix: str, endpoint: str) -> str:
    return f"{base_url.rstrip('/')}{prefix}/{endpoint}"


@pytest.mark.parametrize(
    "example_path",
    [
        AGENT_ROOT / "config" / "agent.yaml.example",
        REPO_ROOT / "config" / "agent.yaml.example",
    ],
)
def test_example_config_uses_the_agent_router_prefix(example_path):
    assert example_path.exists()
    config = AgentConfig.load_from_file(example_path)
    assert config.backend.api_prefix == "/agent/v1"


def test_code_default_matches_the_example():
    assert BackendConfig().api_prefix == "/agent/v1"


def test_client_prefix_is_not_doubled():
    config = AgentConfig.load_from_file(AGENT_ROOT / "config" / "agent.yaml.example")
    client = HTTPClientConfig.from_agent_config(config)
    for endpoint in ENDPOINTS:
        url = _join(client.base_url, client.api_prefix, endpoint)
        assert "/api/v1" not in url
        assert url.count("/agent/v1") == 1, url
        assert "/agent/v1/agent/v1" not in url
