"""Defense-in-depth tests for private operational endpoints."""

from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from sentinelwatch_backend.config import BackendConfig
from sentinelwatch_backend.main import _private_operational_target, create_app

PUBLIC_HOST = "api.sentinelwatch.us.ci"
TEST_HOST = "api-test.sentinelwatch.us.ci"


def _app() -> object:
    config = BackendConfig(
        database={"url": "sqlite+aiosqlite:///:memory:"},
        server={
            "debug": True,
            "allowed_hosts": f"{PUBLIC_HOST},{TEST_HOST},127.0.0.1,localhost,::1",
        },
        auth={"jwt_secret": "test-secret-key-for-testing-only"},
        rate_limiting={"enabled": False},
    )
    return create_app(config)


@pytest.mark.parametrize(
    ("host", "path"),
    [
        (PUBLIC_HOST, "/ready"),
        (PUBLIC_HOST, "/ready/"),
        (PUBLIC_HOST, "/health/detailed"),
        (PUBLIC_HOST, "/metrics"),
        (PUBLIC_HOST, "/metrics/"),
        (PUBLIC_HOST, "/health%2Fdetailed"),
        (PUBLIC_HOST, "/health%2Fdetailed/"),
        (PUBLIC_HOST, "/metrics%2F"),
        (PUBLIC_HOST, "/%2e%2e/ready"),
        (TEST_HOST, "/ready%2F"),
        (TEST_HOST, "/health%2Fdetailed"),
        (TEST_HOST, "/metrics%2F"),
    ],
)
async def test_public_private_operational_paths_are_blocked(host, path):
    app = _app()
    async with AsyncClient(transport=ASGITransport(app=app), base_url=f"https://{host}") as client:
        response = await client.get(path)
    assert response.status_code == 404, response.text
    assert "location" not in response.headers
    assert response.headers["cache-control"] == "no-store"
    assert "checks" not in response.text
    assert "python_gc" not in response.text


def test_repeated_slash_and_encoded_private_paths_are_recognized():
    assert _private_operational_target("//ready", b"//ready")
    assert _private_operational_target("", b"/health%2Fdetailed")
    assert _private_operational_target("/foo/../metrics", b"/foo/../metrics")
    assert not _private_operational_target("/health", b"/health")


async def test_local_plain_readiness_probe_remains_available():
    app = _app()
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="https://127.0.0.1:8001"
    ) as client:
        response = await client.get("/ready")
    assert response.status_code in {200, 503}
    assert "location" not in response.headers


async def test_local_encoded_private_path_is_blocked():
    app = _app()
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="https://127.0.0.1:8001"
    ) as client:
        response = await client.get("/health%2Fdetailed")
    assert response.status_code == 404
    assert "checks" not in response.text


async def test_public_health_availability_endpoint_is_unchanged():
    app = _app()
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url=f"https://{PUBLIC_HOST}"
    ) as client:
        response = await client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
