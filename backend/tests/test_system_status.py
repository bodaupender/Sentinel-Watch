"""Authenticated dashboard status endpoint tests."""

from __future__ import annotations

import asyncio

import pytest
from httpx import ASGITransport, AsyncClient

from sentinelwatch_backend import db_init
from sentinelwatch_backend import health as health_module
from sentinelwatch_backend.auth import create_access_token
from sentinelwatch_backend.database import get_db
from sentinelwatch_backend.health import HealthChecker, HealthStatus
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import User
from sentinelwatch_backend.models.user import UserRole, UserStatus


@pytest.fixture
async def status_client(test_config, db_session):
    user = User(
        id="u-status",
        username="status-user",
        email="status@example.test",
        password_hash="unused",
        role=UserRole.ANALYST,
        status=UserStatus.ACTIVE,
    )
    db_session.add(user)
    await db_session.commit()
    app = create_app(test_config)

    async def override_db():
        yield db_session

    app.dependency_overrides[get_db] = override_db
    token = create_access_token({"sub": user.id, "role": "analyst", "pwd_ts": 0})
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        yield client, {"Authorization": f"Bearer {token}"}
    app.dependency_overrides.clear()


async def test_system_status_requires_authentication(status_client):
    client, _ = status_client
    response = await client.get("/api/v1/system/status")
    assert response.status_code == 401
    assert "database" not in response.text


async def test_system_status_rejects_an_invalid_token(status_client):
    client, _ = status_client
    response = await client.get(
        "/api/v1/system/status", headers={"Authorization": "Bearer invalid-token"}
    )
    assert response.status_code == 401
    assert "database" not in response.text


async def test_system_status_is_healthy_when_database_is_ready(status_client):
    client, headers = status_client
    db_init._startup_state = {**db_init.get_startup_state(), "ready": True, "attempted": True}
    response = await client.get("/api/v1/system/status", headers=headers)
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "healthy"
    assert response.json()["database"] == "ready"
    assert response.headers["cache-control"] == "no-store"
    assert set(response.json()) == {"status", "database", "timestamp"}


async def test_system_status_reports_degraded_database_without_details(status_client, monkeypatch):
    client, headers = status_client
    db_init._startup_state = {**db_init.get_startup_state(), "ready": True, "attempted": True}

    async def unavailable(self, db):
        return HealthStatus(
            healthy=False,
            component="database",
            details={"status": "disconnected", "detail": "private detail"},
        )

    monkeypatch.setattr(HealthChecker, "check_database", unavailable)
    response = await client.get("/api/v1/system/status", headers=headers)
    assert response.status_code == 200
    assert response.json()["status"] == "degraded"
    assert response.json()["database"] == "unavailable"
    assert "private detail" not in response.text
    assert set(response.json()) == {"status", "database", "timestamp"}
    assert response.headers["cache-control"] == "no-store"


async def test_system_status_timeout_reports_degraded_without_details(status_client, monkeypatch):
    client, headers = status_client
    db_init._startup_state = {**db_init.get_startup_state(), "ready": True, "attempted": True}
    entered = asyncio.Event()

    async def slow(self, db):
        entered.set()
        await asyncio.sleep(10)
        return HealthStatus(healthy=True, component="database", details={})

    monkeypatch.setattr(HealthChecker, "check_database", slow)
    monkeypatch.setattr(health_module, "_READINESS_TIMEOUT_SECONDS", 0.05)
    response = await asyncio.wait_for(
        client.get("/api/v1/system/status", headers=headers), timeout=2
    )
    assert entered.is_set()
    assert response.status_code == 200
    assert response.json()["status"] == "degraded"
    assert response.json()["database"] == "unavailable"
    assert set(response.json()) == {"status", "database", "timestamp"}
    assert "timeout" not in response.text.lower()
    assert response.headers["cache-control"] == "no-store"


async def test_system_status_exception_reports_degraded_without_details(status_client, monkeypatch):
    client, headers = status_client
    db_init._startup_state = {**db_init.get_startup_state(), "ready": True, "attempted": True}

    async def broken(self, db):
        raise RuntimeError("postgresql://user:secret@host/db failed")

    monkeypatch.setattr(HealthChecker, "check_database", broken)
    response = await client.get("/api/v1/system/status", headers=headers)
    assert response.status_code == 200
    assert response.json()["status"] == "degraded"
    assert response.json()["database"] == "unavailable"
    assert "secret" not in response.text
    assert "postgresql" not in response.text
    assert set(response.json()) == {"status", "database", "timestamp"}


async def test_system_status_reports_starting_before_database_initialization(status_client):
    client, headers = status_client
    db_init.reset_startup_state()
    response = await client.get("/api/v1/system/status", headers=headers)
    assert response.status_code == 200
    assert response.json()["status"] == "starting"
    assert response.json()["database"] == "starting"
    assert set(response.json()) == {"status", "database", "timestamp"}
    assert response.headers["cache-control"] == "no-store"
