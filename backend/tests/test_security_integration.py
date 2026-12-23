"""HTTP and database integration tests for the enterprise security controls."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
import time
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from sentinelwatch_backend.api.v1.agent_communication import _make_agent_access_token
from sentinelwatch_backend.auth import hash_password
from sentinelwatch_backend.config import BackendConfig, set_config
from sentinelwatch_backend.database import Base, get_db
from sentinelwatch_backend.logging import reset_audit_chain, setup_audit_logging
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import (
    Agent,
    Alert,
    AuditLog,
    Evidence,
    Organization,
    OrganizationMembership,
    OrganizationRole,
    User,
)
from sentinelwatch_backend.models.agent_status import AgentStatus
from sentinelwatch_backend.models.audit import AuditActorType, AuditResult
from sentinelwatch_backend.models.user import UserRole, UserStatus
from sentinelwatch_backend.security.agent_integrity import check_agent_liveness
from sentinelwatch_backend.security.evidence_integrity import compute_evidence_hash

PASSWORD = "Unit-Test-Only-Password-2026!"
JWT_SECRET = "test-only-jwt-secret-not-for-production-2026"


def _totp(secret: str, offset: int = 0) -> str:
    key = base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8), casefold=True)
    counter = int(time.time()) // 30 + offset
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    index = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[index:index + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{value:06d}"


@pytest_asyncio.fixture()
async def security_app(tmp_path):
    audit_file = tmp_path / "audit.log"
    config = BackendConfig(
        database={"url": f"sqlite+aiosqlite:///{tmp_path / 'security.db'}"},
        server={"debug": True},
        auth={"jwt_secret": JWT_SECRET},
        audit={"enabled": True, "file": str(audit_file)},
        rate_limiting={"enabled": False},
        agent_monitoring={"liveness_check_enabled": False},
    )
    set_config(config)
    audit_logger = setup_audit_logging(config)
    engine = create_async_engine(config.database.url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    mfa_secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
    now = datetime.now(timezone.utc)
    async with factory() as session:
        session.add_all(
            [
                Organization(id="org-a", name="Tenant A", slug="tenant-a"),
                Organization(id="org-b", name="Tenant B", slug="tenant-b"),
                User(
                    id="user-mfa",
                    username="mfa-user",
                    email="mfa@example.test",
                    password_hash=hash_password(PASSWORD),
                    role=UserRole.ADMIN,
                    status=UserStatus.ACTIVE,
                    mfa_enabled=True,
                    mfa_secret=mfa_secret,
                ),
                User(
                    id="user-admin",
                    username="admin-a",
                    email="admin@example.test",
                    password_hash=hash_password(PASSWORD),
                    role=UserRole.ADMIN,
                    status=UserStatus.ACTIVE,
                ),
                OrganizationMembership(
                    id="m-mfa", organization_id="org-a", user_id="user-mfa",
                    role=OrganizationRole.OWNER,
                ),
                OrganizationMembership(
                    id="m-admin", organization_id="org-a", user_id="user-admin",
                    role=OrganizationRole.OWNER,
                ),
                Agent(
                    id="agent-a",
                    organization_id="org-a",
                    hostname="host-a",
                    machine_guid="guid-a",
                    os_version="Windows 11",
                    agent_version="test",
                    status=AgentStatus.ONLINE,
                    cert_fingerprint="c" * 64,
                    credential_version=1,
                    last_heartbeat=now,
                ),
                Agent(
                    id="agent-b",
                    organization_id="org-b",
                    hostname="host-b",
                    machine_guid="guid-b",
                    os_version="Windows 11",
                    agent_version="test",
                    status=AgentStatus.ONLINE,
                    credential_version=1,
                    last_heartbeat=now,
                ),
            ]
        )
        await session.commit()

    app = create_app(config)

    async def override_get_db():
        async with factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db

    yield app, factory, audit_file

    app.dependency_overrides.clear()
    for handler in list(audit_logger.handlers):
        handler.close()
        audit_logger.removeHandler(handler)
    reset_audit_chain()
    await engine.dispose()
    set_config(None)


async def _login_admin(client: AsyncClient, username: str = "admin-a"):
    response = await client.post(
        "/api/v1/auth/login", data={"username": username, "password": PASSWORD}
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


# ---------------------------------------------------------------------------
# P0.1 authentication hardening and audit events
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_mfa_failures_count_toward_lockout_and_are_audited(security_app):
    app, factory, audit_file = security_app
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        for _attempt in range(5):
            response = await client.post(
                "/api/v1/auth/login",
                data={"username": "mfa-user", "password": PASSWORD, "mfa_code": "000000"},
            )
            assert response.status_code == 401
            assert response.json()["detail"] == "A valid authenticator code is required"

    async with factory() as session:
        user = await session.get(User, "user-mfa")
        assert user.failed_login_attempts == 5
        assert user.locked_until is not None

    content = audit_file.read_text(encoding="utf-8")
    assert "invalid_mfa_code" in content
    assert "auth.account_locked" in content
    assert PASSWORD not in content
    entries = [json.loads(line) for line in content.splitlines() if line.strip()]
    assert all(entry.get("entry_hash") for entry in entries)


@pytest.mark.asyncio
async def test_successful_mfa_login_resets_attempts_and_records_audit(security_app):
    app, factory, audit_file = security_app
    secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # One bad MFA attempt, then a valid one: counter must reset only on success.
        bad = await client.post(
            "/api/v1/auth/login",
            data={"username": "mfa-user", "password": PASSWORD, "mfa_code": "000000"},
        )
        assert bad.status_code == 401
        good = await client.post(
            "/api/v1/auth/login",
            data={"username": "mfa-user", "password": PASSWORD, "mfa_code": _totp(secret)},
        )
        assert good.status_code == 200, good.text

    async with factory() as session:
        user = await session.get(User, "user-mfa")
        assert user.failed_login_attempts == 0
        assert user.locked_until is None
        assert user.last_login_ip

    entries = [
        json.loads(line)
        for line in audit_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    login_success = [e for e in entries if e["action"] == "auth.login" and e["result"] == "success"]
    assert login_success and login_success[-1]["details"]["mfa_used"] is True
    assert PASSWORD not in audit_file.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_admin_user_role_change_is_audited_in_database(security_app):
    app, factory, _audit_file = security_app
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        token = await _login_admin(client)
        headers = {"Authorization": f"Bearer {token}"}
        response = await client.patch(
            "/api/v1/organizations/org-a/members/user-admin",
            json={"role": "analyst"},
            headers=headers,
        )
        assert response.status_code == 200, response.text
    async with factory() as session:
        row = (await session.execute(
            select(AuditLog).where(AuditLog.action == "organization.member_role_changed")
        )).scalar_one_or_none()
        assert row is not None
        assert row.organization_id == "org-a"
        assert row.details["new_role"] == "analyst"
        assert row.actor_id == "user-admin"


@pytest.mark.asyncio
async def test_authorization_denial_is_audited(security_app):
    app, factory, audit_file = security_app
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        token = await _login_admin(client)
        headers = {"Authorization": f"Bearer {token}"}
        # Self-demote to analyst, then call an owner/admin endpoint.
        demote = await client.patch(
            "/api/v1/organizations/org-a/members/user-admin",
            json={"role": "analyst"},
            headers=headers,
        )
        assert demote.status_code == 200, demote.text
        denied = await client.patch(
            "/api/v1/organizations/org-a/members/user-mfa",
            json={"role": "analyst"},
            headers=headers,
        )
        assert denied.status_code == 403
        assert denied.json()["detail"] == "Organization administrator access required"

    entries = [
        json.loads(line)
        for line in audit_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    denial = [e for e in entries if e["action"] == "authorization.denied"]
    assert len(denial) == 1
    assert denial[0]["actor_id"] == "user-admin"
    assert denial[0]["result"] == "failure"
    assert denial[0]["details"]["reason"] == "organization_admin_required"
    assert denial[0]["details"]["organization_id"] == "org-a"
    assert denial[0].get("entry_hash")


# ---------------------------------------------------------------------------
# P1.4 tamper detection and heartbeat liveness
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_heartbeat_tamper_report_creates_alert_and_audit(security_app):
    app, factory, _audit_file = security_app
    async with factory() as session:
        agent = await session.get(Agent, "agent-a")
        token = _make_agent_access_token(agent)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/agent/v1/heartbeat",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "agent_id": "agent-a",
                "version": "0.1.0",
                "health": {
                    "config_version": 0,
                    "integrity": {"binary_sha256": "a" * 64, "binary_modified": True},
                },
            },
        )
        assert response.status_code == 200, response.text
        # Same finding again inside the dedup window must not duplicate the alert.
        response = await client.post(
            "/agent/v1/heartbeat",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "agent_id": "agent-a",
                "version": "0.1.0",
                "health": {
                    "config_version": 0,
                    "integrity": {"binary_sha256": "a" * 64, "binary_modified": True},
                },
            },
        )
        assert response.status_code == 200

    async with factory() as session:
        alerts = (await session.execute(
            select(Alert).where(Alert.rule_id == "AGT-001", Alert.agent_id == "agent-a")
        )).scalars().all()
        assert len(alerts) == 1
        assert alerts[0].severity == "high"
        audit = (await session.execute(
            select(AuditLog).where(AuditLog.action == "agent.tamper_detected")
        )).scalars().all()
        assert len(audit) == 1
        agent = await session.get(Agent, "agent-a")
        assert agent.health_alerts[0]["rule_id"] == "AGT-001"
        # A later heartbeat with a different hash is flagged even without a local flag.
        assert agent.health_data["integrity"]["binary_modified"] is True


@pytest.mark.asyncio
async def test_heartbeat_hash_change_between_beats_is_detected(security_app):
    app, factory, _audit_file = security_app
    async with factory() as session:
        agent = await session.get(Agent, "agent-a")
        token = _make_agent_access_token(agent)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        for digest in ("a" * 64, "b" * 64):
            response = await client.post(
                "/agent/v1/heartbeat",
                headers={"Authorization": f"Bearer {token}"},
                json={
                    "agent_id": "agent-a",
                    "version": "0.1.0",
                    "health": {"config_version": 0, "integrity": {"binary_sha256": digest}},
                },
            )
            assert response.status_code == 200

    async with factory() as session:
        alerts = (await session.execute(
            select(Alert).where(Alert.rule_id == "AGT-001", Alert.agent_id == "agent-a")
        )).scalars().all()
        assert len(alerts) == 1
        assert "previous heartbeat" in alerts[0].summary


@pytest.mark.asyncio
async def test_clean_heartbeat_raises_no_integrity_alert(security_app):
    app, factory, _audit_file = security_app
    async with factory() as session:
        agent = await session.get(Agent, "agent-a")
        token = _make_agent_access_token(agent)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/agent/v1/heartbeat",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "agent_id": "agent-a",
                "version": "0.1.0",
                "health": {
                    "config_version": 0,
                    "integrity": {"binary_sha256": "a" * 64, "binary_modified": False},
                },
            },
        )
        assert response.status_code == 200
    async with factory() as session:
        alerts = (await session.execute(select(Alert).where(Alert.agent_id == "agent-a"))).scalars().all()
        assert alerts == []


@pytest.mark.asyncio
async def test_liveness_check_alerts_once_for_stale_agent(security_app):
    _app, factory, _audit_file = security_app
    now = datetime.now(timezone.utc)
    async with factory() as session:
        agent = await session.get(Agent, "agent-a")
        agent.last_heartbeat = now - timedelta(hours=2)
        await session.commit()
    async with factory() as session:
        alerted = await check_agent_liveness(session, now=now, threshold_seconds=900)
        assert alerted == ["agent-a"]
    async with factory() as session:
        # Within the alert interval no second alert is created.
        assert await check_agent_liveness(session, now=now, threshold_seconds=900) == []
        alerts = (await session.execute(
            select(Alert).where(Alert.rule_id == "AGT-004", Alert.agent_id == "agent-a")
        )).scalars().all()
        assert len(alerts) == 1
        assert "heartbeat" in alerts[0].summary.lower()
        audit = (await session.execute(
            select(AuditLog).where(AuditLog.action == "agent.heartbeat_missed")
        )).scalars().all()
        assert len(audit) == 1


# ---------------------------------------------------------------------------
# P2.3 evidence integrity over HTTP
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_evidence_access_verifies_hash_flags_tampering_and_audits(security_app):
    app, factory, _audit_file = security_app
    now = datetime.now(timezone.utc)
    records = [{"pid": 4242, "name": "sample.exe"}]
    async with factory() as session:
        session.add_all(
            [
                Alert(
                    id="alert-good", agent_id="agent-a", rule_id="PR-001",
                    rule_name="Lookalike Process Name", severity="high", status="new",
                    summary="good", evidence_id="ev-good", created_at=now, updated_at=now,
                ),
                Evidence(
                    id="ev-good", alert_id="alert-good", telemetry_type="process",
                    raw_records=records, sha256=compute_evidence_hash(records),
                    collected_at=now, size_bytes=32,
                ),
                Alert(
                    id="alert-bad", agent_id="agent-a", rule_id="PR-001",
                    rule_name="Lookalike Process Name", severity="high", status="new",
                    summary="bad", evidence_id="ev-bad", created_at=now, updated_at=now,
                ),
                Evidence(
                    id="ev-bad", alert_id="alert-bad", telemetry_type="process",
                    raw_records=[{"pid": 1, "name": "changed.exe"}],
                    sha256=compute_evidence_hash(records),
                    collected_at=now, size_bytes=32,
                ),
                Alert(
                    id="alert-legacy", agent_id="agent-a", rule_id="PR-001",
                    rule_name="Lookalike Process Name", severity="high", status="new",
                    summary="legacy", evidence_id="ev-legacy", created_at=now, updated_at=now,
                ),
                Evidence(
                    id="ev-legacy", alert_id="alert-legacy", telemetry_type="process",
                    raw_records=records, sha256=None, collected_at=now, size_bytes=32,
                ),
                Alert(
                    id="alert-foreign", agent_id="agent-b", rule_id="PR-001",
                    rule_name="Lookalike Process Name", severity="high", status="new",
                    summary="foreign", evidence_id="ev-foreign", created_at=now, updated_at=now,
                ),
                Evidence(
                    id="ev-foreign", alert_id="alert-foreign", telemetry_type="process",
                    raw_records=records, sha256=compute_evidence_hash(records),
                    collected_at=now, size_bytes=32,
                ),
            ]
        )
        await session.commit()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        token = await _login_admin(client)
        headers = {"Authorization": f"Bearer {token}"}

        good = await client.get("/api/v1/alerts/alert-good/evidence", headers=headers)
        assert good.status_code == 200
        assert good.json()["integrity_verified"] is True
        assert good.json()["integrity_status"] == "verified"
        assert good.json()["sha256"] == compute_evidence_hash(records)

        bad = await client.get("/api/v1/alerts/alert-bad/evidence", headers=headers)
        assert bad.status_code == 200
        assert bad.json()["integrity_verified"] is False
        assert bad.json()["integrity_status"] == "mismatch"

        legacy = await client.get("/api/v1/alerts/alert-legacy/evidence", headers=headers)
        assert legacy.status_code == 200
        assert legacy.json()["integrity_verified"] is None
        assert legacy.json()["integrity_status"] == "legacy_unverified"

        foreign = await client.get("/api/v1/alerts/alert-foreign/evidence", headers=headers)
        assert foreign.status_code == 404

        missing = await client.get("/api/v1/alerts/missing-alert/evidence", headers=headers)
        assert missing.status_code == 404

    async with factory() as session:
        rows = (await session.execute(
            select(AuditLog).where(AuditLog.action == "evidence.accessed")
        )).scalars().all()
        assert len(rows) == 3
        bad_row = next(row for row in rows if row.details["alert_id"] == "alert-bad")
        assert bad_row.result == AuditResult.FAILURE
        assert bad_row.details["integrity_status"] == "mismatch"
        # No cross-tenant audit row was created.
        assert all(row.details["alert_id"] != "alert-foreign" for row in rows)


@pytest.mark.asyncio
async def test_investigation_export_verifies_evidence_and_scopes_audit_notes(security_app):
    app, factory, _audit_file = security_app
    now = datetime.now(timezone.utc)
    records = [{"pid": 7, "name": "sample.exe"}]
    async with factory() as session:
        session.add_all(
            [
                Alert(
                    id="alert-exp", agent_id="agent-a", rule_id="PR-001",
                    rule_name="Lookalike Process Name", severity="high", status="new",
                    summary="export", evidence_id="ev-exp", created_at=now, updated_at=now,
                ),
                Evidence(
                    id="ev-exp", alert_id="alert-exp", telemetry_type="process",
                    raw_records=records, sha256=compute_evidence_hash(records),
                    collected_at=now, size_bytes=32,
                ),
                AuditLog(
                    id="note-own", organization_id="org-a", actor_type=AuditActorType.USER,
                    actor_id="user-admin", actor_name="admin-a", action="alert.triaged",
                    resource_type="alert", resource_id="alert-exp", result=AuditResult.SUCCESS,
                    timestamp=now,
                ),
                AuditLog(
                    id="note-foreign", organization_id="org-b", actor_type=AuditActorType.USER,
                    actor_id="user-b", actor_name="b", action="alert.triaged",
                    resource_type="alert", resource_id="alert-exp", result=AuditResult.SUCCESS,
                    timestamp=now,
                ),
            ]
        )
        await session.commit()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        token = await _login_admin(client)
        headers = {"Authorization": f"Bearer {token}"}
        response = await client.get("/api/v1/reports/investigation/alert-exp", headers=headers)
        assert response.status_code == 200, response.text
        assert response.headers["x-evidence-integrity"] == "verified"
        assert response.headers["x-evidence-integrity-verified"] == "true"
        assert response.headers["x-evidence-sha256"] == compute_evidence_hash(records)
        payload = response.json()
        assert payload["evidence"] == records
        assert [n["action"] for n in payload["investigation_notes"]] == ["alert.triaged"]

    async with factory() as session:
        rows = (await session.execute(
            select(AuditLog).where(AuditLog.action == "report.investigation.export")
        )).scalars().all()
        assert len(rows) == 1
        assert rows[0].details["evidence_integrity_status"] == "verified"
        assert rows[0].result == AuditResult.SUCCESS


# ---------------------------------------------------------------------------
# P2.1 client certificate enforcement on agent endpoints
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture()
async def mtls_app(tmp_path):
    config = BackendConfig(
        database={"url": f"sqlite+aiosqlite:///{tmp_path / 'mtls.db'}"},
        server={"debug": True},
        auth={"jwt_secret": JWT_SECRET},
        tls={
            "enabled": True,
            "require_client_cert": True,
            "client_certificate_header": "X-Client-Cert-SHA256",
            "trusted_proxy_ips": ["127.0.0.1"],
        },
        rate_limiting={"enabled": False},
        agent_monitoring={"liveness_check_enabled": False},
    )
    set_config(config)
    engine = create_async_engine(config.database.url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    fingerprint = "d" * 64
    async with factory() as session:
        session.add(Organization(id="org-a", name="Tenant A", slug="tenant-a"))
        await session.flush()
        session.add(
            Agent(
                id="agent-mtls",
                organization_id="org-a",
                hostname="host-mtls",
                machine_guid="guid-mtls",
                os_version="Windows 11",
                agent_version="test",
                status=AgentStatus.ONLINE,
                cert_fingerprint=fingerprint,
                credential_version=1,
            )
        )
        await session.commit()
    app = create_app(config)

    async def override_get_db():
        async with factory() as session:
            yield session
            await session.commit()

    app.dependency_overrides[get_db] = override_get_db
    async with factory() as session:
        agent = await session.get(Agent, "agent-mtls")
        token = _make_agent_access_token(agent)
    yield app, token, fingerprint
    app.dependency_overrides.clear()
    await engine.dispose()
    set_config(None)


@pytest.mark.asyncio
async def test_agent_endpoint_requires_matching_client_certificate_when_enabled(mtls_app):
    app, token, fingerprint = mtls_app
    formatted = ":".join(fingerprint[i:i + 2].upper() for i in range(0, len(fingerprint), 2))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        headers = {"Authorization": f"Bearer {token}"}
        missing = await client.get("/agent/v1/health?agent_id=agent-mtls", headers=headers)
        assert missing.status_code == 401
        wrong = await client.get(
            "/agent/v1/health?agent_id=agent-mtls",
            headers={**headers, "X-Client-Cert-SHA256": "e" * 64},
        )
        assert wrong.status_code == 401
        good = await client.get(
            "/agent/v1/health?agent_id=agent-mtls",
            headers={**headers, "X-Client-Cert-SHA256": formatted},
        )
        assert good.status_code == 200, good.text
