"""Phase 67 PostgreSQL compatibility acceptance (isolated disposable cluster).

Runs only when an isolated, marker-verified disposable PostgreSQL target is
supplied through the SW_TEST_DATABASE_* environment variables. Normal SQLite
unit runs skip this module. It never connects to the real application database.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from pathlib import Path
from urllib.parse import unquote

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from sentinelwatch_backend.auth import hash_password
from sentinelwatch_backend.config import BackendConfig, set_config
from sentinelwatch_backend.database import get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import (
    NotificationOutbox,
    NotificationPreference,
    OrganizationMembership,
    User,
)
from sentinelwatch_backend.models.user import UserRole, UserStatus
from sentinelwatch_backend.notifications.providers import MockProvider
from sentinelwatch_backend.notifications.worker import process_outbox_once
from sentinelwatch_backend.security.database_isolation import (
    redact_database_url,
    validate_database_target,
    verify_test_database_identity,
)

PG_URL = os.getenv("SW_TEST_DATABASE_URL", "")
ISOLATED = os.getenv("SW_TEST_DATABASE_ISOLATION", "") == "1"
pytestmark = pytest.mark.skipif(
    not (ISOLATED and PG_URL.startswith("postgresql+asyncpg://")),
    reason="Requires marker-verified disposable PostgreSQL (SW_TEST_DATABASE_ISOLATION=1).",
)

PASSWORD = "Phase67-PG-Only-Test-Password-2026!"
NEW_PASSWORD = "Phase67-PG-Test-New-Password-456!"


class RecorderProvider(MockProvider):
    def __init__(self) -> None:
        super().__init__()
        self.messages = []

    async def send(self, message):
        self.messages.append(message)
        return await super().send(message)


def _token_from_outbox(row: NotificationOutbox) -> str:
    match = re.search(r"token=([A-Za-z0-9_%\-]+)", row.text_body)
    assert match, row.text_body
    return unquote(match.group(1))


def _code_from_outbox(row: NotificationOutbox) -> str:
    match = re.search(r"\b[0-9a-f]{32}\b", row.text_body)
    assert match, row.text_body
    return match.group(0)


@pytest_asyncio.fixture()
async def pg_env():
    config = BackendConfig(
        database={"url": PG_URL},
        server={"debug": False},
        auth={
            "jwt_secret": "phase67-postgres-compat-test-only-secret-0000000000",
            "self_registration_enabled": True,
            "refresh_cookie_samesite": "strict",
        },
        notifications={
            "email_enabled": True,
            "provider": "mock",
            "frontend_url": "https://localhost:3000",
        },
        rate_limiting={"enabled": False},
    )
    validate_database_target(PG_URL, operation="config")
    set_config(config)
    engine = create_async_engine(PG_URL)
    async with engine.connect() as conn:
        await verify_test_database_identity(conn, PG_URL)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    app = create_app(config)

    async def override_db():
        async with factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_db
    try:
        yield {"app": app, "config": config, "factory": factory, "engine": engine}
    finally:
        await engine.dispose()
        set_config(None)


def _client(app):
    return AsyncClient(transport=ASGITransport(app=app), base_url="https://test")


@pytest.mark.asyncio
@pytest.mark.usefixtures("simulated_signup_delivery")
async def test_isolated_postgres_auth_email_invitation_and_outbox_flow(pg_env):
    app = pg_env["app"]
    factory = pg_env["factory"]
    suffix = uuid.uuid4().hex[:8]
    owner_email = f"p67-pg-{suffix}-owner@example.com"
    owner_username = f"p67-pg-owner-{suffix}"
    unverified_email = f"p67-pg-{suffix}-unverified@example.com"
    unverified_username = f"p67-pg-unverified-{suffix}"
    invite_email = f"p67-pg-{suffix}-invite@example.com"
    invite_username = f"p67-pg-invite-{suffix}"
    evidence: dict = {
        "database": redact_database_url(PG_URL),
        "steps": {},
        "secrets_redacted": True,
    }

    async with pg_env["engine"].connect() as conn:
        version = await conn.scalar(text("SHOW server_version"))
        revision = await conn.scalar(text("SELECT version_num FROM alembic_version"))
        tables = await conn.scalar(
            text(
                "SELECT count(*) FROM pg_tables WHERE schemaname='public' "
                "AND tablename <> 'test_isolation_marker'"
            )
        )
        is_super = await conn.scalar(
            text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
        )
        marker_present = await conn.scalar(
            text("SELECT to_regclass('public.test_isolation_marker') IS NOT NULL")
        )
    evidence["server_version"] = str(version)
    evidence["alembic_revision"] = str(revision)
    evidence["table_count"] = int(tables)
    evidence["is_superuser"] = bool(is_super)
    evidence["marker_table_present"] = bool(marker_present)
    assert not is_super and marker_present and tables >= 27

    async with _client(app) as client, _client(app) as replay_client:
        # 1. Signup code uses PostgreSQL upsert for challenge + budget rows.
        sent = await client.post("/api/v1/auth/register/code", json={"email": owner_email})
        assert sent.status_code == 202, sent.text
        async with factory() as session:
            challenge_row = await session.scalar(
                select(NotificationOutbox)
                .where(
                    NotificationOutbox.kind == "verification_code",
                    NotificationOutbox.to_email == owner_email,
                )
                .order_by(NotificationOutbox.created_at.desc())
                .limit(1)
            )
            assert challenge_row is not None
            code = _code_from_outbox(challenge_row)
        registered = await client.post(
            "/api/v1/auth/register",
            json={
                "username": owner_username,
                "email": owner_email,
                "full_name": "P67 PG Owner",
                "password": PASSWORD,
                "verification_code": code,
            },
        )
        assert registered.status_code == 201, registered.text
        owner_id = registered.json()["id"]
        assert registered.json()["email_verified_at"] is not None
        evidence["steps"]["signup_code_and_register"] = "passed"

        # 2. Login stores only a digest; rotation and replay-revocation work.
        login = await client.post(
            "/api/v1/auth/login", data={"username": owner_username, "password": PASSWORD}
        )
        assert login.status_code == 200, login.text
        access_token = login.json()["access_token"]
        raw_refresh = client.cookies.get("refresh_token")
        assert raw_refresh
        async with factory() as session:
            owner = await session.get(User, owner_id)
            stored = owner.refresh_tokens or []
            assert raw_refresh not in stored
            assert stored == ["sha256:" + hashlib.sha256(raw_refresh.encode()).hexdigest()]
        import asyncio

        async def rotate_once():
            async with _client(app) as device:
                return await device.post("/api/v1/auth/refresh", json={"refresh_token": raw_refresh})

        pair = await asyncio.gather(rotate_once(), rotate_once())
        assert sorted(r.status_code for r in pair) == [200, 401]
        # Replay revokes all sessions. Start a new family for the sequential checks.
        login = await client.post(
            "/api/v1/auth/login", data={"username": owner_username, "password": PASSWORD}
        )
        assert login.status_code == 200
        raw_refresh = client.cookies.get("refresh_token")
        rotated = await client.post("/api/v1/auth/refresh")
        assert rotated.status_code == 200, rotated.text
        rotated_token = client.cookies.get("refresh_token")
        assert rotated_token and rotated_token != raw_refresh
        replay = await replay_client.post(
            "/api/v1/auth/refresh", json={"refresh_token": raw_refresh}
        )
        assert replay.status_code == 401
        assert (
            await replay_client.post("/api/v1/auth/refresh", json={"refresh_token": rotated_token})
        ).status_code == 401
        async with factory() as session:
            owner = await session.get(User, owner_id)
            assert owner.refresh_tokens == []
        evidence["steps"]["login_refresh_rotation_replay_revocation"] = "passed"

        # 3. Forgot/reset is single use, revokes sessions, and clears lockout.
        forgot = await client.post("/api/v1/auth/password/forgot", json={"email": owner_email})
        assert forgot.status_code == 202
        async with factory() as session:
            reset_row = await session.scalar(
                select(NotificationOutbox)
                .where(
                    NotificationOutbox.kind == "password_reset",
                    NotificationOutbox.to_email == owner_email,
                )
                .order_by(NotificationOutbox.created_at.desc())
                .limit(1)
            )
            assert reset_row is not None
            reset_token = _token_from_outbox(reset_row)
        reset = await client.post(
            "/api/v1/auth/password/reset",
            json={"token": reset_token, "new_password": NEW_PASSWORD},
        )
        assert reset.status_code == 200, reset.text
        assert (
            await client.post(
                "/api/v1/auth/password/reset",
                json={"token": reset_token, "new_password": "Phase67-PG-Another-789!"},
            )
        ).status_code == 400
        assert (
            await client.post(
                "/api/v1/auth/login", data={"username": owner_username, "password": PASSWORD}
            )
        ).status_code == 401
        relogin = await client.post(
            "/api/v1/auth/login", data={"username": owner_username, "password": NEW_PASSWORD}
        )
        assert relogin.status_code == 200, relogin.text
        access_token = relogin.json()["access_token"]
        evidence["steps"]["forgot_and_reset_password"] = "passed"

        # 4. Email verification resend + confirm for an unverified account.
        async with factory() as session:
            unverified = User(
                username=unverified_username,
                email=unverified_email,
                password_hash=hash_password(PASSWORD),
                role=UserRole.ANALYST,
                status=UserStatus.ACTIVE,
                email_verified_at=None,
            )
            session.add(unverified)
            await session.commit()
            unverified_id = unverified.id
        resend = await client.post(
            "/api/v1/auth/email/verify/resend", json={"email": unverified_email}
        )
        assert resend.status_code == 202
        async with factory() as session:
            verify_row = await session.scalar(
                select(NotificationOutbox)
                .where(
                    NotificationOutbox.kind == "email_verification",
                    NotificationOutbox.to_email == unverified_email,
                )
                .order_by(NotificationOutbox.created_at.desc())
                .limit(1)
            )
            assert verify_row is not None
            verify_token = _token_from_outbox(verify_row)
        confirmed = await client.post(
            "/api/v1/auth/email/verify/confirm",
            json={"email": unverified_email, "token": verify_token},
        )
        assert confirmed.status_code == 200, confirmed.text
        async with factory() as session:
            refreshed = await session.get(User, unverified_id)
            assert refreshed.email_verified_at is not None
        evidence["steps"]["email_verification_resend_confirm"] = "passed"

        # 5. Organization invitations create/accept and enforce role rules.
        orgs = await client.get(
            "/api/v1/organizations",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert orgs.status_code == 200, orgs.text
        org_id = orgs.json()[0]["id"]
        auth_headers = {
            "Authorization": f"Bearer {access_token}",
            "X-Organization-ID": org_id,
        }
        owner_role_rejected = await client.post(
            f"/api/v1/organizations/{org_id}/invitations",
            json={"email": f"p67-pg-{suffix}-owner2@example.com", "role": "owner"},
            headers=auth_headers,
        )
        assert owner_role_rejected.status_code == 400
        created = await client.post(
            f"/api/v1/organizations/{org_id}/invitations",
            json={"email": invite_email, "role": "analyst"},
            headers=auth_headers,
        )
        assert created.status_code == 201, created.text
        assert "token" not in created.text
        duplicate_pending = await client.post(
            f"/api/v1/organizations/{org_id}/invitations",
            json={"email": invite_email, "role": "analyst"},
            headers=auth_headers,
        )
        assert duplicate_pending.status_code == 409
        async with factory() as session:
            invite_row = await session.scalar(
                select(NotificationOutbox)
                .where(
                    NotificationOutbox.kind == "invitation",
                    NotificationOutbox.to_email == invite_email,
                )
                .order_by(NotificationOutbox.created_at.desc())
                .limit(1)
            )
            assert invite_row is not None
            invite_token = _token_from_outbox(invite_row)
        accepted = await replay_client.post(
            "/api/v1/organizations/invitations/accept",
            json={
                "token": invite_token,
                "username": invite_username,
                "full_name": "P67 Invited",
                "password": PASSWORD,
            },
        )
        assert accepted.status_code == 200, accepted.text
        assert accepted.json()["role"] == "analyst"
        reused = await replay_client.post(
            "/api/v1/organizations/invitations/accept", json={"token": invite_token}
        )
        assert reused.status_code == 400
        async with factory() as session:
            invited = await session.scalar(select(User).where(User.username == invite_username))
            membership = await session.scalar(
                select(OrganizationMembership).where(
                    OrganizationMembership.user_id == invited.id,
                    OrganizationMembership.organization_id == org_id,
                )
            )
            assert invited is not None and membership is not None
        evidence["steps"]["organization_invitation_create_accept_guards"] = "passed"

        # 6. Preferences persist on PostgreSQL JSON/boolean columns.
        pref_response = await client.put(
            "/api/v1/notifications/preferences",
            json={
                "email_enabled": False,
                "in_app_enabled": True,
                "security_enabled": True,
                "organization_enabled": True,
                "soc_enabled": True,
                "reports_enabled": False,
                "min_severity": "high",
                "digest_frequency": "weekly",
            },
            headers=auth_headers,
        )
        assert pref_response.status_code == 200, pref_response.text
        assert pref_response.json()["min_severity"] == "high"
        assert pref_response.json()["reports_enabled"] is False
        async with factory() as session:
            pref = await session.scalar(
                select(NotificationPreference).where(NotificationPreference.user_id == owner_id)
            )
            assert pref is not None and pref.digest_frequency == "weekly"
        evidence["steps"]["notification_preferences"] = "passed"

        # 7. Outbox worker delivers via mock once and scrubs sensitive bodies.
        provider = RecorderProvider()
        async with factory() as session:
            first_pass = await process_outbox_once(session, provider, pg_env["config"])
            second_pass = await process_outbox_once(session, provider, pg_env["config"])
            rows = (
                await session.execute(
                    select(NotificationOutbox).where(NotificationOutbox.status == "sent")
                )
            ).scalars().all()
        assert first_pass["sent"] >= 5, first_pass
        assert second_pass["sent"] == 0, second_pass
        sensitive = {
            "verification_code",
            "password_reset",
            "email_verification",
            "invitation",
        }
        sensitive_rows = [row for row in rows if row.kind in sensitive]
        assert sensitive_rows
        for row in sensitive_rows:
            assert row.text_body == "" and row.html_body == ""
        assert all("brevo" not in row.provider.lower() for row in rows)
        evidence["steps"]["outbox_delivery_dedup_scrub"] = "passed"
        evidence["outbox_sent_first_pass"] = int(first_pass["sent"])
        evidence["outbox_sent_second_pass"] = int(second_pass["sent"])
        evidence["outbox_sensitive_rows_scrubbed"] = len(sensitive_rows)

    evidence_path = os.getenv("PHASE67_EVIDENCE_PATH")
    if evidence_path:
        Path(evidence_path).write_text(json.dumps(evidence, indent=2), encoding="utf-8")
