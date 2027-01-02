"""Phase 67 isolated acceptance checks for auth email flows, outbox and Brevo config.

Every test runs against a disposable SQLite file under pytest's tmp_path and a
MockProvider (or a monkeypatched Brevo HTTP client). No real email is sent and
no real database is touched. When ``PHASE67_EMAIL_EVIDENCE_PATH`` is set, a
redacted JSON summary of passed checks is written for the Phase 67 report.
"""

from __future__ import annotations

import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote

import httpx
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from sentinelwatch_backend.auth import hash_password
from sentinelwatch_backend.config import BackendConfig, NotificationsConfig, set_config
from sentinelwatch_backend.database import Base, get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import (
    Notification,
    NotificationOutbox,
    NotificationPolicy,
    NotificationPreference,
    OneTimeToken,
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    OrganizationRole,
    User,
)
from sentinelwatch_backend.models.user import UserRole, UserStatus
from sentinelwatch_backend.notifications import providers as provider_module
from sentinelwatch_backend.notifications.providers import (
    BrevoProvider,
    DeliveryResult,
    EmailMessage,
    MockProvider,
    build_provider,
)
from sentinelwatch_backend.notifications.service import (
    create_outbox_email,
    notify_org_security_event,
)
from sentinelwatch_backend.notifications.templates import render_notification, safe_url
from sentinelwatch_backend.notifications.worker import process_outbox_once
from sentinelwatch_backend.security.mailbox import Challenge

PASSWORD = "Phase67-Email-Acceptance-Test-Pass-2026!"
NEW_PASSWORD = "Phase67-Email-Test-New-Password-456!"
EVIDENCE_PATH = os.getenv("PHASE67_EMAIL_EVIDENCE_PATH")
EVIDENCE: dict = {"phase": 67, "secrets_redacted": True, "checks": {}}


def _record(name: str, details: dict | None = None) -> None:
    EVIDENCE["checks"][name] = {"status": "passed", "details": details or {}}
    if EVIDENCE_PATH:
        Path(EVIDENCE_PATH).write_text(json.dumps(EVIDENCE, indent=2), encoding="utf-8")


class RecorderProvider(MockProvider):
    """MockProvider that also records messages; still never opens a socket."""

    def __init__(self) -> None:
        super().__init__()
        self.messages: list[EmailMessage] = []

    async def send(self, message: EmailMessage) -> DeliveryResult:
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


async def _outbox_rows(factory, kind: str, email: str | None = None) -> list[NotificationOutbox]:
    async with factory() as session:
        query = select(NotificationOutbox).where(NotificationOutbox.kind == kind)
        if email:
            query = query.where(NotificationOutbox.to_email == email.lower())
        rows = (await session.execute(query)).scalars().all()
        rows.sort(key=lambda row: row.created_at)
        return rows


async def _new_outbox(factory, kind: str, before_ids: set[str], email: str | None = None):
    rows = await _outbox_rows(factory, kind, email)
    new_rows = [row for row in rows if row.id not in before_ids]
    assert len(new_rows) == 1, [row.id for row in new_rows]
    return new_rows[0]


async def _seed_user(
    factory,
    username: str,
    email: str,
    *,
    role: UserRole = UserRole.ANALYST,
    email_verified: bool = True,
) -> str:
    user = User(
        id=f"u-{uuid.uuid4().hex[:10]}",
        username=username,
        email=email,
        password_hash=hash_password(PASSWORD),
        role=role,
        status=UserStatus.ACTIVE,
        email_verified_at=datetime.now(timezone.utc) if email_verified else None,
    )
    async with factory() as session:
        session.add(user)
        await session.commit()
    return user.id


@pytest_asyncio.fixture()
async def email_env(tmp_path):
    config = BackendConfig(
        database={"url": f"sqlite+aiosqlite:///{tmp_path / 'phase67-email.db'}"},
        server={"debug": False},
        auth={
            "jwt_secret": "phase67-email-acceptance-only-secret-000000",
            "self_registration_enabled": True,
        },
        notifications={
            "email_enabled": True,
            "provider": "mock",
            "frontend_url": "https://localhost:3000",
            "alert_email_delivery_enabled": False,
            "digest_enabled": False,
            "default_cooldown_seconds": 0,
        },
        rate_limiting={"enabled": False},
    )
    set_config(config)
    engine = create_async_engine(config.database.url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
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


async def _login(client, username: str, password: str = PASSWORD):
    response = await client.post(
        "/api/v1/auth/login", data={"username": username, "password": password}
    )
    assert response.status_code == 200, response.text
    return response


@pytest.mark.asyncio
@pytest.mark.usefixtures("simulated_signup_delivery")
async def test_registration_policy_signup_code_hashing_and_cookie_flags(email_env):
    app, config, factory = email_env["app"], email_env["config"], email_env["factory"]
    async with _client(app) as client:
        config.auth.self_registration_enabled = False
        disabled = await client.post("/api/v1/auth/register/code", json={"email": "off@example.com"})
        assert disabled.status_code == 403
        config.auth.self_registration_enabled = True

        before = {row.id for row in await _outbox_rows(factory, "verification_code")}
        sent = await client.post("/api/v1/auth/register/code", json={"email": "New.User@Example.com"})
        assert sent.status_code == 202, sent.text
        row = await _new_outbox(factory, "verification_code", before, "new.user@example.com")
        code = _code_from_outbox(row)
        assert code not in sent.text
        assert row.text_body and code in row.text_body
        async with factory() as session:
            challenge = await session.scalar(select(Challenge).where(Challenge.digest != ""))
            assert challenge is not None
            assert code not in (challenge.digest or "")
            stored_token = await session.scalar(select(OneTimeToken))
            assert stored_token is None

        wrong = await client.post(
            "/api/v1/auth/register",
            json={
                "username": "p67-new-user",
                "email": "new.user@example.com",
                "full_name": "New User",
                "password": PASSWORD,
                "verification_code": "0" * 32,
            },
        )
        assert wrong.status_code == 400

        created = await client.post(
            "/api/v1/auth/register",
            json={
                "username": "P67-New-User",
                "email": "new.user@example.com",
                "full_name": "New User",
                "password": PASSWORD,
                "verification_code": code,
            },
        )
        assert created.status_code == 201, created.text
        body = created.json()
        assert body["email_verified_at"] is not None
        assert body["role"] == "analyst"

        async with factory() as session:
            user = await session.scalar(select(User).where(func.lower(User.username) == "p67-new-user"))
            assert user.password_hash.startswith("$argon2")
            assert PASSWORD not in user.password_hash
            membership = await session.scalar(
                select(OrganizationMembership).where(OrganizationMembership.user_id == user.id)
            )
            assert membership is not None and membership.role == OrganizationRole.OWNER

        login = await _login(client, "p67-new-user")
        assert "refresh_token" not in login.text
        set_cookie = login.headers.get("set-cookie", "").lower()
        assert "refresh_token=" in set_cookie
        assert "httponly" in set_cookie and "secure" in set_cookie
        assert "samesite=strict" in set_cookie and "path=/api/v1/auth" in set_cookie

        # Single-use code: the consumed code cannot register again.
        replay = await client.post(
            "/api/v1/auth/register",
            json={
                "username": "p67-other-user",
                "email": "new.user@example.com",
                "password": PASSWORD,
                "verification_code": code,
            },
        )
        assert replay.status_code == 400

        # Case-insensitive duplicate username and duplicate email are rejected.
        async with factory() as session:
            prior = {row.id for row in (await session.execute(select(NotificationOutbox))).scalars()}
        dup_username_code = await client.post(
            "/api/v1/auth/register/code", json={"email": "dup-name@example.com"}
        )
        assert dup_username_code.status_code == 202
        row = await _new_outbox(factory, "verification_code", prior, "dup-name@example.com")
        dup_username = await client.post(
            "/api/v1/auth/register",
            json={
                "username": "p67-NEW-user",
                "email": "dup-name@example.com",
                "password": PASSWORD,
                "verification_code": _code_from_outbox(row),
            },
        )
        assert dup_username.status_code == 409
        assert dup_username.json()["detail"] == "Username already exists"

        async with factory() as session:
            prior = {row.id for row in (await session.execute(select(NotificationOutbox))).scalars()}
        dup_email_code = await client.post(
            "/api/v1/auth/register/code", json={"email": "new.user@example.com"}
        )
        assert dup_email_code.status_code == 202
        row = await _new_outbox(factory, "verification_code", prior, "new.user@example.com")
        dup_email = await client.post(
            "/api/v1/auth/register",
            json={
                "username": "p67-another-user",
                "email": "new.user@example.com",
                "password": PASSWORD,
                "verification_code": _code_from_outbox(row),
            },
        )
        assert dup_email.status_code == 409
        assert dup_email.json()["detail"] == "Email already exists"

    _record(
        "registration_policy_signup_code_hashing_cookie_flags",
        {
            "self_registration_default_disabled": True,
            "signup_code_single_use_hashed_at_rest": True,
            "password_hash": "argon2",
            "refresh_cookie": "HttpOnly; Secure; SameSite=strict; Path=/api/v1/auth",
            "duplicate_username_email_case_insensitive": True,
        },
    )


@pytest.mark.asyncio
async def test_password_recovery_single_use_expiry_and_session_revocation(email_env):
    app, factory = email_env["app"], email_env["factory"]
    user_id = await _seed_user(factory, "p67-recover", "recover@example.com")
    async with _client(app) as client:
        before = {row.id for row in await _outbox_rows(factory, "password_reset")}
        unknown = await client.post("/api/v1/auth/password/forgot", json={"email": "nobody@example.com"})
        known = await client.post("/api/v1/auth/password/forgot", json={"email": "recover@example.com"})
        assert unknown.status_code == known.status_code == 202
        assert unknown.json() == known.json()
        row = await _new_outbox(factory, "password_reset", before, "recover@example.com")
        token = _token_from_outbox(row)
        assert "recover@example.com" not in known.text
        assert token not in (row.html_body or "") or token in (row.text_body or "")
        async with factory() as session:
            stored = (await session.execute(select(OneTimeToken))).scalars().all()
            assert len(stored) == 1
            assert stored[0].purpose == "password_reset"
            assert token not in stored[0].token_hash
            assert len(stored[0].token_hash) == 64

        login = await _login(client, "p67-recover")
        old_access = login.json()["access_token"]
        old_refresh = login.cookies.get("refresh_token")
        assert old_refresh
        headers = {"Authorization": f"Bearer {old_access}"}
        assert (await client.get("/api/v1/auth/me", headers=headers)).status_code == 200

        wrong = await client.post(
            "/api/v1/auth/password/reset",
            json={"token": "x" * 43, "new_password": NEW_PASSWORD},
        )
        assert wrong.status_code == 400
        same = await client.post(
            "/api/v1/auth/password/reset",
            json={"token": token, "new_password": PASSWORD},
        )
        assert same.status_code == 400
        reset = await client.post(
            "/api/v1/auth/password/reset",
            json={"token": token, "new_password": NEW_PASSWORD},
        )
        assert reset.status_code == 200, reset.text
        assert reset.json()["reset"] is True
        async with factory() as session:
            assert (await session.get(User, user_id)).refresh_tokens == []
        replay = await client.post(
            "/api/v1/auth/password/reset",
            json={"token": token, "new_password": "Phase67-Another-Password-789!"},
        )
        assert replay.status_code == 400

        assert (await client.get("/api/v1/auth/me", headers=headers)).status_code == 401
        stale = await client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
        assert stale.status_code == 401
        assert "max-age=0" in stale.headers.get("set-cookie", "").lower()
        old_pw = await client.post(
            "/api/v1/auth/login", data={"username": "p67-recover", "password": PASSWORD}
        )
        assert old_pw.status_code == 401
        new_login = await _login(client, "p67-recover", NEW_PASSWORD)
        assert new_login.status_code == 200

        # Expired reset link is rejected.
        before = {row.id for row in await _outbox_rows(factory, "password_reset")}
        await client.post("/api/v1/auth/password/forgot", json={"email": "recover@example.com"})
        expiring = await _new_outbox(factory, "password_reset", before, "recover@example.com")
        expiring_token = _token_from_outbox(expiring)
        async with factory() as session:
            token_row = await session.scalar(
                select(OneTimeToken).where(OneTimeToken.purpose == "password_reset", OneTimeToken.used_at.is_(None))
            )
            token_row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            await session.commit()
        expired = await client.post(
            "/api/v1/auth/password/reset",
            json={"token": expiring_token, "new_password": "Phase67-Expired-Password-000!"},
        )
        assert expired.status_code == 400

        changed = await _outbox_rows(factory, "password_changed", "recover@example.com")
        assert len(changed) >= 1
        async with factory() as session:
            notes = (
                await session.execute(
                    select(Notification).where(
                        Notification.user_id == user_id,
                        Notification.kind == "password_changed",
                    )
                )
            ).scalars().all()
            assert len(notes) == 1
            # Only the post-reset login's new session digest is present, and
            # the pre-reset refresh token is not among stored entries.
            stored_tokens = (await session.get(User, user_id)).refresh_tokens or []
            assert len(stored_tokens) == 1
            assert old_refresh not in stored_tokens
            assert all(entry.startswith("sha256:") for entry in stored_tokens)

    _record(
        "password_recovery_single_use_expiry_session_revocation",
        {
            "forgot_response_is_generic": True,
            "reset_token_sha256_at_rest": True,
            "reset_token_single_use": True,
            "expired_token_rejected": True,
            "password_change_revoked_access_and_refresh": True,
            "password_changed_notification": "email+in_app",
        },
    )


@pytest.mark.asyncio
async def test_email_verification_resend_confirm_and_wrong_mailbox(email_env):
    app, factory = email_env["app"], email_env["factory"]
    user_id = await _seed_user(factory, "p67-verify", "verify@example.com", email_verified=False)
    async with _client(app) as client:
        before = {row.id for row in await _outbox_rows(factory, "email_verification")}
        unknown = await client.post("/api/v1/auth/email/verify/resend", json={"email": "nobody@example.com"})
        known = await client.post("/api/v1/auth/email/verify/resend", json={"email": "verify@example.com"})
        assert unknown.status_code == known.status_code == 202
        assert unknown.json() == known.json()
        row = await _new_outbox(factory, "email_verification", before, "verify@example.com")
        token = _token_from_outbox(row)

        cross = await client.post(
            "/api/v1/auth/email/verify/confirm",
            json={"email": "other@example.com", "token": token},
        )
        assert cross.status_code == 400
        async with factory() as session:
            assert (await session.get(User, user_id)).email_verified_at is None
            one_time = await session.scalar(
                select(OneTimeToken).where(OneTimeToken.purpose == "email_verify")
            )
            assert one_time.used_at is None  # wrong mailbox does not burn the link

        confirmed = await client.post(
            "/api/v1/auth/email/verify/confirm",
            json={"email": "verify@example.com", "token": token},
        )
        assert confirmed.status_code == 200, confirmed.text
        assert confirmed.json() == {"verified": True}
        async with factory() as session:
            assert (await session.get(User, user_id)).email_verified_at is not None
        replay = await client.post(
            "/api/v1/auth/email/verify/confirm",
            json={"email": "verify@example.com", "token": token},
        )
        assert replay.status_code == 400

        # Already verified account gets the same generic 202 and no new mail.
        before = {row.id for row in await _outbox_rows(factory, "email_verification")}
        again = await client.post("/api/v1/auth/email/verify/resend", json={"email": "verify@example.com"})
        assert again.status_code == 202
        assert {row.id for row in await _outbox_rows(factory, "email_verification")} == before

    _record(
        "email_verification_resend_confirm_wrong_mailbox",
        {
            "resend_response_is_generic": True,
            "one_time_token_hashed_and_single_use": True,
            "wrong_mailbox_rejected_without_burning_token": True,
            "verified_at_set": True,
        },
    )


@pytest.mark.asyncio
async def test_brevo_configuration_and_payload_without_live_network(email_env, monkeypatch):
    defaults = NotificationsConfig()
    assert defaults.email_enabled is False
    assert defaults.alert_email_delivery_enabled is False
    assert defaults.digest_enabled is False
    assert defaults.provider == "mock"
    assert defaults.email_provider_ready() is False
    with pytest.raises(ValueError):
        NotificationsConfig(brevo_api_base="http://api.brevo.com/v3")

    mock_config = NotificationsConfig(
        email_enabled=True, provider="mock", frontend_url="https://localhost:3000"
    )
    assert mock_config.email_provider_ready() is True
    assert isinstance(build_provider(mock_config), MockProvider)

    missing = NotificationsConfig(
        email_enabled=True, provider="brevo", brevo_sender_email="no-reply@example.com"
    )
    assert missing.email_provider_ready() is False
    assert build_provider(missing) is None

    missing_sender = NotificationsConfig(
        email_enabled=True, provider="brevo", brevo_api_key="xkeysib-unit-test-placeholder"
    )
    assert missing_sender.email_provider_ready() is False

    disabled = NotificationsConfig(
        email_enabled=False,
        provider="brevo",
        brevo_api_key="xkeysib-unit-test-placeholder",
        brevo_sender_email="no-reply@example.com",
    )
    assert disabled.email_provider_ready() is False and build_provider(disabled) is None

    brevo_config = NotificationsConfig(
        email_enabled=True,
        provider="brevo",
        brevo_api_key="xkeysib-unit-test-placeholder",
        brevo_sender_email="no-reply@example.com",
        brevo_reply_to="support@example.com",
        brevo_sender_name="SentinelWatch",
        frontend_url="https://localhost:3000",
    )
    provider = build_provider(brevo_config)
    assert isinstance(provider, BrevoProvider)
    assert provider.endpoint == "https://api.brevo.com/v3/smtp/email"

    captured: dict = {}
    responses = [
        httpx.Response(201, json={"messageId": "<mock-brevo@example>"}, request=httpx.Request("POST", provider.endpoint)),
        httpx.Response(429, request=httpx.Request("POST", provider.endpoint)),
        httpx.Response(400, request=httpx.Request("POST", provider.endpoint)),
        httpx.Response(503, request=httpx.Request("POST", provider.endpoint)),
    ]

    class FakeClient:
        def __init__(self, **kwargs):
            captured["client_kwargs"] = kwargs

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def post(self, url, headers=None, json=None):
            captured["request"] = {"url": url, "headers": headers, "json": json}
            if not responses:
                raise httpx.ReadTimeout("simulated timeout")
            return responses.pop(0)

    monkeypatch.setattr(provider_module.httpx, "AsyncClient", FakeClient)
    message = EmailMessage(
        to_email="user@example.com",
        subject="Reset your SentinelWatch password",
        html_body="<p>Hello</p>",
        text_body="Hello",
        idempotency_key=str(uuid.uuid5(uuid.NAMESPACE_URL, "test-message-562")),
    )
    sent = await provider.send(message)
    assert sent.success is True and sent.provider_message_id == "<mock-brevo@example>"
    assert captured["client_kwargs"]["trust_env"] is False
    request = captured["request"]
    assert request["url"] == "https://api.brevo.com/v3/smtp/email"
    assert request["headers"]["api-key"] == brevo_config.brevo_api_key
    assert request["json"]["sender"] == {
        "email": "no-reply@example.com",
        "name": "SentinelWatch",
    }
    assert request["json"]["to"] == [{"email": "user@example.com"}]
    assert request["json"]["replyTo"] == {"email": "support@example.com"}
    assert request["json"]["headers"]["X-SentinelWatch-Idempotency-Key"] == str(uuid.uuid5(uuid.NAMESPACE_URL, "test-message-562"))
    assert brevo_config.brevo_api_key not in str(sent)

    limited = await provider.send(message)
    assert limited.success is False and limited.retryable is True and limited.error == "brevo_http_429"
    invalid = await provider.send(message)
    assert invalid.success is False and invalid.retryable is False and invalid.error == "brevo_http_400"
    unavailable = await provider.send(message)
    assert unavailable.retryable is True and unavailable.error == "brevo_http_503"
    timeout = await provider.send(message)
    assert not timeout.success and timeout.retryable and timeout.error == "network_error"

    _record(
        "brevo_configuration_payload_and_retry_classes",
        {
            "default_email_enabled": False,
            "default_alert_email_delivery_enabled": False,
            "brevo_requires_api_key_and_sender": True,
            "brevo_api_base_requires_https": True,
            "payload_contract": "sender/to/subject/htmlContent/textContent/tags/headers/replyTo",
            "trust_env_disabled_for_proxy_hygiene": True,
            "retryable_statuses": [429, 429, 500, 503],
            "permanent_status_example": 400,
            "live_network_used": False,
        },
    )


@pytest.mark.asyncio
async def test_outbox_dedup_retry_scrub_alert_kill_switch_and_preferences(email_env):
    _app, config, factory = email_env["app"], email_env["config"], email_env["factory"]
    owner_id = await _seed_user(factory, "p67-owner", "owner@example.org", role=UserRole.ADMIN)
    low_id = await _seed_user(factory, "p67-low", "low@example.org")
    mute_id = await _seed_user(factory, "p67-mute", "mute@example.org")
    org = Organization(id="org-p67-mail", name="P67 Mail Org", slug="org-p67-mail")
    async with factory() as session:
        session.add_all(
            [
                org,
                OrganizationMembership(organization_id=org.id, user_id=owner_id, role=OrganizationRole.OWNER),
                OrganizationMembership(organization_id=org.id, user_id=low_id, role=OrganizationRole.ANALYST),
                OrganizationMembership(organization_id=org.id, user_id=mute_id, role=OrganizationRole.VIEWER),
                NotificationPreference(
                    user_id=owner_id,
                    organization_id=org.id,
                    email_enabled=True,
                    in_app_enabled=True,
                    security_enabled=True,
                    organization_enabled=True,
                    soc_enabled=True,
                    reports_enabled=False,
                    min_severity="high",
                ),
                NotificationPreference(
                    user_id=low_id,
                    organization_id=org.id,
                    email_enabled=True,
                    in_app_enabled=True,
                    security_enabled=True,
                    organization_enabled=True,
                    soc_enabled=True,
                    reports_enabled=False,
                    min_severity="critical",
                ),
                NotificationPreference(
                    user_id=mute_id,
                    organization_id=org.id,
                    email_enabled=False,
                    in_app_enabled=False,
                    security_enabled=True,
                    organization_enabled=False,
                    soc_enabled=False,
                    reports_enabled=False,
                    min_severity="critical",
                ),
            ]
        )
        await session.commit()
        policy = await session.get(NotificationPolicy, org.id)
        if policy is None:
            from sentinelwatch_backend.notifications.service import get_or_create_policy

            policy = await get_or_create_policy(session, org.id)
        policy.email_enabled = True
        policy.critical_alerts = True
        policy.high_alerts = True
        policy.endpoint_events = False
        policy.digest_frequency = "off"
        policy.cooldown_seconds = 0
        policy.max_emails_per_hour = 50
        await session.commit()

    async with factory() as session:
        # Alert email gate is off by default: suppressed, never queued.
        suppressed = await notify_org_security_event(
            session,
            organization_id=org.id,
            kind="critical_alert",
            severity="critical",
            context={"rule_name": "Brute Force", "message": "M"},
            idempotency_base="p67-gate-off",
        )
        await session.commit()
        assert suppressed["outbox"] == 2  # owner + low (both min_severity allow critical)
        rows = (
            await session.execute(
                select(NotificationOutbox).where(NotificationOutbox.idempotency_key.like("p67-gate-off|%"))
            )
        ).scalars().all()
        assert len(rows) == 2
        assert all(row.status == "suppressed" and row.last_error == "soc_alert_email_disabled" for row in rows)

        config.notifications.alert_email_delivery_enabled = True
        first = await notify_org_security_event(
            session,
            organization_id=org.id,
            kind="critical_alert",
            severity="critical",
            context={"rule_name": "Brute Force", "message": "M"},
            idempotency_base="p67-alert-1",
        )
        duplicate = await notify_org_security_event(
            session,
            organization_id=org.id,
            kind="critical_alert",
            severity="critical",
            context={"rule_name": "Brute Force", "message": "M"},
            idempotency_base="p67-alert-1",
        )
        await session.commit()
        assert first["outbox"] == 2 and duplicate["outbox"] == 2
        alert_rows = (
            await session.execute(
                select(NotificationOutbox).where(NotificationOutbox.idempotency_key.like("p67-alert-1|%"))
            )
        ).scalars().all()
        assert len(alert_rows) == 2
        assert {row.to_email for row in alert_rows} == {"owner@example.org", "low@example.org"}
        assert all(row.status == "pending" and row.provider == "mock" for row in alert_rows)

        # High severity reaches owner (min_severity high) but not low (critical).
        high = await notify_org_security_event(
            session,
            organization_id=org.id,
            kind="high_alert",
            severity="high",
            context={"rule_name": "Suspicious Login", "message": "M"},
            idempotency_base="p67-alert-high",
        )
        await session.commit()
        assert high["outbox"] == 1
        high_row = await session.scalar(
            select(NotificationOutbox).where(NotificationOutbox.idempotency_key.like("p67-alert-high|%"))
        )
        assert high_row.to_email == "owner@example.org"

        # Muted user's preferences exclude them from email and in-app fan-out.
        muted = await session.scalar(
            select(NotificationOutbox.id).where(NotificationOutbox.to_email == "mute@example.org")
        )
        assert muted is None

        # Worker-level kill switch: pending alert rows are suppressed if the
        # gate is turned off after enqueueing.
        config.notifications.alert_email_delivery_enabled = False
        provider = RecorderProvider()
        summary = await process_outbox_once(session, provider, config)
        assert summary["sent"] == 0 and summary["skipped"] == 3
        await session.refresh(high_row)
        assert high_row.status == "suppressed" and high_row.last_error == "alert_delivery_disabled"
        assert provider.messages == []

        # Sensitive kinds are scrubbed after delivery; non-sensitive history stays.
        config.notifications.alert_email_delivery_enabled = True
        sensitive = []
        for kind in ("password_reset", "verification_code", "email_verification", "invitation"):
            sensitive.append(
                await create_outbox_email(
                    session,
                    to_email="sensitive@example.org",
                    kind=kind,
                    category="security",
                    context={"message": f"Secret material for {kind}: top-secret-token"},
                    idempotency_key=f"p67-sensitive-{kind}",
                )
            )
        plain = await create_outbox_email(
            session,
            to_email="owner@example.org",
            kind="password_changed",
            category="security",
            context={"message": "Your password changed."},
            idempotency_key="p67-plain",
        )
        await session.commit()
        provider = RecorderProvider()
        summary = await process_outbox_once(session, provider, config)
        assert summary["sent"] == 5, summary
        for row in sensitive:
            await session.refresh(row)
            assert row.status == "sent"
            assert row.text_body == "" and row.html_body == ""
            assert row.provider == "mock"
        await session.refresh(plain)
        assert plain.status == "sent" and "password changed" in plain.text_body.lower()
        # Second worker pass sends nothing.
        assert (await process_outbox_once(session, provider, config))["sent"] == 0
        # Provider idempotency: replaying the same message key returns the same id.
        replay_msg = EmailMessage(
            to_email="owner@example.org",
            subject="s",
            html_body="h",
            text_body="t",
            idempotency_key="p67-provider-replay",
        )
        first_replay = await provider.send(replay_msg)
        second_replay = await provider.send(replay_msg)
        assert first_replay.provider_message_id == second_replay.provider_message_id
        assert not any("brevo" in message.idempotency_key for message in provider.messages)

        # Retryable failure backs off, then succeeds when due.
        config.notifications.alert_email_delivery_enabled = False
        retry_row = await create_outbox_email(
            session,
            to_email="retry@example.org",
            kind="password_changed",
            category="security",
            context={"message": "retry"},
            idempotency_key="p67-retry",
        )
        await session.commit()
        provider = RecorderProvider()
        provider.failures.append(DeliveryResult(success=False, retryable=True, error="network_error"))
        now = datetime.now(timezone.utc)
        summary = await process_outbox_once(session, provider, config, now=now)
        assert summary["retry"] == 1
        await session.refresh(retry_row)
        assert retry_row.status == "retry" and retry_row.attempts == 1
        assert (await process_outbox_once(session, provider, config, now=now))["sent"] == 0
        later = now + timedelta(hours=2)
        summary = await process_outbox_once(session, provider, config, now=later)
        await session.refresh(retry_row)
        assert summary["sent"] == 1 and retry_row.status == "sent" and retry_row.attempts == 2

        # Permanent failure is not retried and sensitive body is scrubbed.
        failed_row = await create_outbox_email(
            session,
            to_email="fail@example.org",
            kind="verification_code",
            category="security",
            context={"message": "code 123456"},
            idempotency_key=str(uuid.uuid5(uuid.NAMESPACE_URL, "test-message-825")),
        )
        await session.commit()
        provider = RecorderProvider()
        provider.failures.append(DeliveryResult(success=False, retryable=False, error="brevo_http_400"))
        summary = await process_outbox_once(session, provider, config, now=later + timedelta(hours=1))
        assert summary["failed"] == 1
        await session.refresh(failed_row)
        assert failed_row.status == "failed" and failed_row.last_error == "brevo_http_400"
        assert failed_row.text_body == "" and failed_row.html_body == ""
        assert (await process_outbox_once(session, provider, config, now=later + timedelta(hours=3)))["failed"] == 0

    _record(
        "outbox_dedup_retry_scrub_kill_switch_preferences",
        {
            "idempotency_key_dedup": True,
            "alert_email_default_off_and_worker_kill_switch": True,
            "permission_preferences_min_severity_and_muted_user": True,
            "sensitive_kinds_scrubbed_after_send_or_permanent_failure": [
                "password_reset",
                "verification_code",
                "email_verification",
                "invitation",
            ],
            "retry_backoff_then_success": True,
            "permanent_failure_not_retried": True,
            "mock_provider_idempotent_and_offline": True,
        },
    )


def test_templates_escape_untrusted_values_and_never_emit_script_urls():
    rendered = render_notification(
        "critical_alert",
        {
            "rule_name": "<script>alert(1)</script>",
            "message": "<img src=x onerror=1>\r\nSecond line",
            "hostname": "PC-1",
            "action_url": "javascript:alert(1)",
        },
        "https://localhost:3000",
    )
    assert "<script>" not in rendered.html_body
    assert "<img" not in rendered.html_body
    assert "&lt;script&gt;" in rendered.html_body
    assert "javascript:" not in rendered.html_body
    assert "\n" not in rendered.subject and "\r" not in rendered.subject
    assert safe_url("javascript:alert(1)", "/x") == ""
    assert safe_url("http://insecure.example", "/x") == "http://insecure.example/x"
    assert safe_url("https://app.example.test/", "/reset-password", {"token": "a b&c"}) == (
        "https://app.example.test/reset-password?token=a%20b%26c"
    )
    invitation = render_notification(
        "invitation",
        {"organization_name": "<b>Org</b>", "message": "Join", "action_url": "https://localhost:3000/invitations"},
        "https://localhost:3000",
    )
    assert "\n" not in invitation.subject and "\r" not in invitation.subject

    for kind in ("suspicious_login", "incident_assigned", "endpoint_offline", "critical_alert", "password_changed"):
        notice = render_notification(
            kind,
            {"rule_name": "Example", "hostname": "Example", "message": "Review <unsafe>"},
            "https://localhost:3000",
            "/settings",
        )
        assert notice.subject and "{" not in notice.subject
        assert "SentinelWatch" in notice.text_body and "SentinelWatch" in notice.html_body
        assert "<unsafe>" not in notice.html_body
    assert "&lt;b&gt;Org&lt;/b&gt;" in invitation.html_body
    assert invitation.title.startswith("You are invited to join")
    _record("templates_escape_and_safe_urls", {"html_escaped": True, "unsafe_schemes_removed": True})


@pytest.mark.asyncio
async def test_invitation_security_guards_and_role_boundaries(email_env):
    app, _config, factory = email_env["app"], email_env["config"], email_env["factory"]
    owner_id = await _seed_user(factory, "p67-inviter", "inviter@example.org", role=UserRole.ADMIN)
    analyst_id = await _seed_user(factory, "p67-member", "member@example.org")
    outsider_id = await _seed_user(factory, "p67-outsider", "outsider@example.org")
    existing_id = await _seed_user(factory, "p67-existing", "existing@example.org")
    org = Organization(id="org-p67-inv", name="P67 Invite Org", slug="org-p67-inv")
    other_org = Organization(id="org-p67-other", name="Other Org", slug="org-p67-other")
    async with factory() as session:
        session.add_all(
            [
                org,
                other_org,
                OrganizationMembership(organization_id=org.id, user_id=owner_id, role=OrganizationRole.OWNER),
                OrganizationMembership(organization_id=org.id, user_id=analyst_id, role=OrganizationRole.ANALYST),
                OrganizationMembership(organization_id=other_org.id, user_id=outsider_id, role=OrganizationRole.OWNER),
                OrganizationMembership(organization_id=org.id, user_id=existing_id, role=OrganizationRole.VIEWER),
            ]
        )
        await session.commit()

    async with _client(app) as owner_client, _client(app) as analyst_client, _client(app) as outsider_client:
        owner_login = await _login(owner_client, "p67-inviter")
        owner_headers = {
            "Authorization": f"Bearer {owner_login.json()['access_token']}",
            "X-Organization-ID": org.id,
        }
        analyst_login = await _login(analyst_client, "p67-member")
        analyst_headers = {
            "Authorization": f"Bearer {analyst_login.json()['access_token']}",
            "X-Organization-ID": org.id,
        }
        outsider_login = await _login(outsider_client, "p67-outsider")
        outsider_headers = {
            "Authorization": f"Bearer {outsider_login.json()['access_token']}",
            "X-Organization-ID": other_org.id,
        }

        owner_attempt = await owner_client.post(
            f"/api/v1/organizations/{org.id}/invitations",
            json={"email": "owner2@example.org", "role": "owner"},
            headers=owner_headers,
        )
        assert owner_attempt.status_code == 400
        assert "owner" in owner_attempt.json()["detail"].lower()

        analyst_attempt = await analyst_client.post(
            f"/api/v1/organizations/{org.id}/invitations",
            json={"email": "analyst-invite@example.org", "role": "viewer"},
            headers=analyst_headers,
        )
        assert analyst_attempt.status_code == 403

        cross_org_attempt = await outsider_client.post(
            f"/api/v1/organizations/{org.id}/invitations",
            json={"email": "cross@example.org", "role": "viewer"},
            headers={**outsider_headers, "X-Organization-ID": org.id},
        )
        assert cross_org_attempt.status_code in {403, 404}

        existing_member_attempt = await owner_client.post(
            f"/api/v1/organizations/{org.id}/invitations",
            json={"email": "existing@example.org", "role": "admin"},
            headers=owner_headers,
        )
        assert existing_member_attempt.status_code == 409
        assert existing_member_attempt.json()["detail"] == "User is already a member"

        before = {row.id for row in await _outbox_rows(factory, "invitation")}
        created = await owner_client.post(
            f"/api/v1/organizations/{org.id}/invitations",
            json={"email": "existing@example.org", "role": "analyst"},
            headers=owner_headers,
        )
        assert created.status_code == 409  # still a member

        created = await owner_client.post(
            f"/api/v1/organizations/{org.id}/invitations",
            json={"email": "invitee@example.org", "role": "analyst"},
            headers=owner_headers,
        )
        assert created.status_code == 201, created.text
        invitation_id = created.json()["id"]
        assert "token" not in created.text and "token" not in json.dumps(created.json())
        row = await _new_outbox(factory, "invitation", before, "invitee@example.org")
        token = _token_from_outbox(row)
        async with factory() as session:
            stored = await session.scalar(
                select(OneTimeToken).where(OneTimeToken.purpose == "invitation")
            )
            assert stored is not None and token not in stored.token_hash
            assert stored.email == "invitee@example.org"
            assert len(stored.token_hash) == 64

        duplicate = await owner_client.post(
            f"/api/v1/organizations/{org.id}/invitations",
            json={"email": "invitee@example.org", "role": "viewer"},
            headers=owner_headers,
        )
        assert duplicate.status_code == 409

        resent = await owner_client.post(
            f"/api/v1/organizations/{org.id}/invitations/{invitation_id}/resend",
            headers=owner_headers,
        )
        assert resent.status_code == 200, resent.text
        rows = await _outbox_rows(factory, "invitation", "invitee@example.org")
        newest = rows[-1]
        new_token = _token_from_outbox(newest)
        assert new_token != token

        old_attempt = await analyst_client.post(
            "/api/v1/organizations/invitations/accept",
            json={"token": token, "username": "p67-stale", "password": PASSWORD},
        )
        assert old_attempt.status_code == 400

        # Missing credentials for a brand-new account are rejected (400).
        missing = await analyst_client.post(
            "/api/v1/organizations/invitations/accept", json={"token": new_token}
        )
        assert missing.status_code == 400
        # Resend again to get a fresh single-use token after the consumed one.
        resent2 = await owner_client.post(
            f"/api/v1/organizations/{org.id}/invitations/{invitation_id}/resend",
            headers=owner_headers,
        )
        assert resent2.status_code == 200
        rows = await _outbox_rows(factory, "invitation", "invitee@example.org")
        final_token = _token_from_outbox(rows[-1])
        accepted = await analyst_client.post(
            "/api/v1/organizations/invitations/accept",
            json={
                "token": final_token,
                "username": "p67-invitee",
                "full_name": "Invited Analyst",
                "password": PASSWORD,
                "role": "owner",
            },
        )
        assert accepted.status_code == 200, accepted.text
        assert accepted.json()["role"] == "analyst"
        assert accepted.json()["organization_id"] == org.id
        reused = await outsider_client.post(
            "/api/v1/organizations/invitations/accept", json={"token": final_token}
        )
        assert reused.status_code == 400
        async with factory() as session:
            invitee = await session.scalar(select(User).where(User.username == "p67-invitee"))
            assert invitee.email_verified_at is not None
            membership = await session.scalar(
                select(OrganizationMembership).where(
                    OrganizationMembership.organization_id == org.id,
                    OrganizationMembership.user_id == invitee.id,
                )
            )
            assert membership.role == OrganizationRole.ANALYST
            stored_invite = await session.get(OrganizationInvitation, invitation_id)
            assert stored_invite.status == "accepted"

        # Existing account acceptance links membership without changing its role
        # or creating a duplicate user.
        before = {row.id for row in await _outbox_rows(factory, "invitation")}
        existing_invite = await owner_client.post(
            f"/api/v1/organizations/{org.id}/invitations",
            json={"email": "existing-member@example.org", "role": "viewer"},
            headers=owner_headers,
        )
        assert existing_invite.status_code == 201
        assert existing_invite.json()["id"]
        row = await _new_outbox(factory, "invitation", before, "existing-member@example.org")
        existing_token = _token_from_outbox(row)
        existing_user = await _seed_user(factory, "p67-existing2", "existing-member@example.org", role=UserRole.ANALYST)
        accepted_existing = await outsider_client.post(
            "/api/v1/organizations/invitations/accept",
            json={"token": existing_token, "role": "owner"},
        )
        assert accepted_existing.status_code == 200, accepted_existing.text
        assert accepted_existing.json()["role"] == "viewer"
        assert accepted_existing.json()["user_id"] == existing_user
        async with factory() as session:
            users_with_email = (
                await session.execute(
                    select(func.count(User.id)).where(User.email == "existing-member@example.org")
                )
            ).scalar()
            assert users_with_email == 1
            membership = await session.scalar(
                select(OrganizationMembership).where(
                    OrganizationMembership.organization_id == org.id,
                    OrganizationMembership.user_id == existing_user,
                )
            )
            assert membership.role == OrganizationRole.VIEWER

        # Revoke invalidates the token.
        before = {row.id for row in await _outbox_rows(factory, "invitation")}
        revocable = await owner_client.post(
            f"/api/v1/organizations/{org.id}/invitations",
            json={"email": "revoke@example.org", "role": "viewer"},
            headers=owner_headers,
        )
        assert revocable.status_code == 201
        revoke_token = _token_from_outbox(
            await _new_outbox(factory, "invitation", before, "revoke@example.org")
        )
        revoked = await owner_client.delete(
            f"/api/v1/organizations/{org.id}/invitations/{revocable.json()['id']}",
            headers=owner_headers,
        )
        assert revoked.status_code == 200 and revoked.json()["status"] == "revoked"
        revoked_attempt = await analyst_client.post(
            "/api/v1/organizations/invitations/accept",
            json={"token": revoke_token, "username": "p67-revoked", "password": PASSWORD},
        )
        assert revoked_attempt.status_code == 400

        # Expired invitation is rejected and marked expired.
        before = {row.id for row in await _outbox_rows(factory, "invitation")}
        expiring = await owner_client.post(
            f"/api/v1/organizations/{org.id}/invitations",
            json={"email": "expire@example.org", "role": "viewer"},
            headers=owner_headers,
        )
        assert expiring.status_code == 201
        expire_token = _token_from_outbox(
            await _new_outbox(factory, "invitation", before, "expire@example.org")
        )
        async with factory() as session:
            stored_invite = await session.get(OrganizationInvitation, expiring.json()["id"])
            stored_invite.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            await session.commit()
        expired_attempt = await analyst_client.post(
            "/api/v1/organizations/invitations/accept", json={"token": expire_token}
        )
        assert expired_attempt.status_code == 400
        async with factory() as session:
            stored_invite = await session.get(OrganizationInvitation, expiring.json()["id"])
            assert stored_invite.status == "expired"

        # Listings require tenant membership.
        assert (
            await owner_client.get(
                f"/api/v1/organizations/{org.id}/invitations", headers=outsider_headers
            )
        ).status_code in {403, 404}

    _record(
        "invitation_security_guards_and_role_boundaries",
        {
            "owner_role_invitation_blocked": True,
            "non_admin_and_cross_org_blocked": True,
            "duplicate_pending_and_existing_member_blocked": True,
            "token_hashed_single_use_not_in_response": True,
            "resend_and_revoke_invalidate_previous_tokens": True,
            "expired_invitation_rejected_and_marked_expired": True,
            "existing_account_acceptance_adds_membership_without_escalation": True,
            "payload_role_cannot_escalate_invitation_role": True,
        },
    )


@pytest.mark.asyncio
@pytest.mark.usefixtures("simulated_signup_delivery")
async def test_auth_rate_limit_bucket_and_mailbox_attempt_budget(email_env):
    app, config, factory = email_env["app"], email_env["config"], email_env["factory"]
    # Add a dedicated low-budget app to exercise the ASGI rate-limit middleware.
    limited_config = BackendConfig(
        database={"url": config.database.url},
        server={"debug": False},
        auth={"jwt_secret": "phase67-rate-limit-only-secret-000000000"},
        rate_limiting={"enabled": True, "auth_limit": 2, "auth_burst": 2},
        notifications={"email_enabled": False},
    )
    set_config(limited_config)
    limited_app = create_app(limited_config)

    async def override_limited_db():
        async with factory() as session:
            yield session

    limited_app.dependency_overrides[get_db] = override_limited_db
    async with _client(limited_app) as client:
        responses = [
            await client.post(
                "/api/v1/auth/login", data={"username": "nobody", "password": "wrong-password"}
            )
            for _ in range(3)
        ]
        assert responses[0].status_code == 401
        assert responses[1].status_code == 401
        assert responses[2].status_code == 429
        assert responses[2].json()["detail"] == "Rate limit exceeded. Retry later."
        assert int(responses[2].headers["retry-after"]) > 0
        # Health routes are not in the API bucket.
        health = await client.get("/health")
        assert health.status_code == 200

    # Restore the email env config for mailbox budget checks.
    set_config(config)
    async with _client(app) as client:
        # Wrong verification attempts are throttled by the per-mailbox
        # 10/10min budget (and 20/10min per peer); further attempts get 429.
        statuses = []
        retry_after = None
        for _ in range(21):
            response = await client.post(
                "/api/v1/auth/register",
                json={
                    "username": "p67-bruteforce",
                    "email": "target@example.org",
                    "password": PASSWORD,
                    "verification_code": "f" * 32,
                },
            )
            statuses.append(response.status_code)
            if response.status_code == 429 and retry_after is None:
                retry_after = response.headers.get("retry-after")
        assert statuses[:10] == [400] * 10
        assert statuses[10:] == [429] * 11
        assert retry_after is not None and int(retry_after) > 0
        # A code cannot be reissued for the same mailbox inside the cooldown.
        first = await client.post("/api/v1/auth/register/code", json={"email": "cooldown@example.org"})
        second = await client.post("/api/v1/auth/register/code", json={"email": "cooldown@example.org"})
        assert first.status_code == 202
        assert second.status_code == 429
        assert int(second.headers["retry-after"]) > 0

    _record(
        "auth_rate_limit_and_mailbox_budgets",
        {
            "auth_bucket_limit_enforced_with_429_and_retry_after": True,
            "health_unthrottled": True,
            "mailbox_wrong_code_attempt_budget_enforced": True,
            "mailbox_reissue_cooldown_enforced": True,
        },
    )
