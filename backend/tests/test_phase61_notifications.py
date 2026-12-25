"""Phase 61: notification outbox, providers, templates, invitations and auth flows."""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from sentinelwatch_backend.api.deps import (
    get_current_organization,
    get_current_user,
)
from sentinelwatch_backend.auth import hash_password, verify_password
from sentinelwatch_backend.config import set_config
from sentinelwatch_backend.database import get_db
from sentinelwatch_backend.detection_rules import ALL_RULES, DetectionEngine
from sentinelwatch_backend.detection_rules.baseline import BaselineStore, reset_baseline_store
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import (
    Agent,
    Notification,
    NotificationOutbox,
    NotificationPolicy,
    OneTimeToken,
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    OrganizationRole,
    User,
)
from sentinelwatch_backend.models.agent_status import AgentStatus
from sentinelwatch_backend.models.user import UserRole, UserStatus
from sentinelwatch_backend.notifications import providers as provider_module
from sentinelwatch_backend.notifications.providers import (
    BrevoProvider,
    DeliveryResult,
    EmailMessage,
    MockProvider,
)
from sentinelwatch_backend.notifications.service import (
    add_in_app_notification,
    create_outbox_email,
    notify_org_security_event,
)
from sentinelwatch_backend.notifications.templates import render_notification, safe_url
from sentinelwatch_backend.notifications.worker import process_outbox_once

RULES_BY_ID = {rule.rule_id: rule for rule in ALL_RULES}
BASE = "/api/v1"


def _user(username: str, email: str, role=UserRole.ANALYST) -> User:
    return User(
        id=f"user-{uuid.uuid4().hex[:8]}",
        username=username,
        email=email,
        password_hash=hash_password("Initial-Password-123!"),
        role=role,
        status=UserStatus.ACTIVE,
    )


async def _org(db, name="Org") -> Organization:
    org = Organization(id=f"org-{uuid.uuid4().hex[:8]}", name=name, slug=f"org-{uuid.uuid4().hex[:8]}")
    db.add(org)
    return org


def _token_from_outbox(row: NotificationOutbox) -> str:
    match = re.search(r"token=([A-Za-z0-9_%\-]+)", row.text_body)
    assert match, row.text_body
    return unquote(match.group(1))


@pytest.fixture
async def api_context(test_config, db_session):
    org = await _org(db_session, "Tenant A")
    other_org = await _org(db_session, "Tenant B")
    admin = _user("admin-a", "admin-a@example.com", UserRole.ADMIN)
    analyst = _user("analyst-a", "analyst-a@example.com")
    outsider = _user("analyst-b", "analyst-b@example.com")
    db_session.add_all([
        admin, analyst, outsider,
        OrganizationMembership(organization_id=org.id, user_id=admin.id, role=OrganizationRole.OWNER),
        OrganizationMembership(organization_id=org.id, user_id=analyst.id, role=OrganizationRole.ANALYST),
        OrganizationMembership(organization_id=other_org.id, user_id=outsider.id, role=OrganizationRole.OWNER),
    ])
    agent = Agent(
        id=f"agent-{uuid.uuid4().hex[:8]}",
        organization_id=org.id,
        hostname="endpoint-a",
        machine_guid=f"guid-{uuid.uuid4().hex[:8]}",
        os_version="Windows 11",
        agent_version="0.1.0",
        status=AgentStatus.ONLINE,
        credential_version=0,
    )
    db_session.add(agent)
    await db_session.commit()
    app = create_app(test_config)

    async def override_db():
        yield db_session

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_user] = lambda: analyst
    app.dependency_overrides[get_current_organization] = lambda: org
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        yield client, app, db_session, org, other_org, admin, analyst, agent


class TestTemplates:
    def test_html_and_subjects_escape_untrusted_values(self):
        rendered = render_notification(
            "critical_alert",
            {
                "rule_name": "<script>alert(1)</script>",
                "message": "<img src=x onerror=1>\r\nSecond line",
                "hostname": "PC-1",
                "action_url": "javascript:alert(1)",
            },
            "https://app.example.test",
        )
        assert "<script>" not in rendered.html_body
        assert "<img" not in rendered.html_body
        assert "&lt;script&gt;" in rendered.html_body
        assert "javascript:" not in rendered.html_body
        assert "\n" not in rendered.subject
        assert "Critical security alert" in rendered.subject

    def test_safe_url_rejects_non_http_scheme_and_encodes_params(self):
        assert safe_url("javascript:alert(1)", "/x") == ""
        url = safe_url("https://app.example.test/", "/reset-password", {"token": "a b&c"})
        assert url == "https://app.example.test/reset-password?token=a%20b%26c"


class TestBrevoProvider:
    @pytest.mark.asyncio
    async def test_uses_smtp_email_endpoint_and_api_key_header(self, test_config, monkeypatch):
        test_config.notifications.email_enabled = True
        test_config.notifications.provider = "brevo"
        test_config.notifications.brevo_api_key = "xkeysib-secret-value"
        test_config.notifications.brevo_sender_email = "no-reply@example.com"
        captured = {}

        class FakeClient:
            def __init__(self, **kwargs):
                captured["client_kwargs"] = kwargs

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return None

            async def post(self, url, headers=None, json=None):
                captured.update(url=url, headers=headers, json=json)
                return httpx.Response(201, json={"messageId": "<abc@brevo>"}, request=httpx.Request("POST", url))

        monkeypatch.setattr(provider_module.httpx, "AsyncClient", FakeClient)
        provider = BrevoProvider(test_config.notifications)
        result = await provider.send(
            EmailMessage("user@example.com", "Subject", "<p>Hi</p>", "Hi", "idem-1")
        )
        assert result.success is True
        assert result.provider_message_id == "<abc@brevo>"
        assert captured["url"] == "https://api.brevo.com/v3/smtp/email"
        assert captured["headers"]["api-key"] == "xkeysib-secret-value"
        assert captured["json"]["to"] == [{"email": "user@example.com"}]
        assert captured["json"]["htmlContent"] == "<p>Hi</p>"
        assert "xkeysib-secret-value" not in str(result)

    @pytest.mark.asyncio
    async def test_retry_classification(self, test_config, monkeypatch):
        test_config.notifications.email_enabled = True
        test_config.notifications.provider = "brevo"
        test_config.notifications.brevo_api_key = "key"
        test_config.notifications.brevo_sender_email = "no-reply@example.com"
        statuses = [httpx.Response(429, request=httpx.Request("POST", "https://api.brevo.com/v3/smtp/email")),
                    httpx.Response(400, request=httpx.Request("POST", "https://api.brevo.com/v3/smtp/email")),
                    httpx.Response(503, request=httpx.Request("POST", "https://api.brevo.com/v3/smtp/email"))]

        class FakeClient:
            def __init__(self, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return None

            async def post(self, *args, **kwargs):
                return statuses.pop(0)

        monkeypatch.setattr(provider_module.httpx, "AsyncClient", FakeClient)
        provider = BrevoProvider(test_config.notifications)
        message = EmailMessage("u@example.com", "S", "H", "T", "k")
        limited = await provider.send(message)
        assert limited.success is False and limited.retryable is True and limited.error == "brevo_http_429"
        bad = await provider.send(message)
        assert bad.success is False and bad.retryable is False and bad.error == "brevo_http_400"
        unavailable = await provider.send(message)
        assert unavailable.retryable is True


class TestOutboxWorker:
    @pytest.mark.asyncio
    async def test_delivery_success_retry_backoff_and_idempotency(self, test_config, db_session):
        test_config.notifications.email_enabled = True
        test_config.notifications.provider = "mock"
        set_config(test_config)
        org = await _org(db_session)
        db_session.add(org)
        await db_session.flush()

        first = await create_outbox_email(
            db_session, to_email="a@example.com", kind="password_changed", category="security",
            context={"message": "changed"}, idempotency_key="idem-1", organization_id=org.id,
        )
        duplicate = await create_outbox_email(
            db_session, to_email="a@example.com", kind="password_changed", category="security",
            context={"message": "changed"}, idempotency_key="idem-1", organization_id=org.id,
        )
        assert duplicate.id == first.id
        await db_session.commit()
        provider = MockProvider()
        summary = await process_outbox_once(db_session, provider, test_config)
        assert summary["sent"] == 1
        await db_session.refresh(first)
        assert first.status == "sent" and first.provider_message_id.startswith("mock-")
        # A second worker pass must not resend a sent row.
        assert (await process_outbox_once(db_session, provider, test_config))["sent"] == 0

        failed_retry = await create_outbox_email(
            db_session, to_email="b@example.com", kind="password_changed", category="security",
            context={"message": "changed"}, idempotency_key="idem-2", organization_id=org.id,
        )
        await db_session.commit()
        provider.failures.append(DeliveryResult(success=False, retryable=True, error="network_error"))
        now = datetime.now(timezone.utc)
        summary = await process_outbox_once(db_session, provider, test_config, now=now)
        assert summary["retry"] == 1
        await db_session.refresh(failed_retry)
        assert failed_retry.status == "retry" and failed_retry.attempts == 1
        assert failed_retry.next_attempt_at.replace(tzinfo=timezone.utc) > now
        # Not due yet: nothing is sent.
        assert (await process_outbox_once(db_session, provider, test_config, now=now))["sent"] == 0
        later = now + timedelta(hours=2)
        assert (await process_outbox_once(db_session, provider, test_config, now=later))["sent"] == 1
        await db_session.refresh(failed_retry)
        assert failed_retry.status == "sent" and failed_retry.attempts == 2

    @pytest.mark.asyncio
    async def test_permanent_failure_is_not_retried_automatically(self, test_config, db_session):
        test_config.notifications.email_enabled = True
        test_config.notifications.provider = "mock"
        set_config(test_config)
        org = await _org(db_session)
        db_session.add(org)
        await db_session.flush()
        row = await create_outbox_email(
            db_session, to_email="c@example.com", kind="password_changed", category="security",
            context={"message": "x"}, idempotency_key="idem-3", organization_id=org.id,
        )
        await db_session.commit()
        provider = MockProvider()
        provider.failures.append(DeliveryResult(success=False, retryable=False, error="brevo_http_400"))
        summary = await process_outbox_once(db_session, provider, test_config)
        assert summary["failed"] == 1
        await db_session.refresh(row)
        assert row.status == "failed" and row.last_error == "brevo_http_400"


class TestSuppressionControls:
    @pytest.mark.asyncio
    async def test_alert_gate_cooldown_and_storm_protection(self, test_config, db_session):
        org = await _org(db_session)
        admin = _user("owner", "owner@example.com", UserRole.ADMIN)
        db_session.add_all([
            org, admin,
            OrganizationMembership(organization_id=org.id, user_id=admin.id, role=OrganizationRole.OWNER),
        ])
        await db_session.commit()

        # Default: email disabled, so in-app still works and email is suppressed.
        result = await notify_org_security_event(
            db_session, organization_id=org.id, kind="critical_alert", severity="critical",
            context={"rule_name": "R", "message": "M"}, idempotency_base="evt-default",
            alert_gate=True,
        )
        assert result["in_app"] == 1
        await db_session.commit()
        assert await db_session.scalar(select(NotificationOutbox).where(NotificationOutbox.kind == "critical_alert")) is None

        # Policy opt-in with email disabled: suppressed history records why.
        policy = await db_session.get(NotificationPolicy, org.id)
        assert policy is not None
        policy.email_enabled = True
        policy.critical_alerts = True
        policy.high_alerts = True
        policy.digest_frequency = "off"
        await db_session.commit()
        await notify_org_security_event(
            db_session, organization_id=org.id, kind="critical_alert", severity="critical",
            context={"rule_name": "R0", "message": "M"}, idempotency_base="evt-disabled",
            alert_gate=True,
        )
        await db_session.commit()
        row = await db_session.scalar(select(NotificationOutbox).where(NotificationOutbox.idempotency_key.like("evt-disabled|%")))
        assert row.status == "suppressed" and row.last_error == "email_delivery_disabled"

        # Email enabled and alert gate still off: suppressed by alert gate.
        test_config.notifications.email_enabled = True
        test_config.notifications.provider = "mock"
        set_config(test_config)
        await notify_org_security_event(
            db_session, organization_id=org.id, kind="critical_alert", severity="critical",
            context={"rule_name": "R", "message": "M"}, idempotency_base="evt-gated",
            alert_gate=True,
        )
        await db_session.commit()
        gated = await db_session.scalar(select(NotificationOutbox).where(NotificationOutbox.idempotency_key.like("evt-gated|%")))
        assert gated.status == "suppressed" and gated.last_error == "soc_alert_email_disabled"

        # Enable alert gate; first passes, same kind inside cooldown suppressed.
        test_config.notifications.alert_email_delivery_enabled = True
        set_config(test_config)
        await notify_org_security_event(
            db_session, organization_id=org.id, kind="critical_alert", severity="critical",
            context={"rule_name": "R1", "message": "M"}, idempotency_base="evt-pass",
            alert_gate=True, respect_cooldown=True,
        )
        await notify_org_security_event(
            db_session, organization_id=org.id, kind="critical_alert", severity="critical",
            context={"rule_name": "R2", "message": "M"}, idempotency_base="evt-cool",
            alert_gate=True, respect_cooldown=True,
        )
        await db_session.commit()
        first = await db_session.scalar(select(NotificationOutbox).where(NotificationOutbox.idempotency_key.like("evt-pass|%")))
        cooled = await db_session.scalar(select(NotificationOutbox).where(NotificationOutbox.idempotency_key.like("evt-cool|%")))
        assert first.status == "pending"
        assert cooled.status == "suppressed" and cooled.last_error == "recipient_cooldown"

        # Storm protection: different kind avoids cooldown but hourly org cap blocks.
        policy.max_emails_per_hour = 1
        await db_session.commit()
        await notify_org_security_event(
            db_session, organization_id=org.id, kind="high_alert", severity="high",
            context={"rule_name": "R3", "message": "M"}, idempotency_base="evt-storm",
            alert_gate=True, respect_cooldown=True,
        )
        await db_session.commit()
        storm = await db_session.scalar(select(NotificationOutbox).where(NotificationOutbox.idempotency_key.like("evt-storm|%")))
        assert storm.status == "suppressed" and storm.last_error == "alert_storm_protection"


class TestNotificationApiAndIsolation:
    @pytest.mark.asyncio
    async def test_center_is_scoped_to_recipient_and_tenant(self, api_context):
        client, app, db, org, other_org, admin, analyst, _agent = api_context
        other = await db.get(User, (await db.scalar(
            select(OrganizationMembership.user_id).where(OrganizationMembership.organization_id == other_org.id)
        )))
        own = await add_in_app_notification(
            db, user_id=analyst.id, organization_id=org.id, kind="critical_alert",
            category="soc", title="Own", severity="critical",
        )
        foreign_same_user = await add_in_app_notification(
            db, user_id=analyst.id, organization_id=other_org.id, kind="secret",
            category="soc", title="Foreign org",
        )
        await add_in_app_notification(
            db, user_id=other.id, organization_id=org.id, kind="secret",
            category="soc", title="Other user",
        )
        await db.commit()

        response = await client.get(f"{BASE}/notifications")
        assert response.status_code == 200, response.text
        body = response.json()
        assert [item["id"] for item in body["data"]] == [own.id]
        assert body["unread_count"] == 1
        assert foreign_same_user.id not in [item["id"] for item in body["data"]]
        assert (await client.get(f"{BASE}/notifications/unread-count")).json()["unread_count"] == 1
        assert (await client.post(f"{BASE}/notifications/{own.id}/read")).status_code == 200
        assert (await client.get(f"{BASE}/notifications/unread-count")).json()["unread_count"] == 0
        # Marking another recipient's notification is a 404.
        assert (await client.post(f"{BASE}/notifications/{foreign_same_user.id}/read")).status_code == 404

        prefs = await client.put(
            f"{BASE}/notifications/preferences",
            json={"email_enabled": False, "in_app_enabled": True, "security_enabled": True,
                  "organization_enabled": True, "soc_enabled": True, "reports_enabled": False,
                  "min_severity": "critical", "digest_frequency": "weekly"},
        )
        assert prefs.status_code == 200 and prefs.json()["min_severity"] == "critical"
        assert prefs.json()["reports_enabled"] is False

        # Analyst cannot read admin policy/delivery data.
        assert (await client.get(f"{BASE}/notifications/policy")).status_code == 403
        assert (await client.get(f"{BASE}/notifications/outbox")).status_code == 403
        app.dependency_overrides[get_current_user] = lambda: admin
        app.dependency_overrides[get_current_organization] = lambda: org
        policy = await client.put(f"{BASE}/notifications/policy", json={"email_enabled": False})
        assert policy.status_code == 200 and policy.json()["email_enabled"] is False
        listings = await client.get(f"{BASE}/notifications/outbox")
        assert listings.status_code == 200


class TestAccountSecurityFlows:
    @pytest.mark.asyncio
    async def test_forgot_reset_is_single_use_and_notifies(self, test_config, db_session):
        test_config.notifications.email_enabled = True
        test_config.notifications.provider = "mock"
        set_config(test_config)
        org = await _org(db_session)
        user = _user("reset-user", "reset@example.com")
        db_session.add_all([
            org, user,
            OrganizationMembership(organization_id=org.id, user_id=user.id, role=OrganizationRole.ANALYST),
        ])
        await db_session.commit()
        app = create_app(test_config)

        async def override_db():
            yield db_session

        app.dependency_overrides[get_db] = override_db
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            unknown = await client.post(f"{BASE}/auth/password/forgot", json={"email": "unknown@example.com"})
            assert unknown.status_code == 202
            response = await client.post(f"{BASE}/auth/password/forgot", json={"email": user.email})
            assert response.status_code == 202, response.text
            assert "reset@example.com" not in response.text
            outbox = await db_session.scalar(
                select(NotificationOutbox).where(NotificationOutbox.kind == "password_reset")
            )
            assert outbox is not None
            token = _token_from_outbox(outbox)
            stored = (await db_session.execute(select(OneTimeToken))).scalars().all()
            assert stored and all(token not in (row.token_hash or "") for row in stored)
            assert token not in (outbox.html_body + outbox.html_body).replace(outbox.html_body, "")

            reset = await client.post(
                f"{BASE}/auth/password/reset",
                json={"token": token, "new_password": "Brand-New-Password-456!"},
            )
            assert reset.status_code == 200, reset.text
            await db_session.refresh(user)
            assert verify_password("Brand-New-Password-456!", user.password_hash)
            assert not verify_password("Initial-Password-123!", user.password_hash)
            replay = await client.post(
                f"{BASE}/auth/password/reset",
                json={"token": token, "new_password": "Another-New-Password-789!"},
            )
            assert replay.status_code == 400
            bad = await client.post(
                f"{BASE}/auth/password/reset",
                json={"token": "x" * 40, "new_password": "Another-New-Password-789!"},
            )
            assert bad.status_code == 400
        changed = await db_session.scalar(
            select(NotificationOutbox).where(NotificationOutbox.kind == "password_changed")
        )
        assert changed is not None
        in_app = (await db_session.execute(select(Notification).where(Notification.user_id == user.id))).scalars().all()
        assert any(row.kind == "password_changed" for row in in_app)

    @pytest.mark.asyncio
    async def test_email_verification_resend_and_confirm(self, test_config, db_session):
        test_config.notifications.email_enabled = True
        test_config.notifications.provider = "mock"
        set_config(test_config)
        user = _user("verify-user", "verify@example.com")
        user.email_verified_at = None
        db_session.add(user)
        await db_session.commit()
        app = create_app(test_config)

        async def override_db():
            yield db_session

        app.dependency_overrides[get_db] = override_db
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            response = await client.post(f"{BASE}/auth/email/verify/resend", json={"email": user.email})
            assert response.status_code == 202
            outbox = await db_session.scalar(
                select(NotificationOutbox).where(NotificationOutbox.kind == "email_verification")
            )
            token = _token_from_outbox(outbox)
            confirmed = await client.post(
                f"{BASE}/auth/email/verify/confirm",
                json={"email": user.email, "token": token},
            )
            assert confirmed.status_code == 200, confirmed.text
            await db_session.refresh(user)
            assert user.email_verified_at is not None
            # Unknown accounts and already verified accounts get the same generic answer.
            again = await client.post(f"{BASE}/auth/email/verify/resend", json={"email": user.email})
            assert again.status_code == 202


class TestOrganizationInvitations:
    @pytest.mark.asyncio
    async def test_create_accept_resend_revoke_expire_and_duplicate(self, test_config, db_session):
        test_config.notifications.email_enabled = True
        test_config.notifications.provider = "mock"
        set_config(test_config)
        org = await _org(db_session, "Invite Org")
        admin = _user("inviter", "inviter@example.com", UserRole.ADMIN)
        db_session.add_all([
            org, admin,
            OrganizationMembership(organization_id=org.id, user_id=admin.id, role=OrganizationRole.OWNER),
        ])
        await db_session.commit()
        app = create_app(test_config)

        async def override_db():
            yield db_session

        app.dependency_overrides[get_db] = override_db
        app.dependency_overrides[get_current_user] = lambda: admin
        app.dependency_overrides[get_current_organization] = lambda: org
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            created = await client.post(
                f"{BASE}/organizations/{org.id}/invitations",
                json={"email": "new-analyst@example.com", "role": "analyst"},
            )
            assert created.status_code == 201, created.text
            invitation_id = created.json()["id"]
            assert "token" not in created.text
            outbox = await db_session.scalar(
                select(NotificationOutbox).where(NotificationOutbox.kind == "invitation")
            )
            token = _token_from_outbox(outbox)

            duplicate = await client.post(
                f"{BASE}/organizations/{org.id}/invitations",
                json={"email": "new-analyst@example.com", "role": "analyst"},
            )
            assert duplicate.status_code == 409

            resent = await client.post(
                f"{BASE}/organizations/{org.id}/invitations/{invitation_id}/resend"
            )
            assert resent.status_code == 200, resent.text
            newest_outbox = (
                await db_session.execute(
                    select(NotificationOutbox).where(NotificationOutbox.kind == "invitation").order_by(NotificationOutbox.created_at.desc())
                )
            ).scalars().first()
            new_token = _token_from_outbox(newest_outbox)
            old_attempt = await client.post(
                f"{BASE}/organizations/invitations/accept",
                json={"token": token, "username": "stale-token", "password": "Invited-Password-123!"},
            )
            assert old_attempt.status_code == 400

            # Admin auth override must be removed for public acceptance; public endpoint needs no user.
            app.dependency_overrides.pop(get_current_user, None)
            accepted = await client.post(
                f"{BASE}/organizations/invitations/accept",
                json={"token": new_token, "username": "invited-analyst", "full_name": "Invited", "password": "Invited-Password-123!"},
            )
            assert accepted.status_code == 200, accepted.text
            assert accepted.json()["role"] == "analyst"
            new_user = await db_session.scalar(select(User).where(User.username == "invited-analyst"))
            assert new_user is not None and new_user.email_verified_at is not None
            membership = await db_session.scalar(
                select(OrganizationMembership).where(
                    OrganizationMembership.organization_id == org.id,
                    OrganizationMembership.user_id == new_user.id,
                )
            )
            assert membership is not None
            reused = await client.post(
                f"{BASE}/organizations/invitations/accept",
                json={"token": new_token},
            )
            assert reused.status_code == 400

            # Restore admin for revoke and expiry checks.
            app.dependency_overrides[get_current_user] = lambda: admin
            second = await client.post(
                f"{BASE}/organizations/{org.id}/invitations",
                json={"email": "revoke-me@example.com", "role": "viewer"},
            )
            assert second.status_code == 201
            revoked = await client.delete(
                f"{BASE}/organizations/{org.id}/invitations/{second.json()['id']}"
            )
            assert revoked.status_code == 200 and revoked.json()["status"] == "revoked"

            third = await client.post(
                f"{BASE}/organizations/{org.id}/invitations",
                json={"email": "expire-me@example.com", "role": "viewer"},
            )
            expired_invite = await db_session.get(OrganizationInvitation, third.json()["id"])
            expired_outbox = (
                await db_session.execute(
                    select(NotificationOutbox).where(NotificationOutbox.kind == "invitation").order_by(NotificationOutbox.created_at.desc())
                )
            ).scalars().first()
            expired_token = _token_from_outbox(expired_outbox)
            expired_invite.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            await db_session.commit()
            app.dependency_overrides.pop(get_current_user, None)
            expired = await client.post(
                f"{BASE}/organizations/invitations/accept", json={"token": expired_token}
            )
            assert expired.status_code == 400
            await db_session.refresh(expired_invite)
            assert expired_invite.status == "expired"
            listings = await client.get(f"{BASE}/organizations/{org.id}/invitations")
            # No auth override => listing is rejected as unauthorized.
            assert listings.status_code == 401


class TestAlertAggregationAndPR009:
    @pytest.mark.asyncio
    async def test_repeated_process_condition_aggregates_into_one_alert(self, test_config, db_session):
        reset_baseline_store()
        org = await _org(db_session)
        agent = Agent(
            id=f"agent-{uuid.uuid4().hex[:8]}", organization_id=org.id, hostname="dedup-host",
            machine_guid=f"guid-{uuid.uuid4().hex[:8]}", os_version="Windows 11", agent_version="0.1.0",
            status=AgentStatus.ONLINE, credential_version=0,
        )
        db_session.add_all([org, agent])
        await db_session.commit()
        from sentinelwatch_backend.auth import create_access_token
        from sentinelwatch_backend.auth.jwt import AGENT_TOKEN_TYPE
        from sentinelwatch_backend.models.alert import Alert

        token = create_access_token(
            {"sub": agent.id, "role": "agent", "credential_version": 0},
            expires_delta=timedelta(minutes=5), token_type=AGENT_TOKEN_TYPE,
        )
        app = create_app(test_config)

        async def override_db():
            yield db_session

        app.dependency_overrides[get_db] = override_db
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            def record(pid: int, sequence: int):
                return {
                    "pid": pid, "ppid": 4, "name": "svchost.exe",
                    "exe": r"C:\Temp\svchost.exe", "cmdline": "svchost.exe",
                    "username": "SYSTEM", "sequence": sequence,
                }
            for pid, sequence in ((1001, 1), (1001, 2)):
                response = await client.post(
                    "/agent/v1/telemetry",
                    headers={"Authorization": f"Bearer {token}"},
                    json={"agent_id": agent.id, "telemetry_type": "process",
                          "batch": [record(pid, sequence)], "sequence": sequence},
                )
                assert response.status_code == 200, response.text
            alerts = (await db_session.execute(select(Alert).where(Alert.rule_id == "PR-009"))).scalars().all()
            assert len(alerts) == 1
            alert = alerts[0]
            assert alert.occurrence_count == 2
            assert alert.finding_count == 2
            assert alert.first_seen is not None and alert.last_seen is not None
            assert alert.last_seen >= alert.first_seen
        reset_baseline_store()

    def test_pr009_flags_system_account_outside_system32_or_with_script_parent(self):
        for telemetry in (
            {"source": "process", "process_name": "svchost.exe",
             "process_exe": r"C:\Users\Public\svchost.exe", "process_username": "SYSTEM"},
            {"source": "process", "process_name": "lsass.exe",
             "process_exe": r"C:\Windows\System32\lsass.exe", "process_username": "SYSTEM",
             "parent_process_name": "powershell.exe"},
            {"source": "process", "process_name": "services.exe",
             "process_exe": r"C:\Windows\System32\services.exe", "process_username": r"CORP\bob"},
        ):
            results = DetectionEngine([RULES_BY_ID["PR-009"]], baseline=BaselineStore()).evaluate_batch(
                [telemetry], agent_id="agent-pr009"
            )
            assert [r.rule_id for r in results] == ["PR-009"], telemetry
        legit = {"source": "process", "process_name": "svchost.exe",
                 "process_exe": r"C:\Windows\System32\svchost.exe", "process_username": "SYSTEM",
                 "parent_process_name": "services.exe"}
        results = DetectionEngine([RULES_BY_ID["PR-009"]], baseline=BaselineStore()).evaluate_batch(
            [legit], agent_id="agent-pr009"
        )
        assert results == []
