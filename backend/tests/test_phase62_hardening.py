"""Phase 62: centralized verification email and secure delivery tests."""

from __future__ import annotations

import re
from http import HTTPStatus

import pytest
from fastapi import HTTPException
from sqlalchemy import select
from starlette.requests import Request

from sentinelwatch_backend.config import set_config
from sentinelwatch_backend.models import NotificationOutbox
from sentinelwatch_backend.notifications.providers import MockProvider
from sentinelwatch_backend.notifications.worker import process_outbox_once
from sentinelwatch_backend.security import mailbox


def _request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/auth/register/code",
            "headers": [],
            "client": ("127.0.0.1", 12345),
        }
    )


class RecorderProvider(MockProvider):
    def __init__(self) -> None:
        super().__init__()
        self.messages = []

    async def send(self, message):
        self.messages.append(message)
        return await super().send(message)


class TestVerificationEmailOutbox:
    @pytest.mark.asyncio
    async def test_signup_code_uses_central_outbox_and_scrubs_after_send(
        self, test_config, db_session
    ):
        test_config.notifications.email_enabled = True
        test_config.notifications.provider = "mock"
        set_config(test_config)

        result = await mailbox.issue(db_session, _request(), "new@example.com", "signup")
        assert "Check your inbox" in result["detail"]

        row = await db_session.scalar(
            select(NotificationOutbox).where(
                NotificationOutbox.kind == "verification_code",
                NotificationOutbox.to_email == "new@example.com",
            )
        )
        assert row is not None
        assert row.category == "security"
        assert row.status == "pending"
        assert row.organization_id is None
        assert row.idempotency_key.startswith("verification_code|signup|")
        match = re.search(r"\b[0-9a-f]{32}\b", row.text_body)
        assert match, row.text_body
        code = match.group(0)
        assert code not in row.subject
        assert "verification_code" not in (row.payload or {})

        provider = RecorderProvider()
        summary = await process_outbox_once(db_session, provider, test_config)
        assert summary["sent"] == 1
        assert len(provider.messages) == 1
        assert code in provider.messages[0].text_body
        assert provider.messages[0].to_email == "new@example.com"
        assert provider.messages[0].subject == "Your SentinelWatch verification code"

        await db_session.refresh(row)
        assert row.status == "sent"
        assert row.provider_message_id.startswith("mock-")
        assert row.text_body == ""
        assert row.html_body == ""
        # The one-time code is still valid for the normal 15-minute challenge flow.
        await mailbox.consume(db_session, _request(), "new@example.com", "signup", code)

    @pytest.mark.asyncio
    async def test_profile_code_uses_outbox_scope_in_idempotency(
        self, test_config, db_session
    ):
        test_config.notifications.email_enabled = True
        test_config.notifications.provider = "mock"
        set_config(test_config)

        await mailbox.issue(db_session, _request(), "profile@example.com", "profile:user-1")
        row = await db_session.scalar(
            select(NotificationOutbox).where(
                NotificationOutbox.kind == "verification_code",
                NotificationOutbox.to_email == "profile@example.com",
            )
        )
        assert row is not None
        assert row.idempotency_key.startswith("verification_code|profile:user-1|")
        assert "confirm your profile email" in row.text_body

    @pytest.mark.asyncio
    async def test_disabled_email_delivery_fails_closed_without_outbox(
        self, test_config, db_session
    ):
        test_config.notifications.email_enabled = False
        set_config(test_config)
        with pytest.raises(HTTPException) as exc_info:
            await mailbox.issue(db_session, _request(), "blocked@example.com", "signup")
        assert exc_info.value.status_code == HTTPStatus.SERVICE_UNAVAILABLE
        row = await db_session.scalar(
            select(NotificationOutbox).where(
                NotificationOutbox.to_email == "blocked@example.com"
            )
        )
        assert row is None
