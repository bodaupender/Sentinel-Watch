"""Email provider abstraction: transactional Brevo REST API and a test mock."""

from __future__ import annotations

import asyncio
import hashlib
from dataclasses import dataclass
from typing import Optional, Protocol

import httpx

from ..config import NotificationsConfig


@dataclass(frozen=True)
class EmailMessage:
    to_email: str
    subject: str
    html_body: str
    text_body: str
    idempotency_key: str


@dataclass(frozen=True)
class DeliveryResult:
    success: bool
    provider_message_id: Optional[str] = None
    retryable: bool = False
    error: Optional[str] = None
    status_code: Optional[int] = None


class EmailProvider(Protocol):
    name: str

    async def send(self, message: EmailMessage) -> DeliveryResult: ...


class MockProvider:
    """In-memory provider. It never opens a network connection."""

    name = "mock"

    def __init__(self) -> None:
        self.sent: dict[str, DeliveryResult] = {}
        self.failures: list[DeliveryResult] = []

    async def send(self, message: EmailMessage) -> DeliveryResult:
        # Idempotent replay returns the original message ID.
        if message.idempotency_key in self.sent:
            return self.sent[message.idempotency_key]
        if self.failures:
            return self.failures.pop(0)
        digest = hashlib.sha256(message.idempotency_key.encode()).hexdigest()[:16]
        result = DeliveryResult(success=True, provider_message_id=f"mock-{digest}")
        self.sent[message.idempotency_key] = result
        return result


class BrevoProvider:
    """Brevo transactional email adapter using the restricted API key."""

    name = "brevo"

    def __init__(self, config: NotificationsConfig) -> None:
        self.config = config
        self.endpoint = f"{config.brevo_api_base.rstrip('/')}/smtp/email"

    async def send(self, message: EmailMessage) -> DeliveryResult:
        payload: dict = {
            "sender": {
                "email": self.config.brevo_sender_email,
                "name": self.config.brevo_sender_name,
            },
            "to": [{"email": message.to_email}],
            "subject": message.subject,
            "htmlContent": message.html_body,
            "textContent": message.text_body,
            "tags": ["sentinelwatch", message.idempotency_key[:64]],
            "headers": {"X-SentinelWatch-Idempotency-Key": message.idempotency_key[:128]},
        }
        if self.config.brevo_reply_to:
            payload["replyTo"] = {"email": self.config.brevo_reply_to}
        headers = {
            "api-key": self.config.brevo_api_key,
            "accept": "application/json",
            "content-type": "application/json",
        }
        try:
            async with httpx.AsyncClient(
                timeout=self.config.brevo_timeout_seconds, trust_env=False
            ) as client:
                response = await client.post(self.endpoint, headers=headers, json=payload)
        except (httpx.TimeoutException, httpx.RequestError, OSError):
            # Network details are not logged here; callers store the class only.
            return DeliveryResult(success=False, retryable=True, error="network_error")

        if 200 <= response.status_code < 300:
            message_id = None
            try:
                body = response.json()
                message_id = body.get("messageId") if isinstance(body, dict) else None
            except ValueError:
                message_id = None
            return DeliveryResult(
                success=True,
                provider_message_id=str(message_id) if message_id else None,
                status_code=response.status_code,
            )

        # Rate limits and server failures are transient. Auth/validation errors
        # need an operator fix and must not be retried in a tight loop.
        retryable = response.status_code == 429 or response.status_code >= 500
        return DeliveryResult(
            success=False,
            retryable=retryable,
            error=f"brevo_http_{response.status_code}",
            status_code=response.status_code,
        )


def build_provider(config: NotificationsConfig) -> Optional[EmailProvider]:
    """Return a ready provider, or None when delivery is disabled/unconfigured."""
    if not config.email_provider_ready():
        return None
    if config.provider == "mock":
        return MockProvider()
    if config.provider == "brevo":
        return BrevoProvider(config)
    return None


# Keep asyncio imported for API compatibility of test monkeypatches.
_ = asyncio
