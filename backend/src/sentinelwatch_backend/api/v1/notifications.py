"""Notification center, preferences, organization policies and delivery admin API."""

from __future__ import annotations

import secrets as py_secrets
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ...config import get_config
from ...database import get_db
from ...logging import get_logger
from ...models import (
    Notification,
    NotificationOutbox,
    Organization,
    User,
)
from ...models.audit import AuditActorType
from ...security.audit import record_audit_event
from ..deps import (
    get_current_admin,
    get_current_organization,
    get_current_user,
)
from ...notifications.service import get_or_create_policy, get_or_create_preference
from ...notifications.worker import generate_report_now

logger = get_logger(__name__)
router = APIRouter(prefix="/notifications", tags=["notifications"])

SEVERITIES = {"info", "low", "medium", "high", "critical"}
DIGEST_FREQUENCIES = {"off", "daily", "weekly", "monthly"}


class NotificationResponse(BaseModel):
    id: str
    organization_id: Optional[str]
    kind: str
    category: str
    severity: Optional[str]
    title: str
    body: Optional[str]
    action_url: Optional[str]
    data: Optional[dict]
    read_at: Optional[datetime]
    created_at: datetime

    class Config:
        from_attributes = True


class NotificationListResponse(BaseModel):
    data: list[NotificationResponse]
    unread_count: int
    total: int


class UnreadResponse(BaseModel):
    unread_count: int


class PreferencePayload(BaseModel):
    email_enabled: bool = True
    in_app_enabled: bool = True
    security_enabled: bool = True
    organization_enabled: bool = True
    soc_enabled: bool = True
    reports_enabled: bool = True
    min_severity: str = "high"
    digest_frequency: str = "daily"

    @field_validator("min_severity")
    @classmethod
    def check_severity(cls, value: str) -> str:
        value = value.lower()
        if value not in SEVERITIES:
            raise ValueError("min_severity must be info, low, medium, high or critical")
        return value

    @field_validator("digest_frequency")
    @classmethod
    def check_digest(cls, value: str) -> str:
        value = value.lower()
        if value not in DIGEST_FREQUENCIES:
            raise ValueError("digest_frequency must be off, daily, weekly or monthly")
        return value


class PolicyPayload(BaseModel):
    email_enabled: bool = False
    critical_alerts: bool = True
    high_alerts: bool = False
    endpoint_events: bool = True
    membership_events: bool = True
    cooldown_seconds: int = Field(default=300, ge=0, le=86400)
    max_emails_per_hour: int = Field(default=20, ge=1, le=1000)
    digest_frequency: str = "daily"
    digest_hour_utc: int = Field(default=7, ge=0, le=23)
    digest_weekday: int = Field(default=1, ge=0, le=6)

    @field_validator("digest_frequency")
    @classmethod
    def check_digest(cls, value: str) -> str:
        value = value.lower()
        if value not in DIGEST_FREQUENCIES:
            raise ValueError("digest_frequency must be off, daily, weekly or monthly")
        return value


class OutboxResponse(BaseModel):
    id: str
    organization_id: Optional[str]
    user_id: Optional[str]
    kind: str
    category: str
    severity: Optional[str]
    subject: str
    status: str
    attempts: int
    max_attempts: int
    next_attempt_at: datetime
    last_error: Optional[str]
    provider: Optional[str]
    provider_message_id: Optional[str]
    delivery_status: Optional[str]
    delivered_at: Optional[datetime]
    sent_at: Optional[datetime]
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class OutboxListResponse(BaseModel):
    data: list[OutboxResponse]
    total: int


class ReportRunRequest(BaseModel):
    report_type: str = "daily"

    @field_validator("report_type")
    @classmethod
    def check_report(cls, value: str) -> str:
        value = value.lower()
        if value not in {"daily", "weekly", "monthly"}:
            raise ValueError("report_type must be daily, weekly or monthly")
        return value


def _notification_scope(user_id: str, organization_id: str):
    return (
        Notification.user_id == user_id,
        (Notification.organization_id == organization_id) | (Notification.organization_id.is_(None)),
    )


async def _unread_count(db: AsyncSession, user_id: str, organization_id: str) -> int:
    return int(
        await db.scalar(
            select(func.count(Notification.id)).where(
                *_notification_scope(user_id, organization_id), Notification.read_at.is_(None)
            )
        )
        or 0
    )


@router.get("", response_model=NotificationListResponse)
async def list_notifications(
    unread_only: bool = False,
    kind: Optional[str] = Query(None, max_length=80),
    category: Optional[str] = Query(None, max_length=40),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=10000),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    organization: Organization = Depends(get_current_organization),
):
    filters = list(_notification_scope(current_user.id, organization.id))
    if unread_only:
        filters.append(Notification.read_at.is_(None))
    if kind:
        filters.append(Notification.kind == kind)
    if category:
        filters.append(Notification.category == category)
    total = int(await db.scalar(select(func.count(Notification.id)).where(*filters)) or 0)
    rows = (
        await db.execute(
            select(Notification)
            .where(*filters)
            .order_by(Notification.created_at.desc())
            .offset(offset)
            .limit(limit)
        )
    ).scalars().all()
    return NotificationListResponse(
        data=[NotificationResponse.model_validate(row, from_attributes=True) for row in rows],
        unread_count=await _unread_count(db, current_user.id, organization.id),
        total=total,
    )


@router.get("/unread-count", response_model=UnreadResponse)
async def unread_count(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    organization: Organization = Depends(get_current_organization),
):
    return UnreadResponse(
        unread_count=await _unread_count(db, current_user.id, organization.id)
    )


@router.post("/read-all")
async def mark_all_read(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    organization: Organization = Depends(get_current_organization),
):
    rows = (
        await db.execute(
            select(Notification).where(
                *_notification_scope(current_user.id, organization.id),
                Notification.read_at.is_(None),
            )
        )
    ).scalars().all()
    now = datetime.now(timezone.utc)
    for row in rows:
        row.read_at = now
    await db.commit()
    return {"marked_read": len(rows)}


@router.post("/{notification_id}/read", response_model=NotificationResponse)
async def mark_read(
    notification_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    organization: Organization = Depends(get_current_organization),
):
    row = await db.scalar(
        select(Notification).where(
            Notification.id == notification_id,
            *_notification_scope(current_user.id, organization.id),
        )
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Notification not found")
    if row.read_at is None:
        row.read_at = datetime.now(timezone.utc)
        await db.commit()
        await db.refresh(row)
    return NotificationResponse.model_validate(row, from_attributes=True)


@router.get("/preferences", response_model=PreferencePayload)
async def read_preferences(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    organization: Organization = Depends(get_current_organization),
):
    pref = await get_or_create_preference(db, current_user.id, organization.id)
    await db.commit()
    return PreferencePayload.model_validate(pref, from_attributes=True)


@router.put("/preferences", response_model=PreferencePayload)
async def update_preferences(
    payload: PreferencePayload,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    organization: Organization = Depends(get_current_organization),
):
    pref = await get_or_create_preference(db, current_user.id, organization.id)
    for key, value in payload.model_dump().items():
        setattr(pref, key, value)
    await db.commit()
    await db.refresh(pref)
    return PreferencePayload.model_validate(pref, from_attributes=True)


@router.get("/policy", response_model=PolicyPayload)
async def read_policy(
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(get_current_admin),
    organization: Organization = Depends(get_current_organization),
):
    policy = await get_or_create_policy(db, organization.id)
    await db.commit()
    return PolicyPayload.model_validate(policy, from_attributes=True)


@router.put("/policy", response_model=PolicyPayload)
async def update_policy(
    payload: PolicyPayload,
    db: AsyncSession = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
    organization: Organization = Depends(get_current_organization),
):
    policy = await get_or_create_policy(db, organization.id)
    for key, value in payload.model_dump().items():
        setattr(policy, key, value)
    record_audit_event(
        db,
        action="notification.policy_updated",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_admin.id,
        actor_name=current_admin.username,
        resource_type="notification_policy",
        resource_id=organization.id,
        details=payload.model_dump(),
    )
    await db.commit()
    await db.refresh(policy)
    logger.info("notification_policy_updated", organization_id=organization.id, actor_id=current_admin.id)
    return PolicyPayload.model_validate(policy, from_attributes=True)


@router.get("/outbox", response_model=OutboxListResponse)
async def list_outbox(
    status_filter: Optional[str] = Query(None, alias="status", max_length=20),
    kind: Optional[str] = Query(None, max_length=80),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=100000),
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(get_current_admin),
    organization: Organization = Depends(get_current_organization),
):
    filters = [NotificationOutbox.organization_id == organization.id]
    if status_filter:
        filters.append(NotificationOutbox.status == status_filter)
    if kind:
        filters.append(NotificationOutbox.kind == kind)
    total = int(
        await db.scalar(select(func.count(NotificationOutbox.id)).where(*filters)) or 0
    )
    rows = (
        await db.execute(
            select(NotificationOutbox)
            .where(*filters)
            .order_by(NotificationOutbox.created_at.desc())
            .offset(offset)
            .limit(limit)
        )
    ).scalars().all()
    return OutboxListResponse(
        data=[OutboxResponse.model_validate(row, from_attributes=True) for row in rows],
        total=total,
    )


@router.get("/stats")
async def notification_stats(
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(get_current_admin),
    organization: Organization = Depends(get_current_organization),
):
    rows = (
        await db.execute(
            select(NotificationOutbox.status, func.count(NotificationOutbox.id))
            .where(NotificationOutbox.organization_id == organization.id)
            .group_by(NotificationOutbox.status)
        )
    ).all()
    by_kind = (
        await db.execute(
            select(NotificationOutbox.kind, func.count(NotificationOutbox.id))
            .where(NotificationOutbox.organization_id == organization.id)
            .group_by(NotificationOutbox.kind)
        )
    ).all()
    return {
        "by_status": {str(status): int(count) for status, count in rows},
        "by_kind": {str(kind): int(count) for kind, count in by_kind},
        "email_enabled": get_config().notifications.email_enabled,
        "provider": get_config().notifications.provider,
        "provider_configured": get_config().notifications.email_provider_ready(),
        "soc_alert_email_delivery_enabled": get_config().notifications.alert_email_delivery_enabled,
    }


@router.post("/outbox/{outbox_id}/retry", response_model=OutboxResponse)
async def retry_outbox(
    outbox_id: str,
    db: AsyncSession = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
    organization: Organization = Depends(get_current_organization),
):
    row = await db.scalar(
        select(NotificationOutbox).where(
            NotificationOutbox.id == outbox_id,
            NotificationOutbox.organization_id == organization.id,
        )
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Delivery not found")
    if row.status == "suppressed":
        raise HTTPException(
            status_code=409,
            detail="Suppressed deliveries are controlled by notification settings and policies",
        )
    if row.status not in {"failed", "retry"}:
        raise HTTPException(status_code=409, detail="Only failed or retrying deliveries can be retried")
    row.status = "pending"
    row.attempts = 0
    row.next_attempt_at = datetime.now(timezone.utc)
    row.last_error = None
    record_audit_event(
        db,
        action="notification.delivery_retry_requested",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_admin.id,
        actor_name=current_admin.username,
        resource_type="notification_outbox",
        resource_id=row.id,
        details={"kind": row.kind},
    )
    await db.commit()
    await db.refresh(row)
    return OutboxResponse.model_validate(row, from_attributes=True)


@router.post("/reports/run")
async def run_report(
    payload: ReportRunRequest,
    db: AsyncSession = Depends(get_db),
    current_admin: User = Depends(get_current_admin),
    organization: Organization = Depends(get_current_organization),
):
    created = await generate_report_now(
        db, get_config(), organization.id, payload.report_type
    )
    record_audit_event(
        db,
        action="notification.report_requested",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_admin.id,
        actor_name=current_admin.username,
        resource_type="notification_report",
        resource_id=organization.id,
        details={"report_type": payload.report_type, "queued": created},
    )
    await db.commit()
    return {"report_type": payload.report_type, "queued": created}


@router.post("/webhook/brevo")
async def brevo_webhook(
    payload: dict | list,
    x_webhook_secret: Optional[str] = Header(None),
    db: AsyncSession = Depends(get_db),
):
    """Receive Brevo transactional delivery events.

    Configure the webhook to send the shared secret in ``X-Webhook-Secret``.
    The endpoint is unavailable until an operator sets the secret.
    """
    configured = get_config().notifications.brevo_webhook_secret
    supplied = x_webhook_secret or ""
    if not configured:
        raise HTTPException(status_code=503, detail="Delivery webhook is not configured")
    if not py_secrets.compare_digest(supplied, configured):
        raise HTTPException(status_code=401, detail="Invalid webhook secret")

    events = payload if isinstance(payload, list) else payload.get("events", [payload]) if isinstance(payload, dict) else []
    processed = 0
    for event in events:
        if not isinstance(event, dict):
            continue
        message_id = event.get("messageId") or event.get("message-id") or event.get("message_id")
        event_type = str(event.get("event") or "").lower()
        if not message_id or not event_type:
            continue
        row = await db.scalar(
            select(NotificationOutbox).where(
                NotificationOutbox.provider_message_id == str(message_id)
            )
        )
        if row is None:
            continue
        now = datetime.now(timezone.utc)
        if event_type in {"delivered", "opened", "click", "unique_opened", "unique_clicked"}:
            if event_type == "delivered":
                row.delivery_status = "delivered"
                row.delivered_at = now
        elif event_type in {"hard_bounce", "bounce", "blocked", "spam", "invalid_email"}:
            row.delivery_status = event_type
            row.last_error = f"provider_event_{event_type}"
        elif event_type in {"soft_bounce", "deferred"}:
            row.delivery_status = event_type
        elif event_type in {"unsubscribed", "complaint"}:
            row.delivery_status = event_type
        else:
            continue
        row.updated_at = now
        processed += 1
    if processed:
        await db.commit()
    return {"processed": processed}


@router.get("/health")
async def notification_health(
    _admin: User = Depends(get_current_admin),
    organization: Organization = Depends(get_current_organization),
):
    config = get_config().notifications
    return {
        "enabled": config.enabled,
        "email_enabled": config.email_enabled,
        "provider": config.provider,
        "provider_configured": config.email_provider_ready(),
        "worker_enabled": config.worker_enabled,
        "soc_alert_email_delivery_enabled": config.alert_email_delivery_enabled,
        "webhook_configured": bool(config.brevo_webhook_secret),
        "organization_id": organization.id,
    }
