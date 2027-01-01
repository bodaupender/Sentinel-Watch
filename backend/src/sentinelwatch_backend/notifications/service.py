"""Notification domain service: outbox, preferences, policies, cooldowns, accounts."""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import get_config
from ..logging import get_logger
from ..models import (
    Agent,
    Notification,
    NotificationOutbox,
    NotificationPolicy,
    NotificationPreference,
    NotificationStatus,
    OneTimeToken,
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    OrganizationRole,
    User,
)
from ..models.alert import Alert
from ..models.notification import InvitationStatus
from ..models.user import UserStatus
from .templates import render_notification, safe_url

logger = get_logger(__name__)

SEVERITY_RANK = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
ACCOUNT_SECURITY_KINDS = {
    "password_reset",
    "password_changed",
    "email_verification",
    "email_changed",
    "suspicious_login",
    "account_locked",
    "role_changed",
    "admin_account_notice",
    "verification_code",
}
SOC_ALERT_KINDS = {"critical_alert", "high_alert"}
ENDPOINT_KINDS = {"endpoint_offline", "endpoint_recovered", "agent_health_degraded", "collector_failure"}
INCIDENT_KINDS = {"incident_assigned", "incident_reassigned", "incident_escalated", "incident_resolved"}
REPORT_KINDS = {"digest_daily", "digest_weekly", "digest_monthly"}
ACTIVE_OUTBOX_STATUSES = {
    NotificationStatus.PENDING.value,
    NotificationStatus.PROCESSING.value,
    NotificationStatus.RETRY.value,
    NotificationStatus.SENT.value,
}
_SAFE_PAYLOAD_KEYS = {
    "alert_id", "rule_id", "rule_name", "severity", "agent_id", "hostname",
    "status", "organization_id", "invitation_id", "report_type", "previous_status",
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _safe_payload(context: Optional[dict[str, Any]]) -> dict[str, Any]:
    safe: dict[str, Any] = {}
    for key, value in (context or {}).items():
        if key in _SAFE_PAYLOAD_KEYS and value is not None:
            safe[key] = value if isinstance(value, (int, float, bool)) else str(value)[:255]
    return safe


async def get_or_create_preference(
    db: AsyncSession, user_id: str, organization_id: str
) -> NotificationPreference:
    pref = await db.scalar(
        select(NotificationPreference).where(
            NotificationPreference.user_id == user_id,
            NotificationPreference.organization_id == organization_id,
        )
    )
    if pref is None:
        pref = NotificationPreference(user_id=user_id, organization_id=organization_id)
        db.add(pref)
        await db.flush()
    return pref


async def get_or_create_policy(db: AsyncSession, organization_id: str) -> NotificationPolicy:
    policy = await db.get(NotificationPolicy, organization_id)
    if policy is None:
        policy = NotificationPolicy(
            organization_id=organization_id,
            cooldown_seconds=get_config().notifications.default_cooldown_seconds,
            max_emails_per_hour=get_config().notifications.max_emails_per_org_per_hour,
        )
        try:
            async with db.begin_nested():
                db.add(policy)
                await db.flush()
        except IntegrityError:
            policy = await db.get(NotificationPolicy, organization_id)
            if policy is None:
                raise
    return policy


async def create_one_time_token(
    db: AsyncSession,
    *,
    purpose: str,
    email: str,
    expires_minutes: int,
    user_id: Optional[str] = None,
    meta: Optional[dict] = None,
) -> tuple[str, OneTimeToken]:
    raw = secrets.token_urlsafe(32)
    row = OneTimeToken(
        purpose=purpose,
        email=email.lower(),
        user_id=user_id,
        token_hash=_hash_token(raw),
        expires_at=_now() + timedelta(minutes=expires_minutes),
        meta=meta,
    )
    db.add(row)
    await db.flush()
    return raw, row


async def consume_one_time_token(
    db: AsyncSession,
    *,
    purpose: str,
    raw_token: str,
    email: Optional[str] = None,
    user_id: Optional[str] = None,
) -> Optional[OneTimeToken]:
    if not raw_token:
        return None
    row = await db.scalar(
        select(OneTimeToken).where(
            OneTimeToken.token_hash == _hash_token(raw_token),
            OneTimeToken.purpose == purpose,
            OneTimeToken.used_at.is_(None),
        )
    )
    if row is None or _as_utc(row.expires_at) <= _now():
        return None
    if email is not None and row.email.lower() != email.lower():
        return None
    if user_id is not None and row.user_id != user_id:
        return None
    # The conditional write, not the earlier read, decides the sole winner.
    now = _now()
    claimed = await db.execute(
        update(OneTimeToken)
        .where(
            OneTimeToken.id == row.id,
            OneTimeToken.used_at.is_(None),
            OneTimeToken.expires_at > now,
        )
        .values(used_at=now)
        .execution_options(synchronize_session=False)
    )
    if claimed.rowcount != 1:
        return None
    await db.refresh(row)
    return row


async def invalidate_purpose_tokens(
    db: AsyncSession, *, purpose: str, email: str, meta_match: Optional[dict] = None
) -> None:
    rows = (
        await db.execute(
            select(OneTimeToken).where(
                OneTimeToken.purpose == purpose,
                OneTimeToken.email == email.lower(),
                OneTimeToken.used_at.is_(None),
            )
        )
    ).scalars().all()
    for row in rows:
        if meta_match and any((row.meta or {}).get(k) != v for k, v in meta_match.items()):
            continue
        row.used_at = _now()
    await db.flush()


async def _existing_in_app(db: AsyncSession, dedup_key: Optional[str]) -> Optional[Notification]:
    if not dedup_key:
        return None
    return await db.scalar(select(Notification).where(Notification.dedup_key == dedup_key))


async def add_in_app_notification(
    db: AsyncSession,
    *,
    user_id: str,
    organization_id: Optional[str],
    kind: str,
    category: str,
    title: str,
    body: Optional[str] = None,
    severity: Optional[str] = None,
    action_url: Optional[str] = None,
    data: Optional[dict[str, Any]] = None,
    dedup_key: Optional[str] = None,
) -> Optional[Notification]:
    existing = await _existing_in_app(db, dedup_key)
    if existing is not None:
        return existing
    row = Notification(
        user_id=user_id,
        organization_id=organization_id,
        kind=kind,
        category=category,
        severity=severity,
        title=title[:255],
        body=body,
        action_url=action_url[:1024] if action_url else None,
        data=_safe_payload(data),
        dedup_key=dedup_key,
    )
    try:
        async with db.begin_nested():
            db.add(row)
            await db.flush()
        return row
    except IntegrityError:
        return await _existing_in_app(db, dedup_key)


async def _existing_outbox(db: AsyncSession, key: str) -> Optional[NotificationOutbox]:
    return await db.scalar(
        select(NotificationOutbox).where(NotificationOutbox.idempotency_key == key)
    )


async def create_outbox_email(
    db: AsyncSession,
    *,
    to_email: str,
    kind: str,
    category: str,
    context: dict[str, Any],
    idempotency_key: str,
    organization_id: Optional[str] = None,
    user_id: Optional[str] = None,
    severity: Optional[str] = None,
    action_path: Optional[str] = None,
    action_url: Optional[str] = None,
    respect_cooldown: bool = False,
    alert_gate: bool = False,
    policy_cooldown_seconds: Optional[int] = None,
    max_per_hour: Optional[int] = None,
) -> Optional[NotificationOutbox]:
    """Persist one outbox row in the caller's transaction.

    Suppressed rows are history, not delivered mail. Suppression reasons never
    contain the recipient address or template content.
    """
    config = get_config().notifications
    existing = await _existing_outbox(db, idempotency_key)
    if existing is not None:
        return existing

    ctx = dict(context or {})
    ctx.setdefault("action_url", action_url or "")
    rendered = render_notification(kind, ctx, config.frontend_url, action_path=action_path)
    now = _now()
    status = NotificationStatus.PENDING.value
    reason: Optional[str] = None

    if not config.enabled or not config.email_enabled or not config.email_provider_ready():
        status = NotificationStatus.SUPPRESSED.value
        reason = (
            "email_delivery_disabled"
            if not config.email_enabled
            else "email_provider_not_configured"
        )
    elif (alert_gate or kind in SOC_ALERT_KINDS) and not config.alert_email_delivery_enabled:
        status = NotificationStatus.SUPPRESSED.value
        reason = "soc_alert_email_disabled"

    if status == NotificationStatus.PENDING.value and respect_cooldown:
        cooldown = (
            config.default_cooldown_seconds
            if policy_cooldown_seconds is None
            else policy_cooldown_seconds
        )
        if cooldown > 0:
            recent = await db.scalar(
                select(NotificationOutbox.id).where(
                    NotificationOutbox.to_email == to_email.lower(),
                    NotificationOutbox.kind == kind,
                    NotificationOutbox.status.in_(list(ACTIVE_OUTBOX_STATUSES)),
                    NotificationOutbox.created_at >= now - timedelta(seconds=cooldown),
                ).limit(1)
            )
            if recent is not None:
                status = NotificationStatus.SUPPRESSED.value
                reason = "recipient_cooldown"
        if status == NotificationStatus.PENDING.value and organization_id:
            limit = max_per_hour or config.max_emails_per_org_per_hour
            count = await db.scalar(
                select(func.count(NotificationOutbox.id)).where(
                    NotificationOutbox.organization_id == organization_id,
                    NotificationOutbox.status.in_(list(ACTIVE_OUTBOX_STATUSES)),
                    NotificationOutbox.created_at >= now - timedelta(hours=1),
                )
            )
            if (count or 0) >= limit:
                status = NotificationStatus.SUPPRESSED.value
                reason = "alert_storm_protection"

    row = NotificationOutbox(
        organization_id=organization_id,
        user_id=user_id,
        to_email=to_email.lower(),
        kind=kind,
        category=category,
        severity=severity,
        subject=rendered.subject,
        html_body="" if reason and kind in {"verification_code", "password_reset", "invitation", "email_verification"} else rendered.html_body,
        text_body="" if reason and kind in {"verification_code", "password_reset", "invitation", "email_verification"} else rendered.text_body,
        idempotency_key=idempotency_key,
        payload=_safe_payload(ctx),
        status=status,
        attempts=0,
        max_attempts=config.max_attempts,
        next_attempt_at=now,
        last_error=reason,
        provider=config.provider if status == NotificationStatus.PENDING.value else None,
    )
    try:
        async with db.begin_nested():
            db.add(row)
            await db.flush()
        logger.info(
            "notification_outbox_enqueued",
            outbox_id=row.id,
            kind=kind,
            category=category,
            status=status,
            organization_id=organization_id,
        )
        return row
    except IntegrityError:
        return await _existing_outbox(db, idempotency_key)


async def queue_account_notification(
    db: AsyncSession,
    *,
    user: User,
    kind: str,
    context: dict[str, Any],
    idempotency_key: str,
    organization_id: Optional[str] = None,
    in_app_body: Optional[str] = None,
    action_path: Optional[str] = None,
    severity: Optional[str] = "high",
    dedup_in_app: bool = True,
) -> None:
    """Queue an account/security notification to one user (in-app + email)."""
    title = render_notification(
        kind, context, get_config().notifications.frontend_url, action_path=action_path
    ).title
    action_url = context.get("in_app_action_url") or (
        safe_url(get_config().notifications.frontend_url, action_path) if action_path else None
    )
    if dedup_in_app or True:
        await add_in_app_notification(
            db,
            user_id=user.id,
            organization_id=organization_id,
            kind=kind,
            category="security",
            title=title,
            body=in_app_body or context.get("message"),
            severity=severity,
            action_url=action_url,
            data=context,
            dedup_key=f"inapp|{idempotency_key}"[:128],
        )
    await create_outbox_email(
        db,
        to_email=user.email,
        kind=kind,
        category="security",
        context=context,
        idempotency_key=idempotency_key[:128],
        organization_id=organization_id,
        user_id=user.id,
        severity=severity,
        action_path=action_path,
        respect_cooldown=False,
    )


async def queue_email_to_address(
    db: AsyncSession,
    *,
    to_email: str,
    kind: str,
    category: str,
    context: dict[str, Any],
    idempotency_key: str,
    organization_id: Optional[str] = None,
    user_id: Optional[str] = None,
    action_path: Optional[str] = None,
    alert_gate: bool = False,
) -> Optional[NotificationOutbox]:
    return await create_outbox_email(
        db,
        to_email=to_email,
        kind=kind,
        category=category,
        context=context,
        idempotency_key=idempotency_key,
        organization_id=organization_id,
        user_id=user_id,
        action_path=action_path,
        alert_gate=alert_gate,
    )


async def _org_recipients(db: AsyncSession, organization_id: str):
    rows = await db.execute(
        select(User, OrganizationMembership.role, NotificationPreference)
        .join(OrganizationMembership, OrganizationMembership.user_id == User.id)
        .outerjoin(
            NotificationPreference,
            (NotificationPreference.user_id == User.id)
            & (NotificationPreference.organization_id == organization_id),
        )
        .where(
            OrganizationMembership.organization_id == organization_id,
            User.status == UserStatus.ACTIVE,
            User.deleted_at.is_(None),
        )
        .order_by(User.username)
    )
    return rows.all()


def _pref_allows(pref: Optional[NotificationPreference], category: str) -> bool:
    if pref is None:
        return True
    if not pref.in_app_enabled and category == "in_app":
        return False
    if category == "soc":
        return bool(pref.soc_enabled)
    if category == "organization":
        return bool(pref.organization_enabled)
    if category == "reports":
        return bool(pref.reports_enabled)
    return True


async def notify_org_security_event(
    db: AsyncSession,
    *,
    organization_id: str,
    kind: str,
    severity: str,
    context: dict[str, Any],
    idempotency_base: str,
    title: Optional[str] = None,
    body: Optional[str] = None,
    action_path: Optional[str] = None,
    alert_gate: bool = False,
    respect_cooldown: bool = True,
    use_min_severity: bool = True,
    exclude_user_ids: Optional[set[str]] = None,
) -> dict[str, int]:
    """Fan out one SOC/endpoint/membership event to affected org members."""
    config = get_config().notifications
    policy = await get_or_create_policy(db, organization_id)
    if kind.startswith("high_alert") or kind.startswith("incident"):
        pass
    lines = body or context.get("message")
    if title is None:
        title = render_notification(kind, context, config.frontend_url).title
    result = {"in_app": 0, "outbox": 0}
    for user, _role, pref in await _org_recipients(db, organization_id):
        if exclude_user_ids and user.id in exclude_user_ids:
            continue
        if not _pref_allows(pref, "in_app"):
            continue
        # In-app notification center.
        if kind in SOC_ALERT_KINDS:
            in_app_ok = pref is None or (pref.in_app_enabled and pref.soc_enabled)
        elif kind in ENDPOINT_KINDS:
            in_app_ok = pref is None or (pref.in_app_enabled and pref.soc_enabled)
        else:
            in_app_ok = pref is None or (pref.in_app_enabled and pref.soc_enabled)
        if in_app_ok:
            created = await add_in_app_notification(
                db,
                user_id=user.id,
                organization_id=organization_id,
                kind=kind,
                category="soc" if kind not in {"invitation_accepted"} else "organization",
                title=title,
                body=lines,
                severity=severity,
                action_url=safe_url(config.frontend_url, action_path) if action_path else None,
                data=context,
                dedup_key=f"inapp|{idempotency_base}|{user.id}"[:128],
            )
            if created is not None:
                result["in_app"] += 1

        # Policy gates (email is opt-in per organization and category).
        if not policy.email_enabled:
            continue
        if kind == "critical_alert" and not policy.critical_alerts:
            continue
        if kind == "high_alert" and not policy.high_alerts:
            continue
        if kind in ENDPOINT_KINDS and not policy.endpoint_events:
            continue
        if pref is not None:
            if not pref.email_enabled or not pref.soc_enabled:
                continue
            if use_min_severity and kind in SOC_ALERT_KINDS | INCIDENT_KINDS:
                if SEVERITY_RANK.get(severity, 0) < SEVERITY_RANK.get(pref.min_severity, 4):
                    continue
        await create_outbox_email(
            db,
            to_email=user.email,
            kind=kind,
            category="soc",
            context=context,
            idempotency_key=f"{idempotency_base}|{user.id}"[:128],
            organization_id=organization_id,
            user_id=user.id,
            severity=severity,
            action_path=action_path,
            respect_cooldown=respect_cooldown,
            alert_gate=alert_gate,
            policy_cooldown_seconds=policy.cooldown_seconds,
            max_per_hour=policy.max_emails_per_hour,
        )
        result["outbox"] += 1
    return result


async def notify_user_in_org(
    db: AsyncSession,
    *,
    organization_id: str,
    username_or_email: str,
    kind: str,
    severity: str,
    context: dict[str, Any],
    idempotency_base: str,
    action_path: Optional[str] = None,
    respect_cooldown: bool = False,
) -> None:
    """Notify one organization member (for example an assigned analyst)."""
    config = get_config().notifications
    row = (
        await db.execute(
            select(User, NotificationPreference)
            .join(OrganizationMembership, OrganizationMembership.user_id == User.id)
            .outerjoin(
                NotificationPreference,
                (NotificationPreference.user_id == User.id)
                & (NotificationPreference.organization_id == organization_id),
            )
            .where(
                OrganizationMembership.organization_id == organization_id,
                User.status == UserStatus.ACTIVE,
                (User.username == username_or_email) | (func.lower(User.email) == username_or_email.lower()),
            )
            .limit(1)
        )
    ).first()
    if row is None:
        return
    user, pref = row
    policy = await get_or_create_policy(db, organization_id)
    title = render_notification(kind, context, config.frontend_url).title
    if _pref_allows(pref, "in_app"):
        await add_in_app_notification(
            db,
            user_id=user.id,
            organization_id=organization_id,
            kind=kind,
            category="soc",
            title=title,
            body=context.get("message"),
            severity=severity,
            action_url=safe_url(config.frontend_url, action_path) if action_path else None,
            data=context,
            dedup_key=f"inapp|{idempotency_base}|{user.id}"[:128],
        )
    if not policy.email_enabled:
        return
    if pref is not None and (not pref.email_enabled or not pref.soc_enabled):
        return
    await create_outbox_email(
        db,
        to_email=user.email,
        kind=kind,
        category="soc",
        context=context,
        idempotency_key=f"{idempotency_base}|{user.id}"[:128],
        organization_id=organization_id,
        user_id=user.id,
        severity=severity,
        action_path=action_path,
        respect_cooldown=respect_cooldown,
        policy_cooldown_seconds=policy.cooldown_seconds,
        max_per_hour=policy.max_emails_per_hour,
    )


async def notify_org_admins(
    db: AsyncSession,
    *,
    organization_id: str,
    kind: str,
    context: dict[str, Any],
    idempotency_base: str,
    exclude_user_ids: Optional[set[str]] = None,
    action_path: Optional[str] = None,
) -> None:
    policy = await get_or_create_policy(db, organization_id)
    title = render_notification(kind, context, get_config().notifications.frontend_url).title
    rows = await db.execute(
        select(User, NotificationPreference)
        .join(OrganizationMembership, OrganizationMembership.user_id == User.id)
        .outerjoin(
            NotificationPreference,
            (NotificationPreference.user_id == User.id)
            & (NotificationPreference.organization_id == organization_id),
        )
        .where(
            OrganizationMembership.organization_id == organization_id,
            OrganizationMembership.role.in_([OrganizationRole.OWNER, OrganizationRole.ADMIN]),
            User.status == UserStatus.ACTIVE,
        )
    )
    for user, pref in rows.all():
        if exclude_user_ids and user.id in exclude_user_ids:
            continue
        if _pref_allows(pref, "in_app"):
            await add_in_app_notification(
                db,
                user_id=user.id,
                organization_id=organization_id,
                kind=kind,
                category="organization",
                title=title,
                body=context.get("message"),
                severity="medium",
                action_url=safe_url(get_config().notifications.frontend_url, action_path) if action_path else None,
                data=context,
                dedup_key=f"inapp|{idempotency_base}|{user.id}"[:128],
            )
        if not policy.email_enabled or not policy.membership_events:
            continue
        if pref is not None and (not pref.email_enabled or not pref.organization_enabled):
            continue
        await create_outbox_email(
            db,
            to_email=user.email,
            kind=kind,
            category="organization",
            context=context,
            idempotency_key=f"{idempotency_base}|{user.id}"[:128],
            organization_id=organization_id,
            user_id=user.id,
            severity="medium",
            action_path=action_path,
            respect_cooldown=False,
        )


# ---------------------------------------------------------------------------
# Event hooks used by existing auth, telemetry, liveness and alert routes
# ---------------------------------------------------------------------------


async def notify_new_alerts(
    db: AsyncSession,
    *,
    agent: Agent,
    alerts: list[Alert],
    hostname: Optional[str] = None,
) -> None:
    """Queue in-app/eligible email notifications for new high/critical alerts."""
    if not get_config().notifications.enabled:
        return
    count = 0
    for alert in alerts:
        severity = str(getattr(alert.severity, "value", alert.severity) or "").lower()
        if severity not in {"critical", "high"}:
            continue
        if str(getattr(alert.status, "value", alert.status)) == "suppressed":
            continue
        count += 1
        if count > 25:
            logger.warning("notification_alert_batch_capped", organization_id=agent.organization_id)
            break
        kind = "critical_alert" if severity == "critical" else "high_alert"
        context = {
            "rule_name": alert.rule_name or alert.rule_id or "Detection rule",
            "message": alert.summary or alert.description or "A security alert was created.",
            "severity": severity,
            "hostname": hostname or getattr(agent, "hostname", None) or "Endpoint",
            "occurred_at": _now().isoformat(timespec="seconds"),
            "alert_id": alert.id,
            "rule_id": alert.rule_id,
        }
        try:
            async with db.begin_nested():
                await notify_org_security_event(
                    db,
                    organization_id=agent.organization_id,
                    kind=kind,
                    severity=severity,
                    context=context,
                    idempotency_base=f"alert|{alert.id}|{severity}",
                    action_path=f"/alert/{alert.id}",
                    alert_gate=True,
                    respect_cooldown=True,
                    use_min_severity=True,
                )
        except Exception as exc:  # Notification faults must not lose telemetry.
            logger.warning("alert_notification_failed", alert_id=alert.id, error_type=type(exc).__name__)


async def notify_endpoint_event(
    db: AsyncSession,
    *,
    agent: Agent,
    kind: str,
    severity: str,
    message: str,
    event_key: str,
) -> None:
    if not get_config().notifications.enabled:
        return
    context = {
        "hostname": agent.hostname,
        "message": message,
        "severity": severity,
        "occurred_at": _now().isoformat(timespec="seconds"),
        "agent_id": agent.id,
        "status": agent.status,
    }
    try:
        async with db.begin_nested():
            await notify_org_security_event(
                db,
                organization_id=agent.organization_id,
                kind=kind,
                severity=severity,
                context=context,
                idempotency_base=f"endpoint|{agent.id}|{kind}|{event_key}",
                action_path=f"/endpoints/{agent.id}",
                alert_gate=False,
                respect_cooldown=True,
                use_min_severity=False,
            )
    except Exception as exc:
        logger.warning("endpoint_notification_failed", agent_id=agent.id, kind=kind, error_type=type(exc).__name__)


async def resolve_user_org_id(db: AsyncSession, user_id: str) -> Optional[str]:
    return await db.scalar(
        select(OrganizationMembership.organization_id)
        .where(OrganizationMembership.user_id == user_id)
        .order_by(OrganizationMembership.organization_id)
        .limit(1)
    )


def invitation_expired(invitation: OrganizationInvitation, now: Optional[datetime] = None) -> bool:
    return _as_utc(invitation.expires_at) <= (now or _now())


def refresh_invitation_status(invitation: OrganizationInvitation) -> bool:
    """Mark pending invitations past expiry as expired; return True if changed."""
    if invitation.status == InvitationStatus.PENDING.value and invitation_expired(invitation):
        invitation.status = InvitationStatus.EXPIRED.value
        return True
    return False


async def organization_name(db: AsyncSession, organization_id: str) -> str:
    name = await db.scalar(select(Organization.name).where(Organization.id == organization_id))
    return name or "Organization"
