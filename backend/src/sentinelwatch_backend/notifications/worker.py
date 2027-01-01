"""Durable outbox delivery worker and scheduled report generation."""

from __future__ import annotations

import argparse
import asyncio
import random
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import BackendConfig, get_config
from ..logging import get_logger
from ..models import (
    Agent,
    Alert,
    NotificationOutbox,
    NotificationPolicy,
    NotificationPreference,
    NotificationStatus,
    OrganizationMembership,
    User,
)
from ..models.user import UserStatus
from .providers import DeliveryResult, EmailMessage, build_provider
from .service import SOC_ALERT_KINDS, create_outbox_email, add_in_app_notification
from .templates import render_notification, safe_url

logger = get_logger(__name__)

STALE_PROCESSING_SECONDS = 900
_SENSITIVE_BODY_KINDS = {"verification_code", "password_reset", "invitation", "email_verification"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _naive_if_needed(db: AsyncSession, value: datetime) -> datetime:
    try:
        dialect = db.get_bind().dialect.name
    except Exception:
        dialect = "sqlite"
    if dialect == "sqlite" and value.tzinfo is not None:
        return value.replace(tzinfo=None)
    return value


async def requeue_stale_processing(db: AsyncSession, now: Optional[datetime] = None) -> int:
    now = now or _now()
    cutoff = now - timedelta(seconds=STALE_PROCESSING_SECONDS)
    result = await db.execute(
        update(NotificationOutbox)
        .where(
            NotificationOutbox.status == NotificationStatus.PROCESSING.value,
            NotificationOutbox.updated_at < _naive_if_needed(db, cutoff),
        )
        .values(
            status=NotificationStatus.RETRY.value,
            next_attempt_at=_naive_if_needed(db, now),
            last_error="worker_interrupted",
        )
    )
    await db.commit()
    return int(result.rowcount or 0)


async def process_outbox_once(
    db: AsyncSession,
    provider,
    config: BackendConfig,
    *,
    now: Optional[datetime] = None,
    limit: int = 50,
) -> dict[str, int]:
    """Claim, send and record a bounded batch of due outbox rows.

    Rows are claimed in their own commit before the network call, so a slow
    provider does not hold a database transaction open. A crash after the
    provider accepts but before the status update gives at-least-once delivery;
    the idempotency key and provider headers let operators reconcile retries.
    """
    now = now or _now()
    summary = {"sent": 0, "retry": 0, "failed": 0, "skipped": 0}
    if provider is None:
        return summary
    rows = (
        await db.execute(
            select(NotificationOutbox)
            .where(
                NotificationOutbox.status.in_(
                    [NotificationStatus.PENDING.value, NotificationStatus.RETRY.value]
                ),
                NotificationOutbox.next_attempt_at <= _naive_if_needed(db, now),
            )
            .order_by(NotificationOutbox.created_at)
            .limit(limit)
        )
    ).scalars().all()
    for row in rows:
        if row.attempts >= row.max_attempts:
            result = await db.execute(
                update(NotificationOutbox)
                .where(
                    NotificationOutbox.id == row.id,
                    NotificationOutbox.status.in_(
                        [NotificationStatus.PENDING.value, NotificationStatus.RETRY.value]
                    ),
                )
                .values(
                    status=NotificationStatus.FAILED.value,
                    last_error=row.last_error or "max_attempts_exhausted",
                    html_body="", text_body="",
                    updated_at=_now(),
                )
                .execution_options(synchronize_session=False)
            )
            await db.commit()
            if result.rowcount:
                summary["failed"] += 1
            continue
        # Atomic claim: only one worker can move a row from pending/retry to
        # processing. A second worker that selected the same candidate gets no
        # returned id and must not send the message.
        claimed_id = await db.scalar(
            update(NotificationOutbox)
            .where(
                NotificationOutbox.id == row.id,
                NotificationOutbox.status.in_(
                    [NotificationStatus.PENDING.value, NotificationStatus.RETRY.value]
                ),
                NotificationOutbox.next_attempt_at <= _naive_if_needed(db, now),
                NotificationOutbox.attempts < NotificationOutbox.max_attempts,
            )
            .values(
                status=NotificationStatus.PROCESSING.value,
                attempts=NotificationOutbox.attempts + 1,
                provider=getattr(provider, "name", config.notifications.provider),
                updated_at=_now(),
            )
            .returning(NotificationOutbox.id)
            .execution_options(synchronize_session=False)
        )
        await db.commit()
        if claimed_id is None:
            summary["skipped"] += 1
            continue
        await db.refresh(row)

        # A pending or retried alert may predate the delivery kill switch.
        if row.kind in SOC_ALERT_KINDS and not config.notifications.alert_email_delivery_enabled:
            row.status = NotificationStatus.SUPPRESSED.value
            row.last_error = "alert_delivery_disabled"
            row.updated_at = _now()
            await db.commit()
            summary["skipped"] += 1
            continue

        message = EmailMessage(
            to_email=row.to_email,
            subject=row.subject,
            html_body=row.html_body,
            text_body=row.text_body,
            idempotency_key=row.idempotency_key,
        )
        try:
            result = await provider.send(message)
        except Exception as exc:  # Provider bug: classify as retryable transport fault.
            logger.warning(
                "notification_delivery_exception",
                outbox_id=row.id,
                kind=row.kind,
                error_type=type(exc).__name__,
            )
            result = DeliveryResult(success=False, retryable=True, error="provider_exception")

        if result.success:
            row.status = NotificationStatus.SENT.value
            row.sent_at = _now()
            row.delivery_status = "accepted"
            row.provider_message_id = result.provider_message_id
            row.last_error = None
            if row.kind in _SENSITIVE_BODY_KINDS:
                # A delivered one-time code must not remain readable in delivery history.
                row.html_body = ""
                row.text_body = ""
            summary["sent"] += 1
            logger.info(
                "notification_delivered",
                outbox_id=row.id,
                kind=row.kind,
                provider=row.provider,
                attempts=row.attempts,
            )
        elif result.retryable and row.attempts < row.max_attempts:
            delay = min(
                config.notifications.max_backoff_seconds,
                config.notifications.base_backoff_seconds * (2 ** max(0, row.attempts - 1)),
            )
            delay = max(1, int(delay * random.uniform(0.9, 1.1)))
            row.status = NotificationStatus.RETRY.value
            row.next_attempt_at = _now() + timedelta(seconds=delay)
            row.last_error = (result.error or "retryable_error")[:500]
            summary["retry"] += 1
            logger.warning(
                "notification_retry_scheduled",
                outbox_id=row.id,
                kind=row.kind,
                attempts=row.attempts,
                retry_in_seconds=delay,
                error=row.last_error,
            )
        else:
            row.status = NotificationStatus.FAILED.value
            row.last_error = (result.error or "permanent_error")[:500]
            if row.kind in _SENSITIVE_BODY_KINDS:
                row.html_body = ""
                row.text_body = ""
            summary["failed"] += 1
            logger.warning(
                "notification_failed",
                outbox_id=row.id,
                kind=row.kind,
                attempts=row.attempts,
                error=row.last_error,
            )
        row.updated_at = _now()
        await db.commit()
    return summary


async def _org_digest_content(
    db: AsyncSession, organization_id: str, since: datetime, report_type: str
) -> dict:
    alert_rows = (
        await db.execute(
            select(Alert.severity, func.count(Alert.id))
            .join(Agent, Alert.agent_id == Agent.id)
            .where(
                Agent.organization_id == organization_id,
                Agent.deleted_at.is_(None),
                Alert.created_at >= _naive_if_needed(db, since),
                Alert.status != "suppressed",
            )
            .group_by(Alert.severity)
        )
    ).all()
    by_severity = {str(sev): int(count) for sev, count in alert_rows}
    open_alerts = (
        await db.scalar(
            select(func.count(Alert.id))
            .join(Agent, Alert.agent_id == Agent.id)
            .where(
                Agent.organization_id == organization_id,
                Alert.status.in_(["new", "investigating"]),
            )
        )
        or 0
    )
    resolved = (
        await db.scalar(
            select(func.count(Alert.id))
            .join(Agent, Alert.agent_id == Agent.id)
            .where(
                Agent.organization_id == organization_id,
                Alert.status == "resolved",
                Alert.resolved_at >= _naive_if_needed(db, since),
            )
        )
        or 0
    )
    agent_rows = (
        await db.execute(
            select(Agent.status, func.count(Agent.id))
            .where(Agent.organization_id == organization_id, Agent.deleted_at.is_(None))
            .group_by(Agent.status)
        )
    ).all()
    endpoints = {str(status): int(count) for status, count in agent_rows}
    total_alerts = sum(by_severity.values())
    lines = [
        f"Reporting period: {report_type}",
        f"Alerts created: {total_alerts} "
        f"(critical {by_severity.get('critical', 0)}, high {by_severity.get('high', 0)}, "
        f"medium {by_severity.get('medium', 0)}, low {by_severity.get('low', 0)})",
        f"Currently open alerts: {open_alerts}",
        f"Resolved in period: {resolved}",
        "Endpoint health: " + ", ".join(f"{k} {v}" for k, v in sorted(endpoints.items()) or [("none", 0)]),
    ]
    return {
        "message": "\n".join(lines),
        "severity": "info",
        "report_type": report_type,
        "total_alerts": total_alerts,
        "open_alerts": open_alerts,
        "resolved": resolved,
        "endpoints": endpoints,
    }


def _digest_kind(report_type: str) -> str:
    return {"weekly": "digest_weekly", "monthly": "digest_monthly"}.get(report_type, "digest_daily")


async def generate_due_digests(
    db: AsyncSession, config: BackendConfig, *, now: Optional[datetime] = None, force: bool = False
) -> int:
    """Generate scheduled daily/weekly/monthly reports for due organizations."""
    now = now or _now()
    if not config.notifications.enabled or not config.notifications.digest_enabled:
        return 0
    policies = (await db.execute(select(NotificationPolicy))).scalars().all()
    created = 0
    for policy in policies:
        frequency = (policy.digest_frequency or "off").lower()
        if frequency not in {"daily", "weekly", "monthly"}:
            continue
        if not policy.email_enabled:
            continue
        if not force:
            if now.hour < policy.digest_hour_utc:
                continue
            last = policy.last_digest_at
            if last is not None and last.tzinfo is None:
                last = last.replace(tzinfo=timezone.utc)
            minimum_age = {"daily": timedelta(hours=20), "weekly": timedelta(days=6), "monthly": timedelta(days=27)}[frequency]
            if last is not None and now - last < minimum_age:
                continue
        kind = _digest_kind(frequency)
        lookback = {"daily": timedelta(hours=24), "weekly": timedelta(days=7), "monthly": timedelta(days=30)}[frequency]
        content = await _org_digest_content(db, policy.organization_id, now - lookback, frequency)
        from ..models import Organization
        org_name = await db.scalar(select(Organization.name).where(Organization.id == policy.organization_id)) or "Organization"
        content["organization_name"] = org_name
        content["occurred_at"] = now.isoformat(timespec="seconds")
        period_key = now.strftime("%Y-%m-%d") if frequency == "daily" else now.strftime("%G-W%V") if frequency == "weekly" else now.strftime("%Y-%m")
        rows = (
            await db.execute(
                select(User, NotificationPreference)
                .join(OrganizationMembership, OrganizationMembership.user_id == User.id)
                .join(
                    NotificationPreference,
                    (NotificationPreference.user_id == User.id)
                    & (NotificationPreference.organization_id == policy.organization_id),
                )
                .where(
                    OrganizationMembership.organization_id == policy.organization_id,
                    User.status == UserStatus.ACTIVE,
                )
            )
        ).all()
        for user, pref in rows:
            if not pref.email_enabled or not pref.reports_enabled:
                continue
            await create_outbox_email(
                db,
                to_email=user.email,
                kind=kind,
                category="reports",
                context=content,
                idempotency_key=f"report|{policy.organization_id}|{frequency}|{period_key}|{user.id}"[:128],
                organization_id=policy.organization_id,
                user_id=user.id,
                severity="info",
                action_path="/reports",
                respect_cooldown=False,
            )
            await add_in_app_notification(
                db,
                user_id=user.id,
                organization_id=policy.organization_id,
                kind=kind,
                category="reports",
                title=render_notification(kind, content, config.notifications.frontend_url).title,
                body=content["message"],
                severity="info",
                action_url=safe_url(config.notifications.frontend_url, "/reports"),
                data=content,
                dedup_key=f"inapp|report|{policy.organization_id}|{frequency}|{period_key}|{user.id}"[:128],
            )
            created += 1
        policy.last_digest_at = now
    await db.commit()
    return created


async def generate_report_now(
    db: AsyncSession,
    config: BackendConfig,
    organization_id: str,
    report_type: str,
    *,
    now: Optional[datetime] = None,
) -> int:
    """Generate one report immediately for an organization (admin action)."""
    from ..models import Organization

    now = now or _now()
    if report_type not in {"daily", "weekly", "monthly"}:
        report_type = "daily"
    lookback = {"daily": timedelta(hours=24), "weekly": timedelta(days=7), "monthly": timedelta(days=30)}[report_type]
    content = await _org_digest_content(db, organization_id, now - lookback, report_type)
    org_name = await db.scalar(select(Organization.name).where(Organization.id == organization_id)) or "Organization"
    content["organization_name"] = org_name
    content["occurred_at"] = now.isoformat(timespec="seconds")
    kind = _digest_kind(report_type)
    period_key = now.strftime("%Y-%m-%d") if report_type == "daily" else now.strftime("%G-W%V") if report_type == "weekly" else now.strftime("%Y-%m")
    rows = (
        await db.execute(
            select(User, NotificationPreference)
            .join(OrganizationMembership, OrganizationMembership.user_id == User.id)
            .join(
                NotificationPreference,
                (NotificationPreference.user_id == User.id)
                & (NotificationPreference.organization_id == organization_id),
            )
            .where(
                OrganizationMembership.organization_id == organization_id,
                User.status == UserStatus.ACTIVE,
            )
        )
    ).all()
    created = 0
    for user, pref in rows:
        if not pref.email_enabled or not pref.reports_enabled:
            continue
        await create_outbox_email(
            db,
            to_email=user.email,
            kind=kind,
            category="reports",
            context=content,
            idempotency_key=f"report|{organization_id}|{report_type}|{period_key}|{user.id}"[:128],
            organization_id=organization_id,
            user_id=user.id,
            severity="info",
            action_path="/reports",
            respect_cooldown=False,
        )
        created += 1
    await db.commit()
    return created


async def process_due_reports(db: AsyncSession, config: BackendConfig, *, now: Optional[datetime] = None, force: bool = False) -> dict[str, int]:
    """Generate due digests and, when email is enabled, deliver pending rows."""
    if not config.notifications.email_enabled:
        return {"digests": 0, "sent": 0, "retry": 0, "failed": 0, "skipped": 0}
    digests = await generate_due_digests(db, config, now=now, force=force)
    summary = await process_outbox_once(db, build_provider(config.notifications), config, now=now)
    summary["digests"] = digests
    return summary


async def notification_worker_loop(config: BackendConfig) -> None:
    """In-process delivery loop used by the FastAPI lifespan."""
    from ..database import get_background_session
    from ..db_init import get_startup_state

    provider = build_provider(config.notifications)
    if provider is None:
        logger.info("notification_worker_disabled_no_provider")
    while True:
        try:
            await asyncio.sleep(config.notifications.worker_interval_seconds)
            if not config.notifications.enabled:
                continue
            if not config.notifications.email_enabled:
                continue
            ready = bool(get_startup_state().get("ready", True))
            if not ready:
                continue
            session = await get_background_session()
            try:
                await requeue_stale_processing(session)
                if config.notifications.digest_enabled:
                    await generate_due_digests(session, config)
                if provider is not None:
                    summary = await process_outbox_once(session, provider, config)
                    if any(summary.values()):
                        logger.info(
                            "notification_worker_cycle",
                            sent=summary["sent"],
                            retry=summary["retry"],
                            failed=summary["failed"],
                        )
            finally:
                await session.close()
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.warning("notification_worker_cycle_failed", error_type=type(exc).__name__)


async def _standalone_once() -> int:
    from ..database import close_database, get_engine, get_background_session

    config = get_config()
    get_engine()
    provider = build_provider(config.notifications)
    session = await get_background_session()
    try:
        await requeue_stale_processing(session)
        if config.notifications.digest_enabled:
            await generate_due_digests(session, config)
        summary = await process_outbox_once(session, provider, config)
        print(summary)
        return 0
    finally:
        await session.close()
        await close_database()


async def _standalone_loop() -> None:
    config = get_config()
    from ..database import close_database, get_engine

    get_engine()
    try:
        await notification_worker_loop(config)
    finally:
        await close_database()


def main() -> int:
    parser = argparse.ArgumentParser(description="SentinelWatch notification outbox worker")
    parser.add_argument("--once", action="store_true", help="Process one batch and exit")
    args = parser.parse_args()
    try:
        asyncio.run(_standalone_once() if args.once else _standalone_loop())
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
