"""Bounded allowlisted historical cleanup. Unknown tables have no deletion path."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

import os
import time
from pathlib import Path
from contextlib import asynccontextmanager
from sqlalchemy import delete, func, select, text
from sqlalchemy.orm import aliased
from .models import (
    ApiKey,
    EnrollmentToken,
    Notification,
    NotificationOutbox,
    OneTimeToken,
    OrganizationInvitation,
)
from .models.user import EmailChallenge
from .storage import controller, measure
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from .config import RetentionConfig, get_config
from .logging import get_logger
from .models.alert import Alert, Evidence
from .models.audit import AuditLog
from .models.telemetry import (
    EventLogEntry,
    ProcessTelemetry,
    ServiceTelemetry,
    StartupInventory,
)

logger = get_logger(__name__)


@dataclass(frozen=True)
class TablePurgeResult:
    """Outcome of one table's cleanup."""

    table: str
    older_than_days: int
    cutoff: Optional[str]
    deleted: int
    matched: int
    batches: int
    truncated: bool = False
    skipped_reason: Optional[str] = None


@dataclass
class RetentionReport:
    """Outcome of one cleanup run across every managed table."""

    started_at: datetime
    finished_at: Optional[datetime] = None
    dry_run: bool = False
    batch_size: int = 0
    results: list[TablePurgeResult] = field(default_factory=list)

    @property
    def total_deleted(self) -> int:
        return sum(item.deleted for item in self.results)

    def as_dict(self) -> dict:
        return {
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "dry_run": self.dry_run,
            "batch_size": self.batch_size,
            "total_deleted": self.total_deleted,
            "tables": [
                {
                    "table": item.table,
                    "older_than_days": item.older_than_days,
                    "cutoff": item.cutoff,
                    "deleted": item.deleted,
                    "matched": item.matched,
                    "batches": item.batches,
                    "truncated": item.truncated,
                    "skipped_reason": item.skipped_reason,
                }
                for item in self.results
            ],
        }


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _plans(p, now):
    def cutoff(days):
        return now - timedelta(days=days)

    for model, days in (
        (ProcessTelemetry, p.process_telemetry_days),
        (ServiceTelemetry, p.service_telemetry_days),
        (StartupInventory, p.startup_inventory_days),
        (EventLogEntry, p.eventlog_days),
    ):
        old = (model.collected_at < cutoff(days)) | (model.received_at < cutoff(days))
        if model is EventLogEntry:
            old |= model.event_timestamp < cutoff(days)
        if model in (ProcessTelemetry, ServiceTelemetry):
            other = aliased(model)
            newer = (
                select(other.id)
                .where(
                    other.agent_id == model.agent_id,
                    other.snapshot_complete.is_(True),
                    other.collected_at > model.collected_at,
                )
                .exists()
            )
            old &= model.snapshot_complete.is_not(True) | newer
        yield model, days, old
    # Delete parents and children together, with a lock on the parent before reading child IDs.
    old_alert = (Alert.created_at < cutoff(p.alerts_days)) & (
        (Alert.last_seen.is_(None)) | (Alert.last_seen < cutoff(p.alerts_days))
    )
    old_alert &= Alert.evidence_pinned.is_(False) & Alert.status.in_(
        ["new", "true_positive", "false_positive", "benign", "resolved", "suppressed"]
    )
    young = select(Evidence.id).where(Evidence.alert_id == Alert.id)
    if p.evidence_days:
        young = young.where(Evidence.collected_at >= cutoff(p.evidence_days))
    yield Alert, p.alerts_days, old_alert & ~young.exists()
    yield (
        AuditLog,
        p.audit_logs_days if p.audit_deletion_approved else 0,
        AuditLog.timestamp < cutoff(p.audit_logs_days),
    )
    if p.workflow_cleanup:
        days = p.notifications_days
        yield Notification, days, Notification.created_at < cutoff(days)
        yield (
            NotificationOutbox,
            days,
            (
                NotificationOutbox.status.in_(["sent", "failed", "suppressed"])
                & (NotificationOutbox.updated_at < cutoff(days))
                & (
                    NotificationOutbox.sent_at.is_(None)
                    | (NotificationOutbox.sent_at < cutoff(days))
                )
                & (
                    NotificationOutbox.delivered_at.is_(None)
                    | (NotificationOutbox.delivered_at < cutoff(days))
                )
            ),
        )
        # Require actual expiry, even if revoked, and an additional replay/abuse grace period.
        for model in (OneTimeToken, OrganizationInvitation, EnrollmentToken, ApiKey):
            yield model, 3, model.expires_at < cutoff(3)
        yield EmailChallenge, 3, EmailChallenge.expires < int(cutoff(3).timestamp())


@asynccontextmanager
async def _lease(factory):
    async with factory() as probe:
        engine = probe.bind
        url = probe.get_bind().url
    if url.get_backend_name() == "postgresql":
        async with engine.connect() as conn:
            acquired = await conn.scalar(text("SELECT pg_try_advisory_lock(63004001)"))
            await conn.commit()
            try:
                yield acquired
            finally:
                if acquired:
                    try:
                        await conn.execute(text("SELECT pg_advisory_unlock(63004001)"))
                    except BaseException:
                        await conn.invalidate()
                        raise
        return
    if url.get_backend_name() != "sqlite":
        raise RuntimeError("Unsupported retention dialect")
    if url.database in (None, ":memory:"):
        if id(engine) in _busy:
            yield False
            return
        _busy.add(id(engine))
        try:
            yield True
        finally:
            _busy.discard(id(engine))
        return
    with open(str(Path(url.database).resolve()) + ".retention.lock", "a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt

                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        yield True


_busy = set()


async def _batch(session, model, predicate, limit, dry):
    pk = next(iter(model.__table__.primary_key))
    postgres = session.get_bind().dialect.name == "postgresql"
    if postgres:
        await session.execute(text("SET LOCAL statement_timeout='5000ms'"))
        await session.execute(text("SET LOCAL lock_timeout='1000ms'"))
    elif not dry:
        await session.execute(text("BEGIN IMMEDIATE"))
    query = select(pk).where(predicate).limit(limit)
    if postgres and not dry:
        query = query.with_for_update(skip_locked=True)
    ids = (await session.scalars(query)).all()
    evidence = 0
    if ids and model is Alert:
        where = Evidence.alert_id.in_(ids)
        if dry:
            evidence = await session.scalar(select(func.count()).select_from(Evidence).where(where))
        else:
            evidence = (await session.execute(delete(Evidence).where(where))).rowcount
    count = len(ids)
    if ids and not dry:
        result = await session.execute(
            delete(model).where(pk.in_(ids), predicate).execution_options(synchronize_session=False)
        )
        if result.rowcount != count:
            raise RuntimeError("Eligibility changed")
        await session.commit()
    else:
        await session.rollback()
    return count, evidence


async def run_retention_cleanup(
    session_factory=None, *, policy=None, dry_run=None, batch_size=None
):
    if session_factory is None:
        from .database import get_session_factory

        session_factory = get_session_factory()
    p = policy or get_config().retention
    dry = p.dry_run if dry_run is None else dry_run
    size = p.batch_size if batch_size is None else batch_size
    if not 1 <= size <= 10000:
        raise ValueError("Invalid batch size")
    now = _utcnow()
    report = RetentionReport(started_at=now, dry_run=dry, batch_size=size)
    deadline = time.monotonic() + p.time_limit_seconds
    async with _lease(session_factory) as acquired:
        if not acquired:
            report.results.append(
                TablePurgeResult("worker", 0, None, 0, 0, 0, skipped_reason="busy")
            )
            report.finished_at = _utcnow()
            return report
        async with session_factory() as session:
            for model, days, predicate in _plans(p, now):
                count = related = batches = 0
                reason = None if days else "retention-disabled"
                truncated = False
                while days:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or batches >= p.max_batches_per_run:
                        truncated = True
                        break
                    limit = min(size * p.max_batches_per_run, 10000) if dry else size
                    try:
                        n, e = await asyncio.wait_for(
                            _batch(session, model, predicate, limit, dry), remaining
                        )
                    except Exception as exc:
                        await session.rollback()
                        reason = "error:" + type(exc).__name__
                        logger.error(
                            "retention_batch_failed", table=model.__tablename__, reason=reason
                        )
                        break
                    count += n
                    related += e
                    batches += int(n > 0 and not dry)
                    if dry or n < limit:
                        truncated = n == limit
                        break

                def record(name, age, rows, batches=batches, truncated=truncated, reason=reason):
                    report.results.append(
                        TablePurgeResult(
                            name,
                            age,
                            (now - timedelta(days=age)).isoformat() if age else None,
                            0 if dry else rows,
                            rows,
                            batches,
                            truncated,
                            reason,
                        )
                    )

                record(model.__tablename__, days, count)
                if model is Alert:
                    record("evidence", p.evidence_days, related)
    report.finished_at = _utcnow()
    controller.report = report.as_dict()
    if any((item.skipped_reason or "").startswith("error:") for item in report.results):
        controller.failure = report.finished_at.isoformat()
    else:
        controller.success = report.finished_at.isoformat()
    logger.info(
        "retention_summary",
        deleted=report.total_deleted,
        dry_run=dry,
        tables={r.table: r.matched for r in report.results},
    )
    return report


class RetentionScheduler:
    """Runs :func:`run_retention_cleanup` periodically from the app lifespan."""

    def __init__(
        self,
        policy: Optional[RetentionConfig] = None,
        session_factory: Optional[async_sessionmaker[AsyncSession]] = None,
    ) -> None:
        self._policy = policy or get_config().retention
        self._session_factory = session_factory
        self._task: Optional[asyncio.Task] = None
        self._stopping = asyncio.Event()

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    async def start(self) -> None:
        if self.running:
            return
        self._stopping.clear()
        self._task = asyncio.create_task(self._loop(), name="sentinelwatch-retention")
        effective_interval = self._policy.effective_interval_seconds(0)
        logger.info(
            "retention_scheduler_started",
            interval_seconds=effective_interval,
            interval_hours=effective_interval / 3600,
            configured_interval_hours=self._policy.interval_hours,
            dry_run=self._policy.dry_run,
        )

    async def stop(self) -> None:
        self._stopping.set()
        task = self._task
        self._task = None
        if task is None:
            return
        task.cancel()
        try:
            await task
        except (asyncio.CancelledError, Exception):  # shutdown must not raise
            pass
        logger.info("retention_scheduler_stopped")

    async def _loop(self) -> None:
        from .database import get_session_factory

        p = self._policy
        due = 0.0
        while not self._stopping.is_set():
            try:
                factory = self._session_factory or get_session_factory()
                if p.budget_gb or p.reserve_gb:
                    try:
                        controller.observe(p, await asyncio.wait_for(measure(factory, p), 8))
                    except Exception as exc:
                        controller.level = max(controller.level, 2)
                        logger.warning("storage_metrics_unavailable", reason=type(exc).__name__)
                level = controller.current(p)
                interval = p.effective_interval_seconds(level)
                if p.enabled and time.monotonic() >= due:
                    result = await run_retention_cleanup(factory, policy=p)
                    due = time.monotonic() + (
                        15 if any(r.truncated for r in result.results) else interval
                    )
                due = min(due, time.monotonic() + interval)
            except Exception as exc:
                controller.failure = _utcnow().isoformat()
                logger.error("retention_run_failed", reason=type(exc).__name__)
            delay = 15 if controller.level else 60
            if p.enabled:
                delay = max(5, min(delay, due - time.monotonic()))
            try:
                await asyncio.wait_for(self._stopping.wait(), timeout=delay)
            except asyncio.TimeoutError:
                continue
