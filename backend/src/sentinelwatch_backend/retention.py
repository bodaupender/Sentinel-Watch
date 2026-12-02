"""Configurable data-retention enforcement (SW-015).

The retention policy has always been configurable (``RetentionConfig``) but no
job ever applied it, so telemetry, alerts, evidence and audit rows grew without
bound. This module implements the policy:

* each data type is deleted only past its configured age, in small committed
  batches so a purge never holds a long write lock or a huge transaction;
* evidence is preserved for as long as either its own retention window or its
  parent alert's window still covers it, and an alert is never deleted while it
  still has evidence inside the evidence window;
* a retention value of ``0`` disables purging for that type instead of meaning
  "delete everything";
* ``dry_run`` reports what would be deleted without writing.

The job is scheduled from the application lifespan when
``retention.enabled`` is true and can also be run from the CLI
(``db-retention``). Deletion is per table, never a blanket truncate.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import delete, func, select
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


def _cutoff(days: int) -> datetime:
    return _utcnow() - timedelta(days=days)


async def _purge_table(
    session: AsyncSession,
    model,
    predicate,
    *,
    table: str,
    days: int,
    batch_size: int,
    max_batches: int,
    dry_run: bool,
) -> TablePurgeResult:
    """Delete rows matching *predicate* in batches, committing each batch."""
    cutoff_iso = None
    if days <= 0:
        return TablePurgeResult(
            table=table,
            older_than_days=days,
            cutoff=None,
            deleted=0,
            matched=0,
            batches=0,
            skipped_reason="retention-disabled",
        )

    id_column = model.__table__.c.id
    if dry_run:
        matched = (
            await session.execute(select(func.count()).select_from(model).where(predicate))
        ).scalar_one()
        return TablePurgeResult(
            table=table,
            older_than_days=days,
            cutoff=cutoff_iso,
            deleted=0,
            matched=int(matched),
            batches=0,
        )

    deleted_total = 0
    batches = 0
    truncated = False

    while True:
        if batches >= max_batches:
            truncated = True
            logger.warning("retention_batch_limit_reached", table=table, max_batches=max_batches)
            break

        ids = (
            await session.execute(select(id_column).where(predicate).limit(batch_size))
        ).scalars().all()
        if not ids:
            break

        result = await session.execute(delete(model).where(id_column.in_(ids)))
        await session.commit()
        deleted_total += int(result.rowcount or 0)
        batches += 1

        if len(ids) < batch_size:
            break

    return TablePurgeResult(
        table=table,
        older_than_days=days,
        cutoff=cutoff_iso,
        deleted=deleted_total,
        matched=deleted_total,
        batches=batches,
        truncated=truncated,
    )


async def run_retention_cleanup(
    session_factory: Optional[async_sessionmaker[AsyncSession]] = None,
    *,
    policy: Optional[RetentionConfig] = None,
    dry_run: Optional[bool] = None,
    batch_size: Optional[int] = None,
) -> RetentionReport:
    """Apply the configured retention policy.

    Deletion order is telemetry, then evidence, then alerts, then audit logs.
    Each table uses its own predicate and its own committed batches.
    """
    owner_factory = session_factory is None
    if session_factory is None:
        from .database import get_session_factory

        session_factory = get_session_factory()

    config = get_config()
    policy = policy or config.retention
    effective_dry_run = policy.dry_run if dry_run is None else dry_run
    effective_batch = batch_size or policy.batch_size
    max_batches = policy.max_batches_per_run

    now = _utcnow()
    report = RetentionReport(
        started_at=now, dry_run=effective_dry_run, batch_size=effective_batch
    )

    process_cutoff = _cutoff(policy.process_telemetry_days)
    service_cutoff = _cutoff(policy.service_telemetry_days)
    startup_cutoff = _cutoff(policy.startup_inventory_days)
    eventlog_cutoff = _cutoff(policy.eventlog_days)
    alert_cutoff = _cutoff(policy.alerts_days)
    evidence_cutoff = _cutoff(policy.evidence_days)
    audit_cutoff = _cutoff(policy.audit_logs_days)

    # Evidence is only removable when its parent alert is also past its own
    # retention window (or the parent is already gone). A correlated EXISTS on
    # the alert keeps evidence that still protects a live investigation.
    parent_alert_still_retained = (
        select(Alert.id)
        .where(Alert.id == Evidence.alert_id, Alert.created_at >= alert_cutoff)
        .exists()
    )
    evidence_predicate = (Evidence.collected_at < evidence_cutoff) & (~parent_alert_still_retained)

    # An alert is only removable when it has no evidence inside the evidence
    # retention window; otherwise the FK cascade would destroy protected evidence.
    evidence_still_retained = (
        select(Evidence.id)
        .where(Evidence.alert_id == Alert.id, Evidence.collected_at >= evidence_cutoff)
        .exists()
    )
    alert_predicate = (Alert.created_at < alert_cutoff) & (~evidence_still_retained)

    plans = [
        (
            "process_telemetry",
            ProcessTelemetry,
            ProcessTelemetry.collected_at < process_cutoff,
            policy.process_telemetry_days,
            process_cutoff,
        ),
        (
            "service_telemetry",
            ServiceTelemetry,
            ServiceTelemetry.collected_at < service_cutoff,
            policy.service_telemetry_days,
            service_cutoff,
        ),
        (
            "startup_inventory",
            StartupInventory,
            StartupInventory.collected_at < startup_cutoff,
            policy.startup_inventory_days,
            startup_cutoff,
        ),
        (
            "event_log_entries",
            EventLogEntry,
            EventLogEntry.collected_at < eventlog_cutoff,
            policy.eventlog_days,
            eventlog_cutoff,
        ),
        (
            "evidence",
            Evidence,
            evidence_predicate,
            policy.evidence_days,
            evidence_cutoff,
        ),
        (
            "alerts",
            Alert,
            alert_predicate,
            policy.alerts_days,
            alert_cutoff,
        ),
        (
            "audit_log",
            AuditLog,
            AuditLog.timestamp < audit_cutoff,
            policy.audit_logs_days,
            audit_cutoff,
        ),
    ]

    async with session_factory() as session:
        for table, model, predicate, days, cutoff in plans:
            try:
                result = await _purge_table(
                    session,
                    model,
                    predicate,
                    table=table,
                    days=days,
                    batch_size=effective_batch,
                    max_batches=max_batches,
                    dry_run=effective_dry_run,
                )
            except Exception as exc:  # noqa: BLE001 - one table must not abort the run
                await session.rollback()
                logger.error("retention_table_failed", table=table, error=str(exc))
                report.results.append(
                    TablePurgeResult(
                        table=table,
                        older_than_days=days,
                        cutoff=None,
                        deleted=0,
                        matched=0,
                        batches=0,
                        skipped_reason=f"error: {exc}",
                    )
                )
                continue

            result = TablePurgeResult(
                table=result.table,
                older_than_days=result.older_than_days,
                cutoff=None if days <= 0 else cutoff.isoformat(),
                deleted=result.deleted,
                matched=result.matched,
                batches=result.batches,
                truncated=result.truncated,
                skipped_reason=result.skipped_reason,
            )
            report.results.append(result)
            logger.info(
                "retention_table_processed",
                table=table,
                days=days,
                deleted=result.deleted,
                matched=result.matched,
                batches=result.batches,
                dry_run=effective_dry_run,
            )

    report.finished_at = _utcnow()
    logger.info(
        "retention_run_completed",
        dry_run=effective_dry_run,
        total_deleted=report.total_deleted,
        duration_seconds=round((report.finished_at - report.started_at).total_seconds(), 3),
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
        logger.info(
            "retention_scheduler_started",
            interval_hours=self._policy.interval_hours,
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
        except (asyncio.CancelledError, Exception):  # noqa: BLE001 - shutdown must not raise
            pass
        logger.info("retention_scheduler_stopped")

    async def _loop(self) -> None:
        interval = self._policy.interval_hours * 3600
        while not self._stopping.is_set():
            try:
                await asyncio.wait_for(self._stopping.wait(), timeout=interval)
                return
            except asyncio.TimeoutError:
                pass
            try:
                await run_retention_cleanup(self._session_factory, policy=self._policy)
            except Exception as exc:  # noqa: BLE001 - keep the job alive
                logger.error("retention_run_failed", error=str(exc))
