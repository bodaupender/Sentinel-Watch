"""Cached operator measurements. No filesystem work on ingestion requests."""

import asyncio
from collections import Counter
import json
import math
import os
from pathlib import Path
import shutil
import time

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select, text, update

from .api.deps import get_current_admin, get_current_organization_admin, get_current_user
from .config import get_config
from .database import get_db
from .models import Agent, Alert, AuditLog, Organization
from .models.audit import AuditActorType

router = APIRouter(prefix="/storage", tags=["storage"])
LEVELS = ("normal", "monitoring", "active", "critical", "emergency")
GB = 10**9


def pressure(policy, metrics, previous=0):
    used = max((metrics.get(k) or 0 for k in ("database", "data_directory", "provider_used")))
    free = metrics.get("free")
    level = 0
    if policy.budget_gb:
        if not used:
            level = 2
        for i, fraction in enumerate((0.5, 0.75, 0.9, 1), 1):
            if used >= policy.budget_gb * GB * (fraction - (0.03 if previous >= i else 0)):
                level = i
    if policy.reserve_gb:
        if free is None:
            level = max(level, 2)
        else:
            for i, margin in enumerate((10, 5, 0), 2):
                if free <= (policy.reserve_gb + margin + (2 if previous >= i else 0)) * GB:
                    level = max(level, i)
    return level


def _filesystem(policy, url):
    data = {}
    if url.get_backend_name() == "sqlite" and url.database not in (None, ":memory:"):
        p = Path(url.database)
        if p.exists():
            data["database"] = p.stat().st_size
            data["free"] = shutil.disk_usage(p.parent).free
            wal = Path(str(p) + "-wal")
            data["wal"] = wal.stat().st_size if wal.exists() else 0
            data["data_directory"] = data["database"] + data["wal"]
    elif policy.local_data_directory and url.host in ("127.0.0.1", "::1"):
        path = Path(policy.local_data_directory)
        if path.is_absolute() and (path / "PG_VERSION").is_file():
            data["free"] = shutil.disk_usage(path).free
            start = time.monotonic()
            total = wal = temp = 0

            def fail(exc):
                raise exc

            for root, _, files in os.walk(path, onerror=fail):
                for name in files:
                    if time.monotonic() - start > 2:
                        return data
                    size = (Path(root) / name).lstat().st_size
                    total += size
                    if "pg_wal" in Path(root).parts:
                        wal += size
                    if "pgsql_tmp" in Path(root).parts:
                        temp += size
            data.update(data_directory=total, wal=wal, temporary=temp)
    return data


def _provider(path):
    if not path:
        return {}
    with open(path, "rb") as stream:
        obj = json.loads(stream.read(4096))
    if not 0 <= time.time() - obj["timestamp"] <= 120:
        return {}
    return {
        k: obj[k]
        for k in ("provider_used", "free", "temporary", "wal", "data_directory")
        if type(obj.get(k)) is int and obj[k] >= 0
    }


async def measure(factory, policy):
    metrics = dict.fromkeys(
        (
            "database",
            "relations",
            "indexes",
            "wal",
            "temporary",
            "temp_bytes_since_reset",
            "data_directory",
            "free",
            "provider_used",
            "log_files",
            "dead_tuples",
        )
    )
    async with factory() as db:
        url = db.get_bind().url
        if url.get_backend_name() == "postgresql":
            await db.execute(text("SET LOCAL statement_timeout='2500ms'"))
            row = (
                await db.execute(
                    text("""
                SELECT pg_database_size(current_database()), sum(pg_table_size(relid)),
                sum(pg_indexes_size(relid)), sum(n_dead_tup),
                (SELECT temp_bytes FROM pg_stat_database WHERE datname=current_database())
                FROM pg_stat_user_tables""")
                )
            ).one()
            for key, value in zip(
                ("database", "relations", "indexes", "dead_tuples", "temp_bytes_since_reset"),
                row,
                strict=True,
            ):
                metrics[key] = int(value or 0)
    for fn, args in ((_filesystem, (policy, url)), (_provider, (policy.provider_metrics_file,))):
        try:
            metrics.update(await asyncio.to_thread(fn, *args))
        except (OSError, ValueError, TypeError, KeyError):
            continue
    cfg = get_config()
    try:
        metrics["log_files"] = sum(
            Path(p).stat().st_size
            for p in {cfg.logging.file, cfg.audit.file}
            if p and Path(p).is_file()
        )
    except OSError:
        metrics["log_files"] = None
    return metrics


class Controller:
    def __init__(self):
        self.level = 0
        self.metrics = {}
        self.sampled = 0
        self.growth = None
        self.window = 0
        self.rows = Counter()
        self.success = self.failure = self.report = None

    def observe(self, policy, metrics):
        now = time.monotonic()
        if self.sampled and metrics.get("database") and self.metrics.get("database"):
            self.growth = round(
                (metrics["database"] - self.metrics["database"]) / max(1, now - self.sampled), 2
            )
        else:
            self.growth = None
        self.sampled = now
        self.metrics = metrics
        next_level = pressure(policy, metrics, self.level)
        # Missing samples cannot clear a known critical/emergency condition.
        if (policy.reserve_gb and metrics.get("free") is None) or (
            policy.budget_gb
            and not any(metrics.get(k) for k in ("provider_used", "data_directory", "database"))
        ):
            next_level = max(next_level, self.level)
        self.level = next_level

    def current(self, policy):
        if not (policy.budget_gb or policy.reserve_gb):
            return 0
        return max(
            self.level, 2 if not self.sampled or time.monotonic() - self.sampled > 150 else 0
        )

    def admit(self, policy, agent, kind, count):
        if not (policy.hosted or policy.budget_gb or policy.reserve_gb):
            return
        level = self.current(policy)
        if level >= 4 or (level == 3 and kind != "eventlog"):
            raise HTTPException(
                503, "Storage pressure. Retain batch and retry.", headers={"Retry-After": "60"}
            )
        window = int(time.monotonic() // 60)
        if window != self.window:
            self.rows.clear()
            self.window = window
        scale = (1, 1, 0.5, 0.2, 0)[level]
        keys = [
            (("org", agent.organization_id), policy.tenant_rows_per_minute),
            (("endpoint", agent.id), policy.endpoint_rows_per_minute),
        ]
        if any(self.rows[k] + count > math.ceil(limit * scale) for k, limit in keys):
            raise HTTPException(
                429, "Ingestion budget reached. Retry later.", headers={"Retry-After": "60"}
            )
        for key, _ in keys:
            self.rows[key] += count


controller = Controller()


@router.get("/policy")
async def policy_view(user=Depends(get_current_user)):
    p = get_config().retention
    return {
        "hosted": p.hosted,
        "scheduled": p.enabled,
        "dry_run": p.dry_run,
        "days": {k: v for k, v in p.model_dump().items() if k.endswith("_days")},
        "audit_deletion": p.audit_deletion_approved,
        "exceptions": ["investigating", "pinned", "latest complete"],
    }


@router.get("/status")
async def storage_status(user=Depends(get_current_admin), db=Depends(get_db)):
    p = get_config().retention
    if user.id not in p.operator_ids:
        raise HTTPException(403, "Storage operator required")
    c = controller
    held = (Alert.status == "investigating") | Alert.evidence_pinned
    if db.get_bind().dialect.name == "postgresql":
        await db.execute(text("SET LOCAL statement_timeout='2500ms'"))
    count = await db.scalar(select(func.count()).select_from(Alert).where(held))
    size = None
    if db.get_bind().dialect.name == "postgresql":
        size = await db.scalar(
            text("""SELECT sum(pg_column_size(a)+coalesce(pg_column_size(e),0))
            FROM alerts a LEFT JOIN evidence e ON e.alert_id=a.id
            WHERE a.evidence_pinned OR a.status='investigating'""")
        )
    return {
        "state": LEVELS[c.current(p)],
        "bytes_and_counters": c.metrics,
        "sample_age_seconds": int(time.monotonic() - c.sampled) if c.sampled else None,
        "budget_gb": p.budget_gb,
        "reserve_gb": p.reserve_gb,
        "protected_alerts": count,
        "protected_tuple_bytes_estimate": size,
        "growth_bytes_per_second": c.growth,
        "last_success": c.success,
        "last_failure": c.failure,
        "last_run": c.report,
        "manual_intervention": c.current(p) >= 3,
        "recent_rows": [{"scope": k[0], "id": k[1], "rows": n} for k, n in c.rows.most_common(20)],
    }


@router.put("/holds/{alert_id}")
async def set_hold(
    alert_id: str,
    pinned: bool,
    org=Depends(get_current_organization_admin),
    user=Depends(get_current_admin),
    db=Depends(get_db),
):
    # Serialize cap checks per tenant. SQLite upgrades its transaction to a writer.
    if db.get_bind().dialect.name == "sqlite":
        await db.execute(
            update(Alert)
            .where(
                Alert.id == alert_id,
                Alert.agent_id.in_(select(Agent.id).where(Agent.organization_id == org.id)),
            )
            .values(evidence_pinned=Alert.evidence_pinned, updated_at=Alert.updated_at)
        )
    else:
        await db.execute(select(Organization.id).where(Organization.id == org.id).with_for_update())
    scope = Alert.agent_id.in_(select(Agent.id).where(Agent.organization_id == org.id))
    alert = await db.scalar(select(Alert).where(scope, Alert.id == alert_id).with_for_update())
    if not alert:
        raise HTTPException(404, "Alert not found")
    if pinned and not alert.evidence_pinned:
        n = await db.scalar(
            select(func.count()).select_from(Alert).where(scope, Alert.evidence_pinned)
        )
        if n >= get_config().retention.pin_limit:
            raise HTTPException(409, "Protection limit reached. Review existing holds.")
    if alert.evidence_pinned != pinned:
        alert.evidence_pinned = pinned
        db.add(
            AuditLog(
                organization_id=org.id,
                actor_id=user.id,
                actor_type=AuditActorType.USER,
                action="retention.pin" if pinned else "retention.release",
                details={"alert_id": alert_id},
            )
        )
        await db.commit()
    return {"pinned": pinned}
