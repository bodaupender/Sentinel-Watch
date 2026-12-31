"""Opt-in multipart snapshot boundary. Rows remain available for detection before promotion."""

import hashlib
import json
from datetime import datetime, timedelta, timezone
from sqlalchemy import delete, func, select, update
from .models import Agent


def prepare(record, kind):
    for name in ("snapshot_complete", "snapshot_digest", "received_at", "ingested_at"):
        record.pop(name, None)
    size = record.pop("snapshot_size", None)
    slot = record.pop("snapshot_slot", None)
    if kind not in ("process", "service") or (size is None and slot is None):
        return
    if (
        type(size) is not int
        or type(slot) is not int
        or not 0 <= size <= 50000
        or not 0 <= slot < (size or 50000)
    ):
        raise ValueError("Invalid snapshot boundary")
    stamp = record["collected_at"]
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    if stamp > datetime.now(timezone.utc) + timedelta(minutes=5):
        raise ValueError("Invalid snapshot time")
    payload = {
        k: v
        for k, v in record.items()
        if k not in ("id", "sequence", "collected_at", "observed_at")
    }
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()
    record.update(
        snapshot_size=size, snapshot_slot=slot, snapshot_complete=False, snapshot_digest=digest
    )


async def promote(db, model, agent_id, records, *, compact=False):
    stamps = {r.collected_at for r in records if r.snapshot_size}
    if not stamps:
        return
    # Serialize final chunks from parallel requests for one authenticated endpoint.
    await db.execute(select(Agent.id).where(Agent.id == agent_id).with_for_update(key_share=True))
    scope = model.agent_id == agent_id
    for stamp in sorted(stamps):
        target = (model.collected_at == stamp) & scope & model.snapshot_slot.is_not(None)
        count, low, high = (
            await db.execute(
                select(
                    func.count(), func.min(model.snapshot_size), func.max(model.snapshot_size)
                ).where(target)
            )
        ).one()
        if not low or low != high or low != count:
            continue
        await db.execute(
            update(model)
            .where(target)
            .values(snapshot_complete=True)
            .execution_options(synchronize_session=False)
        )
        # Compact only consecutive, identical, fully received snapshots after detection.
        if not compact or count > 5000:
            continue
        prior = await db.scalar(
            select(func.max(model.collected_at)).where(
                scope, model.snapshot_complete.is_(True), model.collected_at < stamp
            )
        )
        if prior is None:
            continue
        prior_filter = scope & (model.collected_at == prior) & model.snapshot_complete.is_(True)
        before = (
            await db.scalars(select(model.snapshot_digest).where(prior_filter).limit(count + 1))
        ).all()
        if len(before) != count or not all(before):
            continue
        after = (await db.scalars(select(model.snapshot_digest).where(target))).all()
        if sorted(before) == sorted(after):
            await db.execute(
                delete(model).where(prior_filter).execution_options(synchronize_session=False)
            )
