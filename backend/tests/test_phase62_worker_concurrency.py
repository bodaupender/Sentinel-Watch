"""Phase 62: atomic outbox claiming under two concurrent workers."""

from __future__ import annotations

import asyncio

import pytest
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from sentinelwatch_backend.config import set_config
from sentinelwatch_backend.database import Base
from sentinelwatch_backend.models import NotificationOutbox
from sentinelwatch_backend.notifications.providers import MockProvider
from sentinelwatch_backend.notifications.service import create_outbox_email
from sentinelwatch_backend.notifications.worker import process_outbox_once


class SlowRecorderProvider(MockProvider):
    def __init__(self) -> None:
        super().__init__()
        self.messages = []

    async def send(self, message):
        self.messages.append(message)
        await asyncio.sleep(0.05)
        return await super().send(message)


@pytest.mark.asyncio
async def test_two_workers_claim_each_outbox_row_once(test_config, tmp_path):
    test_config.database.url = f"sqlite+aiosqlite:///{(tmp_path / 'outbox.db').as_posix()}"
    test_config.notifications.email_enabled = True
    test_config.notifications.provider = "mock"
    set_config(test_config)
    engine = create_async_engine(test_config.database.url)
    @event.listens_for(engine.sync_engine, "connect")
    def _fk(dbapi_connection, _record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        async with session_factory() as seed:
            row = await create_outbox_email(
                seed,
                to_email="race@example.com",
                kind="verification_code",
                category="security",
                context={"message": "Enter this code: 0123456789abcdef0123456789abcdef"},
                idempotency_key="race-idem-1",
            )
            assert row is not None
            await seed.commit()
            row_id = row.id

        provider = SlowRecorderProvider()

        async def run_worker():
            async with session_factory() as session:
                return await process_outbox_once(session, provider, test_config)

        first, second = await asyncio.gather(run_worker(), run_worker())
        assert first["sent"] + second["sent"] == 1
        assert len(provider.messages) == 1
        assert provider.messages[0].to_email == "race@example.com"
        async with session_factory() as check:
            stored = await check.scalar(
                select(NotificationOutbox).where(NotificationOutbox.id == row_id)
            )
            assert stored.status == "sent"
            assert stored.attempts == 1
            assert stored.text_body == "" and stored.html_body == ""
    finally:
        await engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["critical_alert", "high_alert"])
async def test_queued_alert_is_suppressed_after_disable(test_config, db_session, kind):
    test_config.notifications.email_enabled = True
    test_config.notifications.alert_email_delivery_enabled = True
    set_config(test_config)
    row = await create_outbox_email(
        db_session, to_email="fixture@example.invalid", kind=kind, category="soc",
        context={"message": "fixture"}, idempotency_key=f"gate-{kind}",
    )
    await db_session.commit()
    assert row.status == "pending"
    test_config.notifications.alert_email_delivery_enabled = False
    provider = SlowRecorderProvider()
    await process_outbox_once(db_session, provider, test_config)
    await db_session.refresh(row)
    assert row.status == "suppressed"
    assert not provider.messages
