"""Proof before account creation. Never put credentials or codes in URLs."""

import hashlib
import hmac
import secrets
import time
from contextvars import ContextVar
from typing import Optional

from fastapi import HTTPException
from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from ..config import get_config
from ..models.user import EmailChallenge as Challenge
from ..logging import audit_log, get_logger

logger = get_logger(__name__)


def digest(*fields):
    return hmac.new(
        get_config().auth.jwt_secret.encode(),
        b"email-v1\0" + b"\0".join(field.encode() for field in fields),
        hashlib.sha256,
    ).hexdigest()


def insert(db):
    return postgres_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert


async def budget(db, key, limit, seconds, now):
    stmt = insert(db)(Challenge).values(
        key=digest("limit", key, str(now // seconds)),
        count=1,
        digest="",
        expires=(now // seconds + 1) * seconds,
    )
    stmt = stmt.on_conflict_do_update(
        index_elements=["key"], set_={"count": Challenge.count + 1}, where=Challenge.count < limit
    )
    if (await db.scalar(stmt.returning(Challenge.key))) is None:
        await db.rollback()
        raise HTTPException(
            429,
            "Too many attempts. Try later.",
            headers={"Retry-After": str(seconds - now % seconds)},
        )


# The request's database session is placed here for the duration of deliver().
# Existing tests replace deliver() with a three-argument function, so the
# signature stays stable while normal delivery uses the durable outbox.
_current_db: ContextVar[Optional[object]] = ContextVar("mailbox_current_db", default=None)


async def deliver(email, code, scope):
    """Queue a verification code through the centralized notification outbox."""
    from ..notifications.service import create_outbox_email

    config = get_config().notifications
    if not config.enabled or not config.email_enabled or not config.email_provider_ready():
        raise HTTPException(503, "Email verification unavailable. Contact the administrator.")
    db = _current_db.get()
    if db is None:
        raise HTTPException(503, "Email verification unavailable. Contact the administrator.")
    intent = "create your account" if scope == "signup" else "confirm your profile email"
    challenge_digest = digest(scope, email, code)
    row = await create_outbox_email(
        db,
        to_email=email,
        kind="verification_code",
        category="security",
        context={
            "message": (
                f"Enter this code in SentinelWatch to {intent}:\n\n{code}\n\n"
                "Expires in 15 minutes. Never share this code. "
                "If you did not request it, ignore this email."
            ),
            "security_notice": "Never share this code with anyone.",
        },
        idempotency_key=f"verification_code|{scope}|{challenge_digest[:32]}"[:128],
        severity="medium",
    )
    if row is None or row.status == "suppressed":
        logger.warning("verification_email_not_queued", reason=getattr(row, "last_error", None))
        raise HTTPException(503, "Verification delivery failed. Retry in one minute.")
    return row


def _audit_queued(row, scope):
    audit_log(
        action="notification.verification_email_queued",
        actor_type="system",
        actor_id="mailbox",
        resource_type="notification_outbox",
        resource_id=row.id,
        details={"purpose": scope.split(":")[0], "status": row.status},
    )
    logger.info("verification_email_queued", outbox_id=row.id, purpose=scope.split(":")[0])


def peer(request):
    return request.client.host if request.client else "unknown"


async def issue(db, request, email, scope):
    now = int(time.time())
    await db.execute(delete(Challenge).where(Challenge.expires <= now))
    await budget(db, "global", 100, 3600, now)
    await budget(db, "sender:" + peer(request), 12, 3600, now)
    await budget(db, "recipient:" + email, 4, 3600, now)
    code = secrets.token_hex(16)
    values = dict(digest=digest(scope, email, code), count=0, expires=now + 900)
    stmt = insert(db)(Challenge).values(key=digest(scope, email), **values)
    stmt = stmt.on_conflict_do_update(
        index_elements=["key"], set_=values, where=Challenge.expires <= now + 840
    )
    if (await db.scalar(stmt.returning(Challenge.key))) is None:
        await db.rollback()
        raise HTTPException(
            429, "Wait one minute before requesting a new code.", headers={"Retry-After": "60"}
        )
    # Keep the replacement challenge and its durable outbox message atomic.
    # A failed resend must leave the last usable code intact.
    token = _current_db.set(db)
    try:
        row = await deliver(email, code, scope)
        await db.commit()
    except Exception:
        await db.rollback()
        raise
    finally:
        _current_db.reset(token)
    if row is not None:
        _audit_queued(row, scope)
    logger.info("mailbox_challenge_sent", purpose=scope.split(":")[0])
    return {"detail": "Check your inbox. Use the newest code within 15 minutes."}


async def consume(db, request, email, scope, code):
    now = int(time.time())
    await budget(db, "attempt:" + peer(request), 20, 600, now)
    await budget(db, "check:" + email, 10, 600, now)
    await db.commit()
    result = await db.execute(
        delete(Challenge).where(
            Challenge.key == digest(scope, email),
            Challenge.expires > now,
            Challenge.digest == digest(scope, email, code or ""),
        )
    )
    if result.rowcount != 1:
        logger.info("mailbox_challenge_rejected")
        raise HTTPException(400, "Invalid or expired verification code.")
