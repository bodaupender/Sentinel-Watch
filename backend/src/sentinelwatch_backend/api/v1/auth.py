"""
Authentication API endpoints for SentinelWatch Backend.
"""

from datetime import datetime, timedelta, timezone
from typing import Optional
import base64
import hashlib
import hmac
import secrets
import struct
import time
import urllib.parse

from fastapi import APIRouter, Depends, HTTPException, Request, status, Response, Form, Cookie
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, EmailStr, Field, StrictBool
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import func, select, update

from ...security import mailbox, registration
from sqlalchemy.exc import IntegrityError
from ...config import get_config
from ...database import get_db
from ...models import User, Role
from ...models.audit import AuditActorType
from ...models.organization import Organization, OrganizationMembership, OrganizationRole
from ...models.user import UserRole, UserStatus
from ...notifications.service import (
    consume_one_time_token,
    create_one_time_token,
    queue_account_notification,
    queue_email_to_address,
    resolve_user_org_id,
)
from ...notifications.templates import safe_url
from ...logging import get_logger, audit_log
from ...security.audit import record_audit_event
from ...auth import (
    hash_password,
    verify_password,
    create_access_token,
    create_refresh_token,
    decode_token,
)
from ...auth.jwt import (
    ACCESS_TOKEN_TYPE,
    REFRESH_TOKEN_TYPE,
    access_token_matches_password_state,
    password_state_micros,
)

logger = get_logger(__name__)

router = APIRouter(prefix="/auth", tags=["authentication"])

# OAuth2 scheme
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")

# Token models
class Token(BaseModel):
    """Token response body.

    Deliberately excludes the refresh token. It is delivered only as an
    HttpOnly, SameSite=strict cookie scoped to the auth endpoints, so it is
    never readable by page scripts or captured in a response log.
    """

    access_token: str
    token_type: str = "bearer"
    expires_in: int

class TokenRefresh(BaseModel):
    refresh_token: Optional[str] = None

class LoginRequest(BaseModel):
    username: str
    password: str
    mfa_code: Optional[str] = None

class UserCreate(BaseModel):
    username: str
    email: EmailStr
    full_name: Optional[str] = None
    password: str
    role_id: Optional[str] = None


class UserUpdate(BaseModel):
    """Partial admin update. Omitted fields are left unchanged."""

    username: Optional[str] = Field(None, min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    email: Optional[EmailStr] = None
    full_name: Optional[str] = Field(None, max_length=255)
    password: Optional[str] = Field(None, min_length=12, max_length=128)
    role_id: Optional[str] = None

class UserResponse(BaseModel):
    email_verified_at: Optional[datetime] = None
    managed_creation_enabled: bool = False
    can_manage_registration: bool = False
    id: str
    username: str
    email: str
    full_name: Optional[str]
    role: str
    is_active: bool
    mfa_enabled: bool
    created_at: datetime

    class Config:
        from_attributes = True


class MailRequest(BaseModel):
    email: EmailStr


class SelfProfileUpdate(BaseModel):
    verification_code: Optional[str] = Field(None, max_length=64)
    current_password: Optional[str] = Field(None, max_length=256)
    email: Optional[EmailStr] = None
    full_name: Optional[str] = Field(default=None, max_length=255)


class CodeRequest(BaseModel):
    code: str = Field(min_length=6, max_length=8)


class PasswordChange(BaseModel):
    current_password: str
    new_password: str = Field(min_length=12, max_length=128)


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=20, max_length=256)
    new_password: str = Field(min_length=12, max_length=128)


class EmailVerificationConfirm(BaseModel):
    email: EmailStr
    token: str = Field(min_length=20, max_length=256)


def _resolve_refresh_token(body_token: Optional[str], cookie_token: Optional[str]) -> str:
    """Accept legacy body tokens or the HttpOnly refresh cookie."""
    token = body_token or cookie_token
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
        )
    return token


REFRESH_TOKEN_DIGEST_PREFIX = "sha256:"


def _refresh_token_digest(raw_token: str) -> str:
    """Keyed-at-rest opaque digest of a refresh JWT.

    Refresh tokens are bearer credentials until they expire, so the database
    stores only their digest. The prefix distinguishes digests from legacy raw
    entries written before hashing was introduced.
    """
    return REFRESH_TOKEN_DIGEST_PREFIX + hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _refresh_token_entry_matches(entry: object, raw_token: str) -> bool:
    if not isinstance(entry, str):
        return False
    digest = _refresh_token_digest(raw_token)
    if hmac.compare_digest(entry, digest):
        return True
    # Transitional support: an already-issued token stored verbatim before
    # digests were introduced still matches once and is upgraded on rotation.
    return (
        not entry.startswith(REFRESH_TOKEN_DIGEST_PREFIX)
        and hmac.compare_digest(entry, raw_token)
    )


def _refresh_token_candidates(body_token: Optional[str], cookie_token: Optional[str]) -> list[str]:
    candidates: list[str] = []
    for value in (body_token, cookie_token):
        if value and value not in candidates:
            candidates.append(value)
    return candidates


REFRESH_COOKIE_NAME = "refresh_token"
REFRESH_COOKIE_PATH = "/api/v1/auth"


def _cookie_is_secure(config) -> bool:
    """Only allow a non-Secure refresh cookie in explicit local debug mode."""
    return (
        bool(config.tls.enabled)
        or bool(config.tls.terminated_by_proxy)
        or not bool(config.server.debug)
    )


def _cookie_samesite(config) -> str:
    value = getattr(config.auth, "refresh_cookie_samesite", "strict")
    return value if value in {"strict", "lax", "none"} else "strict"


def _set_refresh_cookie(response: Response, token: str, config) -> None:
    samesite = _cookie_samesite(config)
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=token,
        httponly=True,
        # SameSite=None is only accepted by browsers on a Secure cookie.
        secure=_cookie_is_secure(config) or samesite == "none",
        samesite=samesite,
        path=REFRESH_COOKIE_PATH,
        max_age=config.auth.refresh_token_expire_days * 24 * 60 * 60,
    )


def _clear_refresh_cookie(response: Response, config) -> None:
    """Expire the refresh cookie; the path must match the one used to set it."""
    samesite = _cookie_samesite(config)
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        httponly=True,
        secure=_cookie_is_secure(config) or samesite == "none",
        samesite=samesite,
        path=REFRESH_COOKIE_PATH,
    )


def _refresh_failure(config, detail: str) -> JSONResponse:
    """Return a 401 that also clears the refresh cookie in the browser.

    Headers attached to an injected ``Response`` are discarded when an
    ``HTTPException`` is raised, so failed refreshes build the response
    explicitly to make sure a stale/invalid cookie is expired client-side.
    """
    failure = JSONResponse(
        status_code=status.HTTP_401_UNAUTHORIZED,
        content={"detail": detail},
        headers={"Cache-Control": "no-store"},
    )
    _clear_refresh_cookie(failure, config)
    return failure


def _valid_totp(secret: str, code: str) -> bool:
    if not code.isdigit() or len(code) != 6:
        return False
    key = base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8), casefold=True)
    counter = int(time.time()) // 30
    for offset in (-1, 0, 1):
        digest = hmac.new(key, struct.pack(">Q", counter + offset), hashlib.sha1).digest()
        index = digest[-1] & 0x0F
        value = (struct.unpack(">I", digest[index:index + 4])[0] & 0x7FFFFFFF) % 1_000_000
        if hmac.compare_digest(f"{value:06d}", code):
            return True
    return False


class UserRegistration(BaseModel):
    verification_code: Optional[str] = Field(None, max_length=64)
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    email: EmailStr
    full_name: Optional[str] = Field(None, max_length=255)
    password: str = Field(min_length=12, max_length=128)

# Re-export consolidated dependencies so existing imports continue to work
from ...api.deps import get_current_user, get_current_admin, get_current_organization  # noqa: E402 - re-export kept after schemas for backward compatibility


class RegistrationUpdate(BaseModel):
    enabled: StrictBool


@router.get("/register/status")
async def registration_status():
    return {"status": registration.public_status()}


def require_registration_admin(current_user: User = Depends(get_current_admin)):
    # Each public signup owns an organization. That alone grants no platform rights.
    if not registration.authorized(current_user):
        raise HTTPException(403, "Registration administrator required.")
    return current_user


@router.get("/registration/settings")
async def registration_settings(_current_user: User = Depends(require_registration_admin)):
    return registration.settings()


@router.put("/registration/settings")
async def update_registration_settings(
    body: RegistrationUpdate, request: Request,
    current_user: User = Depends(require_registration_admin),
):
    _check_session_origin(request, get_config())
    policy = registration.set_enabled(body.enabled)
    audit_log(
        action="auth.registration.policy_changed", actor_type="user", actor_id=current_user.id,
        details={"enabled": body.enabled},
    )
    return policy


def require_signup(request: Request):
    _check_session_origin(request, get_config())
    state = registration.public_status()
    if state == "closed":
        raise HTTPException(403, "Self-registration is disabled. Contact your administrator.")
    if state != "open":
        raise HTTPException(503, "Email verification unavailable. Contact the administrator.")


@router.post("/register/code", status_code=202)
async def send_signup_code(body: MailRequest, request: Request, db: AsyncSession = Depends(get_db)):
    require_signup(request)
    return await mailbox.issue(db, request, str(body.email).lower(), "signup")


@router.post("/me/email/code", status_code=202)
async def send_profile_code(body: MailRequest, request: Request, db: AsyncSession = Depends(get_db),
                            current_user: User = Depends(get_current_user)):
    return await mailbox.issue(db, request, str(body.email).lower(), "profile:" + current_user.id)


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register_user(
    user_data: UserRegistration,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    require_signup(request)
    username = user_data.username.strip()
    email = str(user_data.email).strip().lower()
    registration.validate_password(user_data.password, username, email)
    await mailbox.consume(db, request, email, "signup", user_data.verification_code)
    # SQLite already holds a write lock after consuming the challenge. On
    # PostgreSQL serialize case variants of a username until account commit.
    if db.get_bind().dialect.name == "postgresql":
        await db.execute(select(func.pg_advisory_xact_lock(func.hashtext(username.lower()))))

    result = await db.execute(
        select(User).where(func.lower(User.username) == username.lower())
    )
    if result.first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username already exists")

    result = await db.execute(
        select(User).where(func.lower(User.email) == email)
    )
    if result.first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already exists")

    user = User(
        username=username,
        email=email,
        email_verified_at=datetime.now(timezone.utc),
        full_name=user_data.full_name.strip() if user_data.full_name else None,
        password_hash=hash_password(user_data.password),
        role=UserRole.ANALYST,
        status=UserStatus.ACTIVE,
    )
    slug_base = "".join(character.lower() if character.isalnum() else "-" for character in username)
    slug_base = "-".join(part for part in slug_base.split("-") if part)[:80] or "workspace"
    organization = Organization(
        name=f"{(user.full_name or username)[:240]}'s Organization",
        slug=f"{slug_base}-{secrets.token_hex(4)}",
    )
    membership = OrganizationMembership(
        user=user,
        organization=organization,
        role=OrganizationRole.OWNER,
    )
    db.add_all([user, organization, membership])
    try:
        await db.flush()
        record_audit_event(
            db, action="auth.registration.completed", organization_id=organization.id,
            actor_type=AuditActorType.USER, actor_id=user.id, resource_type="user",
            resource_id=user.id, details={"role": "analyst"}, request=request,
        )
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(409, "Account details unavailable.") from None
    await db.refresh(user)
    logger.info("user_registered", user_id=user.id, role="analyst")
    return UserResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        email_verified_at=user.email_verified_at,
        full_name=user.full_name,
        role=user.role.value,
        is_active=user.is_active,
        mfa_enabled=user.mfa_enabled,
        created_at=user.created_at,
    )

def _client_context(http_request: Request) -> tuple[str, str]:
    """Return (client IP, user agent) for audit logs and last_login_ip."""
    client_ip = http_request.client.host if http_request.client else ""
    user_agent = (http_request.headers.get("user-agent") or "")[:512]
    return client_ip, user_agent


def _register_failed_attempt(user: User) -> bool:
    """Increment failed attempts; return True when this attempt locks the account."""
    user.failed_login_attempts += 1
    if user.failed_login_attempts >= 5:
        user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=15)
        return True
    return False


def _check_session_origin(request: Request, config) -> None:
    # CORS alone cannot prevent a cross-site form from changing cookie state.
    origin = request.headers.get("origin")
    if origin is None and request.headers.get("sec-fetch-site") != "cross-site":
        return
    if origin and origin != "null" and (
        origin in config.cors.allowed_origins_list
        or (request.headers.get("sec-fetch-site") == "same-origin"
            and _cookie_samesite(config) != "none")
    ):
        return
    raise HTTPException(status_code=403, detail="Untrusted session origin")


async def _session_user(db: AsyncSession, user_id: str):
    # Serialize read/modify/write of the per-user list. SQLite ignores FOR UPDATE.
    if db.get_bind().dialect.name == "sqlite":
        await db.execute(update(User).where(User.id == user_id).values(refresh_tokens=User.refresh_tokens))
    return await db.scalar(
        select(User).where(User.id == user_id).with_for_update().execution_options(populate_existing=True)
    )


@router.post("/login", response_model=Token)
async def login(
    response: Response,
    http_request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    mfa_code: Optional[str] = Form(None),
    db: AsyncSession = Depends(get_db),
):
    """Authenticate user and return access/refresh tokens."""
    config = get_config()
    client_ip, user_agent = _client_context(http_request)

    _check_session_origin(http_request, config)
    login_name = form_data.username.strip()
    result = await db.execute(select(User).where(User.username == login_name).limit(1))
    user = result.scalar_one_or_none()
    if user is None:
        # Registration and admin creation enforce case-insensitive uniqueness;
        # accept the identifier regardless of the casing the user types.
        result = await db.execute(
            select(User).where(func.lower(User.username) == login_name.lower()).limit(1)
        )
        user = result.scalar_one_or_none()

    if not user:
        logger.warning("login_failed_user_not_found", username=form_data.username)
        audit_log(
            action="auth.login",
            actor_type="user",
            actor_id=form_data.username,
            result="failure",
            ip_address=client_ip,
            user_agent=user_agent,
            details={"reason": "unknown_user"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        logger.warning("login_failed_user_inactive", username=form_data.username)
        audit_log(
            action="auth.login",
            actor_type="user",
            actor_id=user.id,
            resource_type="user",
            resource_id=user.id,
            result="failure",
            ip_address=client_ip,
            user_agent=user_agent,
            details={"reason": "inactive_account"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled"
        )

    if user.locked_until is not None and not user.is_locked:
        # The previous lockout window has expired: start a fresh attempt count.
        user.failed_login_attempts = 0
        user.locked_until = None

    if user.is_locked:
        logger.warning("login_failed_user_locked", username=form_data.username)
        audit_log(
            action="auth.login",
            actor_type="user",
            actor_id=user.id,
            resource_type="user",
            resource_id=user.id,
            result="failure",
            ip_address=client_ip,
            user_agent=user_agent,
            details={"reason": "account_locked"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account locked due to failed login attempts"
        )

    if not verify_password(form_data.password, user.password_hash):
        locked_now = _register_failed_attempt(user)
        if locked_now:
            await queue_account_notification(
                db,
                user=user,
                kind="account_locked",
                context={
                    "username": user.username,
                    "message": (
                        f"Your account was locked after repeated failed sign-in attempts from {client_ip or 'an unknown address'}. "
                        "It unlocks automatically after 15 minutes. If this was not you, reset your password."
                    ),
                    "occurred_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "security_notice": "If you did not attempt this sign-in, reset your password immediately.",
                },
                idempotency_key=f"account_locked|{user.id}|{user.locked_until.isoformat()}",
                severity="high",
                in_app_body="Account locked after repeated failed sign-in attempts.",
            )
        await db.commit()

        logger.warning("login_failed_invalid_password", username=form_data.username)
        audit_log(
            action="auth.login",
            actor_type="user",
            actor_id=user.id,
            resource_type="user",
            resource_id=user.id,
            result="failure",
            ip_address=client_ip,
            user_agent=user_agent,
            details={
                "reason": "invalid_password",
                "failed_attempts": user.failed_login_attempts,
                "account_locked": locked_now,
            },
        )
        if locked_now:
            audit_log(
                action="auth.account_locked",
                actor_type="system",
                actor_id="login-lockout",
                resource_type="user",
                resource_id=user.id,
                result="success",
                ip_address=client_ip,
                user_agent=user_agent,
                details={"failed_attempts": user.failed_login_attempts},
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # MFA verification happens before the failure counter is reset, so invalid
    # codes count toward lockout and a stolen password alone cannot reset it.
    if user.mfa_enabled:
        if not mfa_code or not user.mfa_secret or not _valid_totp(user.mfa_secret, mfa_code):
            locked_now = _register_failed_attempt(user)
            if locked_now:
                await queue_account_notification(
                    db,
                    user=user,
                    kind="account_locked",
                    context={
                        "username": user.username,
                        "message": (
                            f"Your account was locked after repeated failed sign-in attempts from {client_ip or 'an unknown address'}. "
                            "It unlocks automatically after 15 minutes. If this was not you, reset your password."
                        ),
                        "occurred_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                        "security_notice": "If you did not attempt this sign-in, reset your password immediately.",
                    },
                    idempotency_key=f"account_locked|{user.id}|{user.locked_until.isoformat()}",
                    severity="high",
                    in_app_body="Account locked after repeated failed sign-in attempts.",
                )
            await db.commit()
            logger.warning("login_failed_invalid_mfa", username=form_data.username)
            audit_log(
                action="auth.login",
                actor_type="user",
                actor_id=user.id,
                resource_type="user",
                resource_id=user.id,
                result="failure",
                ip_address=client_ip,
                user_agent=user_agent,
                details={
                    "reason": "invalid_mfa_code",
                    "failed_attempts": user.failed_login_attempts,
                    "account_locked": locked_now,
                },
            )
            if locked_now:
                audit_log(
                    action="auth.account_locked",
                    actor_type="system",
                    actor_id="login-lockout",
                    resource_type="user",
                    resource_id=user.id,
                    result="success",
                    ip_address=client_ip,
                    user_agent=user_agent,
                    details={"failed_attempts": user.failed_login_attempts},
                )
            raise HTTPException(status_code=401, detail="A valid authenticator code is required", headers={"WWW-Authenticate": "Bearer"})

    # Reset failed attempts only after every authentication factor succeeded.
    previous_login_ip = user.last_login_ip
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login = datetime.now(timezone.utc)
    user.last_login_ip = client_ip or None

    if previous_login_ip and client_ip and previous_login_ip != client_ip:
        await queue_account_notification(
            db,
            user=user,
            kind="suspicious_login",
            context={
                "username": user.username,
                "message": (
                    f"A successful sign-in to your account came from a new address ({client_ip}) using {user_agent or 'an unknown client'}. "
                    f"The previous sign-in address was {previous_login_ip}."
                ),
                "occurred_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "security_notice": "If this was not you, change your password and contact an administrator.",
            },
            idempotency_key=(
                f"suspicious_login|{user.id}|{client_ip}|{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H')}"
            ),
            action_path="/settings",
            severity="high",
            in_app_body=f"New sign-in from {client_ip}.",
        )

    # Create tokens
    access_token = create_access_token(
        data={
            "sub": user.id,
            "role": user.role,
            "pwd_ts": password_state_micros(user.password_changed_at),
        },
        expires_delta=timedelta(minutes=config.auth.access_token_expire_minutes)
    )
    refresh_token = create_refresh_token(
        data={"sub": user.id},
        expires_delta=timedelta(days=config.auth.refresh_token_expire_days)
    )

    # Store a digest of the refresh token for revocation/rotation. The raw
    # bearer credential never lands in the database.
    if user.refresh_tokens is None:
        user.refresh_tokens = []
    user.refresh_tokens = [
        *user.refresh_tokens,
        _refresh_token_digest(refresh_token),
    ]
    await db.commit()

    logger.info("login_success", user_id=user.id, username=user.username)
    audit_log(
        action="auth.login",
        actor_type="user",
        actor_id=user.id,
        resource_type="user",
        resource_id=user.id,
        result="success",
        ip_address=client_ip,
        user_agent=user_agent,
        details={"mfa_used": bool(user.mfa_enabled), "role": str(getattr(user.role, "value", user.role))},
    )

    # The refresh token travels only as an HttpOnly cookie.
    _set_refresh_cookie(response, refresh_token, config)
    response.headers["Cache-Control"] = "no-store"

    return Token(
        access_token=access_token,
        token_type="bearer",
        expires_in=config.auth.access_token_expire_minutes * 60,
    )


@router.post("/refresh", response_model=Token)
async def refresh_token(
    http_request: Request,
    response: Response,
    token_data: Optional[TokenRefresh] = None,
    refresh_cookie: Optional[str] = Cookie(None, alias="refresh_token"),
    db: AsyncSession = Depends(get_db),
):
    """Refresh access token using refresh token with rotation and revocation."""
    config = get_config()
    _check_session_origin(http_request, config)
    try:
        raw_refresh_token = _resolve_refresh_token(
            token_data.refresh_token if token_data else None,
            refresh_cookie,
        )
    except HTTPException as exc:
        return _refresh_failure(config, str(exc.detail))

    try:
        # An access token must never be exchanged for a new session.
        payload = decode_token(raw_refresh_token, expected_type=REFRESH_TOKEN_TYPE)
        user_id = payload.get("sub")
    except ValueError:
        return _refresh_failure(config, "Invalid refresh token")
    if not user_id:
        return _refresh_failure(config, "Invalid refresh token")

    user = await _session_user(db, user_id)
    if not user or not user.is_active:
        return _refresh_failure(config, "User not found or inactive")

    # Verify the refresh token is in user's active tokens (revocation check).
    refresh_tokens = user.refresh_tokens or []
    if not any(_refresh_token_entry_matches(entry, raw_refresh_token) for entry in refresh_tokens):
        # A cryptographically valid token that is no longer active indicates
        # replay of a rotated/revoked credential. Revoke every remaining
        # session for the account so a thief cannot keep using another token
        # from the same compromised login chain.
        if refresh_tokens:
            user.refresh_tokens = []
            await db.commit()
            logger.warning("refresh_token_reuse_detected", user_id=user.id)
        return _refresh_failure(config, "Refresh token revoked or invalid")

    # Create new tokens
    access_token = create_access_token(
        data={
            "sub": user.id,
            "role": user.role,
            "pwd_ts": password_state_micros(user.password_changed_at),
        },
        expires_delta=timedelta(minutes=config.auth.access_token_expire_minutes)
    )
    new_refresh_token = create_refresh_token(
        data={"sub": user.id},
        expires_delta=timedelta(days=config.auth.refresh_token_expire_days)
    )

    # Revoke old token, add new one (rotation). Only the presented entry is
    # replaced; other devices stay signed in unless reuse was detected above.
    updated_tokens = [
        entry for entry in refresh_tokens
        if not _refresh_token_entry_matches(entry, raw_refresh_token)
    ]
    updated_tokens.append(_refresh_token_digest(new_refresh_token))
    user.refresh_tokens = updated_tokens
    await db.commit()

    _set_refresh_cookie(response, new_refresh_token, config)
    response.headers["Cache-Control"] = "no-store"

    return Token(
        access_token=access_token,
        token_type="bearer",
        expires_in=config.auth.access_token_expire_minutes * 60,
    )


async def _optional_access_user(http_request: Request, db: AsyncSession) -> Optional[User]:
    """Resolve a valid bearer access token for logout without requiring one.

    Logout must still revoke the refresh cookie when the short-lived access
    token has already expired. Invalid, expired or revoked access tokens are
    ignored rather than failing the request; the refresh credential itself is
    validated separately before any session is revoked.
    """
    header = http_request.headers.get("authorization") or ""
    scheme, _, raw_token = header.partition(" ")
    if scheme.lower() != "bearer" or not raw_token.strip():
        return None
    try:
        payload = decode_token(raw_token.strip(), expected_type=ACCESS_TOKEN_TYPE)
        user_id = payload.get("sub")
    except ValueError:
        return None
    if not user_id:
        return None
    user = await db.get(User, user_id)
    if user is None or not user.is_active:
        return None
    if not access_token_matches_password_state(payload, user.password_changed_at):
        return None
    return user


@router.post("/logout")
async def logout(
    response: Response,
    http_request: Request,
    token_data: Optional[TokenRefresh] = None,
    refresh_cookie: Optional[str] = Cookie(None, alias="refresh_token"),
    db: AsyncSession = Depends(get_db),
):
    """Logout current user and revoke presented refresh credentials.

    The endpoint is idempotent and succeeds even when the access token has
    expired, so an expired browser session can always clear its HttpOnly
    refresh cookie and server-side token.
    """
    config = get_config()
    _check_session_origin(http_request, config)
    client_ip, user_agent = _client_context(http_request)
    actor = await _optional_access_user(http_request, db)

    candidates = _refresh_token_candidates(
        token_data.refresh_token if token_data else None,
        refresh_cookie,
    )
    tokens_by_user: dict[str, list[str]] = {}
    for raw in candidates:
        try:
            payload = decode_token(raw, expected_type=REFRESH_TOKEN_TYPE)
        except ValueError:
            continue
        user_id = payload.get("sub")
        if user_id:
            tokens_by_user.setdefault(user_id, []).append(raw)

    revoked = False
    for user_id, raw_tokens in tokens_by_user.items():
        # A bearer identity, when present, may only revoke its own sessions.
        if actor is not None and user_id != actor.id:
            continue
        user = await _session_user(db, user_id)
        if user is None or not user.refresh_tokens:
            continue
        remaining = list(user.refresh_tokens)
        user_revoked = False
        for raw in raw_tokens:
            if any(_refresh_token_entry_matches(entry, raw) for entry in remaining):
                remaining = [
                    entry for entry in remaining
                    if not _refresh_token_entry_matches(entry, raw)
                ]
                user_revoked = True
        if user_revoked:
            user.refresh_tokens = remaining
            revoked = True
            if actor is None:
                actor = user
    if revoked:
        await db.commit()

    # Clear refresh token cookie (same path used when it was set).
    _clear_refresh_cookie(response, config)
    response.headers["Cache-Control"] = "no-store"

    if actor is not None:
        logger.info("logout_success", user_id=actor.id)
        audit_log(
            action="auth.logout",
            actor_type="user",
            actor_id=actor.id,
            resource_type="user",
            resource_id=actor.id,
            ip_address=client_ip,
            user_agent=user_agent,
            result="success",
            details={"refresh_token_revoked": bool(revoked)},
        )
    else:
        logger.info("logout_without_valid_credentials")

    return {"message": "Successfully logged out"}


@router.get("/me", response_model=UserResponse)
async def get_current_user_info(current_user: User = Depends(get_current_user)):
    """Get current user information."""
    return UserResponse(
        id=current_user.id,
        username=current_user.username,
        email=current_user.email,
        email_verified_at=current_user.email_verified_at,
        managed_creation_enabled=registration.managed_creation_allowed(),
        can_manage_registration=registration.authorized(current_user),
        full_name=current_user.full_name,
        role=current_user.role,
        is_active=current_user.is_active,
        mfa_enabled=current_user.mfa_enabled,
        created_at=current_user.created_at,
    )


@router.patch("/me", response_model=UserResponse)
async def update_current_user_profile(
    request: Request,
    update: SelfProfileUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Update the signed-in user's editable profile fields."""
    changes = update.model_dump(exclude_unset=True)
    if update.email and (str(update.email).lower() != current_user.email.lower() or update.verification_code):
        target = str(update.email).lower()
        await mailbox.consume(db, request, target, "profile:" + current_user.id, update.verification_code)
        if not verify_password(update.current_password or "", current_user.password_hash):
            await db.commit()  # Consume proof even on a bad password.
            raise HTTPException(400, "Current password required.")
        if await db.scalar(select(User.id).where(func.lower(User.email) == target, User.id != current_user.id)):
            raise HTTPException(409, "Email unavailable.")
        old_email = current_user.email
        current_user.email = target
        current_user.email_verified_at = datetime.now(timezone.utc)
        await queue_account_notification(
            db,
            user=current_user,
            kind="email_changed",
            context={
                "username": current_user.username,
                "email": target,
                "old_email": old_email,
                "message": f"The email address for your SentinelWatch account was changed from {old_email} to {target}.",
                "occurred_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "security_notice": "If you did not make this change, contact an administrator immediately.",
            },
            idempotency_key=f"email_changed|{current_user.id}|{target}|{datetime.now(timezone.utc).isoformat(timespec='seconds')}",
            organization_id=await resolve_user_org_id(db, current_user.id),
            action_path="/settings",
            severity="high",
        )
        if old_email and old_email.lower() != target:
            await queue_email_to_address(
                db,
                to_email=old_email,
                kind="email_changed",
                category="security",
                context={
                    "username": current_user.username,
                    "email": target,
                    "message": f"The email address for your SentinelWatch account was changed from {old_email} to {target}.",
                    "occurred_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "security_notice": "If you did not make this change, contact an administrator immediately.",
                },
                idempotency_key=f"email_changed_old|{current_user.id}|{old_email}|{target}",
                user_id=current_user.id,
            )
        logger.info("profile_email_confirmed", user_id=current_user.id)
    if "full_name" in changes:
        current_user.full_name = changes["full_name"]
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(409, "Account details unavailable.") from None
    await db.refresh(current_user)
    return current_user


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def create_user(
    user_data: UserCreate,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_admin),
    organization: Organization = Depends(get_current_organization),
):
    """Create a new user (admin only)."""
    # Tenant owners must not reserve global login identities on a public server.
    if not registration.managed_creation_allowed():
        raise HTTPException(403, "Ask the user to verify their own account, then add their membership.")
    user_data.email = str(user_data.email).lower()
    # Check if username or email exists (usernames are case-insensitive).
    result = await db.execute(
        select(User).where(func.lower(User.username) == user_data.username.strip().lower())
    )
    if result.first():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already exists"
        )

    result = await db.execute(select(User).where(func.lower(User.email) == user_data.email))
    if result.first():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already exists"
        )

    role = UserRole.VIEWER
    if user_data.role_id:
        role_result = await db.execute(select(Role).where(Role.id == user_data.role_id, Role.is_active.is_(True)))
        role_record = role_result.scalar_one_or_none()
        if not role_record or role_record.name.lower() not in {"admin", "analyst", "viewer"}:
            raise HTTPException(status_code=400, detail="Invalid user role")
        role = UserRole(role_record.name.lower())

    # Hash password
    password_hash = hash_password(user_data.password)

    # Create user
    user = User(
        username=user_data.username.strip(),
        email=user_data.email,
        full_name=user_data.full_name,
        password_hash=password_hash,
        role=role,
        status=UserStatus.ACTIVE,
    )
    membership_role = {
        UserRole.ADMIN: OrganizationRole.ADMIN,
        UserRole.ANALYST: OrganizationRole.ANALYST,
        UserRole.VIEWER: OrganizationRole.VIEWER,
    }[role]
    db.add_all([
        user,
        OrganizationMembership(user=user, organization=organization, role=membership_role),
    ])
    await db.flush()
    record_audit_event(
        db,
        action="user.created",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_user.id,
        actor_name=current_user.username,
        resource_type="user",
        resource_id=user.id,
        details={"username": user.username, "role": role.value, "membership_role": membership_role.value},
        request=http_request,
    )
    await db.commit()
    await db.refresh(user)

    logger.info("user_created", user_id=user.id, username=user.username, created_by=current_user.id)

    return UserResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        email_verified_at=user.email_verified_at,
        full_name=user.full_name,
        role=user.role,
        is_active=user.is_active,
        mfa_enabled=user.mfa_enabled,
        created_at=user.created_at,
    )


@router.get("/users", response_model=list[UserResponse])
async def list_users(
    skip: int = 0,
    limit: int = 100,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_admin),
    organization: Organization = Depends(get_current_organization),
):
    """List members of the selected organization."""
    result = await db.execute(
        select(User).join(OrganizationMembership).where(
            OrganizationMembership.organization_id == organization.id
        ).order_by(User.username).offset(skip).limit(limit)
    )
    users = result.scalars().all()
    return [
        UserResponse(
            id=u.id,
            username=u.username,
            email=u.email,
            full_name=u.full_name,
            role=u.role,
            is_active=u.is_active,
            mfa_enabled=u.mfa_enabled,
            created_at=u.created_at,
        )
        for u in users
    ]


@router.get("/users/{user_id}", response_model=UserResponse)
async def get_user(
    user_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_admin),
    organization: Organization = Depends(get_current_organization),
):
    """Get user by ID (admin only)."""
    result = await db.execute(
        select(User).join(OrganizationMembership).where(
            User.id == user_id, OrganizationMembership.organization_id == organization.id
        )
    )
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    return UserResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        email_verified_at=user.email_verified_at,
        full_name=user.full_name,
        role=user.role,
        is_active=user.is_active,
        mfa_enabled=user.mfa_enabled,
        created_at=user.created_at,
    )


@router.patch("/users/{user_id}", response_model=UserResponse)
async def update_user(
    user_id: str,
    user_data: UserUpdate,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_admin),
    organization: Organization = Depends(get_current_organization),
):
    """Update user (admin only). Omitted fields keep their current values."""
    result = await db.execute(
        select(User).join(OrganizationMembership).where(
            User.id == user_id, OrganizationMembership.organization_id == organization.id
        )
    )
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )

    if await db.scalar(select(OrganizationMembership.id).where(
        OrganizationMembership.user_id == user.id,
        (OrganizationMembership.organization_id != organization.id) |
        (OrganizationMembership.role == OrganizationRole.OWNER),
    )):
        raise HTTPException(403, "Manage shared accounts and owners through membership controls.")
    changes = user_data.model_dump(exclude_unset=True)
    if user_data.email is not None and str(user_data.email).lower() != user.email.lower():
        raise HTTPException(403, "Email changes require account holder verification.")
    previous_role = user.role
    if user_data.username is not None:
        username = user_data.username.strip()
        duplicate = await db.scalar(
            select(User.id).where(
                func.lower(User.username) == username.lower(),
                User.id != user.id,
            )
        )
        if duplicate:
            raise HTTPException(status_code=409, detail="Username already exists")
        user.username = username
    if "full_name" in changes:
        user.full_name = user_data.full_name
    password_reset = user_data.password is not None
    if password_reset:
        user.password_hash = hash_password(user_data.password)
        user.password_changed_at = datetime.now(timezone.utc)
        user.refresh_tokens = []
    membership_result = await db.execute(select(OrganizationMembership).where(
        OrganizationMembership.user_id == user.id,
        OrganizationMembership.organization_id == organization.id,
    ))
    membership = membership_result.scalar_one()
    role = user.role
    if user_data.role_id is not None:
        role_result = await db.execute(select(Role).where(Role.id == user_data.role_id, Role.is_active.is_(True)))
        role_record = role_result.scalar_one_or_none()
        if not role_record or role_record.name.lower() not in {"admin", "analyst", "viewer"}:
            raise HTTPException(status_code=400, detail="Invalid user role")
        role = UserRole(role_record.name.lower())
    user.role = role
    membership.role = {
        UserRole.ADMIN: OrganizationRole.ADMIN,
        UserRole.ANALYST: OrganizationRole.ANALYST,
        UserRole.VIEWER: OrganizationRole.VIEWER,
    }[role]
    user.updated_at = datetime.now(timezone.utc)
    record_audit_event(
        db,
        action="user.updated",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_user.id,
        actor_name=current_user.username,
        resource_type="user",
        resource_id=user.id,
        details={
            "username": user.username,
            "previous_role": str(getattr(previous_role, "value", previous_role)),
            "new_role": role.value,
            "membership_role": membership.role.value if hasattr(membership.role, "value") else str(membership.role),
            "password_reset": password_reset,
        },
        request=http_request,
    )

    previous_role_value = str(getattr(previous_role, "value", previous_role)).lower()
    if previous_role_value != role.value or password_reset:
        await queue_account_notification(
            db,
            user=user,
            kind="role_changed" if previous_role_value != role.value else "password_changed",
            context={
                "username": user.username,
                "role": role.value,
                "previous_role": previous_role_value,
                "organization_name": organization.name,
                "message": (
                    f"An administrator changed your SentinelWatch role from {previous_role_value} to {role.value}."
                    if previous_role_value != role.value
                    else "An administrator reset your SentinelWatch password."
                ),
                "occurred_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "security_notice": "If you did not expect this change, contact your organization administrator.",
            },
            idempotency_key=(
                f"admin_account_change|{user.id}|{previous_role_value}|{role.value}|"
                f"{datetime.now(timezone.utc).isoformat(timespec='microseconds')}"
            ),
            organization_id=organization.id,
            severity="high",
        )
    await db.commit()
    await db.refresh(user)

    logger.info("user_updated", user_id=user.id, updated_by=current_user.id)

    return UserResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        email_verified_at=user.email_verified_at,
        full_name=user.full_name,
        role=user.role,
        is_active=user.is_active,
        mfa_enabled=user.mfa_enabled,
        created_at=user.created_at,
    )


@router.delete("/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_user(
    user_id: str,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_admin),
    organization: Organization = Depends(get_current_organization),
):
    """Delete user (admin only)."""
    result = await db.execute(
        select(User).join(OrganizationMembership).where(
            User.id == user_id, OrganizationMembership.organization_id == organization.id
        )
    )
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )

    if user.id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete your own account"
        )

    membership_result = await db.execute(select(OrganizationMembership).where(
        OrganizationMembership.user_id == user.id,
        OrganizationMembership.organization_id == organization.id,
    ))
    membership = membership_result.scalar_one()
    if membership.role == OrganizationRole.OWNER:
        raise HTTPException(409, "Transfer ownership first.")
    await db.delete(membership)
    other_memberships = await db.scalar(select(func.count(OrganizationMembership.id)).where(
        OrganizationMembership.user_id == user.id,
        OrganizationMembership.organization_id != organization.id,
    ))
    if not other_memberships:
        user.status = UserStatus.INACTIVE
        user.deleted_at = datetime.now(timezone.utc)
    await queue_email_to_address(
        db,
        to_email=user.email,
        kind="membership_removed",
        category="organization",
        context={
            "organization_name": organization.name,
            "username": user.username,
            "message": f"You were removed from {organization.name}.",
            "occurred_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "security_notice": "If you did not expect this change, contact an organization owner.",
        },
        idempotency_key=f"membership_removed|{organization.id}|{user.id}|{datetime.now(timezone.utc).isoformat(timespec='microseconds')}",
        organization_id=organization.id,
        user_id=user.id,
    )
    record_audit_event(
        db,
        action="user.deleted",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_user.id,
        actor_name=current_user.username,
        resource_type="user",
        resource_id=user.id,
        details={"username": user.username, "account_deactivated": not bool(other_memberships)},
        request=http_request,
    )
    await db.commit()

    logger.info("user_deleted", user_id=user_id, deleted_by=current_user.id)


@router.post("/mfa/setup")
async def setup_mfa(db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Create a pending TOTP secret; it is not enabled until the first code is verified."""
    secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
    current_user.mfa_secret = secret
    current_user.mfa_enabled = False
    await db.commit()
    label = urllib.parse.quote(f"SentinelWatch:{current_user.username}")
    uri = f"otpauth://totp/{label}?secret={secret}&issuer=SentinelWatch&algorithm=SHA1&digits=6&period=30"
    return {"secret": secret, "otpauth_url": uri}


@router.post("/mfa/verify")
async def verify_mfa(body: CodeRequest, db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    if not current_user.mfa_secret or not _valid_totp(current_user.mfa_secret, body.code):
        raise HTTPException(status_code=400, detail="Invalid authenticator code")
    current_user.mfa_enabled = True
    await db.commit()
    audit_log(
        action="auth.mfa_enabled",
        actor_type="user",
        actor_id=current_user.id,
        resource_type="user",
        resource_id=current_user.id,
        result="success",
    )
    return {"mfa_enabled": True}


@router.post("/mfa/disable")
async def disable_mfa(body: CodeRequest, db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    if not current_user.mfa_enabled or not current_user.mfa_secret or not _valid_totp(current_user.mfa_secret, body.code):
        raise HTTPException(status_code=400, detail="Invalid authenticator code")
    current_user.mfa_enabled = False
    current_user.mfa_secret = None
    current_user.mfa_backup_codes = None
    await db.commit()
    audit_log(
        action="auth.mfa_disabled",
        actor_type="user",
        actor_id=current_user.id,
        resource_type="user",
        resource_id=current_user.id,
        result="success",
    )
    return {"mfa_enabled": False}


@router.post("/password/change")
async def change_password(body: PasswordChange, http_request: Request, db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    client_ip, user_agent = _client_context(http_request)
    if not verify_password(body.current_password, current_user.password_hash):
        audit_log(
            action="auth.password_change",
            actor_type="user",
            actor_id=current_user.id,
            resource_type="user",
            resource_id=current_user.id,
            result="failure",
            ip_address=client_ip,
            user_agent=user_agent,
            details={"reason": "current_password_incorrect"},
        )
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    if verify_password(body.new_password, current_user.password_hash):
        raise HTTPException(status_code=400, detail="Choose a different password")
    current_user.password_hash = hash_password(body.new_password)
    current_user.password_changed_at = datetime.now(timezone.utc)
    current_user.refresh_tokens = []
    await queue_account_notification(
        db,
        user=current_user,
        kind="password_changed",
        context={
            "username": current_user.username,
            "message": "Your SentinelWatch password was changed and all active sessions were signed out.",
            "occurred_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "security_notice": "If you did not change your password, reset it immediately and contact an administrator.",
        },
        idempotency_key=f"password_changed|{current_user.id}|{current_user.password_changed_at.isoformat()}",
        organization_id=await resolve_user_org_id(db, current_user.id),
        action_path="/settings",
        severity="high",
    )
    await db.commit()
    audit_log(
        action="auth.password_change",
        actor_type="user",
        actor_id=current_user.id,
        resource_type="user",
        resource_id=current_user.id,
        result="success",
        ip_address=client_ip,
        user_agent=user_agent,
        details={"sessions_revoked": True},
    )
    return {"changed": True, "sessions_revoked": True}


@router.post("/password/forgot", status_code=202)
async def forgot_password(
    body: ForgotPasswordRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Request a password reset link. Always returns the same response."""
    config = get_config()
    email = str(body.email).strip().lower()
    now = int(time.time())
    await mailbox.budget(db, "global", 100, 3600, now)
    await mailbox.budget(db, "sender:" + mailbox.peer(request), 12, 3600, now)
    await mailbox.budget(db, "recipient:" + email, 4, 3600, now)
    await mailbox.budget(db, "password-forgot:recipient:" + email, 4, 3600, now)
    await db.commit()

    user = await db.scalar(select(User).where(func.lower(User.email) == email))
    if user is not None and user.is_active:
        raw, row = await create_one_time_token(
            db,
            purpose="password_reset",
            email=user.email,
            user_id=user.id,
            expires_minutes=config.notifications.password_reset_expire_minutes,
        )
        reset_url = safe_url(config.notifications.frontend_url, "/reset-password", {"token": raw})
        await queue_account_notification(
            db,
            user=user,
            kind="password_reset",
            context={
                "username": user.username,
                "message": (
                    "A password reset was requested for your SentinelWatch account. "
                    f"Use the link below within {config.notifications.password_reset_expire_minutes} minutes. "
                    "The link works only once."
                ),
                "action_url": reset_url,
                "action_label": "Reset password",
                "occurred_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "security_notice": "If you did not request this, ignore this email. Your password has not changed.",
            },
            idempotency_key=f"password_reset|{user.id}|{row.token_hash[:24]}",
            organization_id=await resolve_user_org_id(db, user.id),
            severity="medium",
            in_app_body="A password reset link was sent to your email address.",
        )
        await db.commit()
        logger.info("password_reset_requested", user_id=user.id)
    return {
        "detail": "If that email belongs to an active account, a password reset link has been sent."
    }


@router.post("/password/reset")
async def reset_password(
    body: ResetPasswordRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Consume a single-use reset token and set a new password."""
    now = int(time.time())
    await mailbox.budget(db, "password-reset-attempt:" + mailbox.peer(request), 20, 600, now)
    await db.commit()
    row = await consume_one_time_token(db, purpose="password_reset", raw_token=body.token)
    if row is None:
        raise HTTPException(status_code=400, detail="Invalid or expired reset link.")
    user = await db.get(User, row.user_id) if row.user_id else None
    if user is None or not user.is_active or user.email.lower() != row.email.lower():
        await db.commit()
        raise HTTPException(status_code=400, detail="Invalid or expired reset link.")
    if verify_password(body.new_password, user.password_hash):
        # The reset has not been accepted; roll back the token consumption so
        # the user can retry with a different password from the same link.
        await db.rollback()
        raise HTTPException(status_code=400, detail="Choose a different password")
    user.password_hash = hash_password(body.new_password)
    user.password_changed_at = datetime.now(timezone.utc)
    user.refresh_tokens = []
    user.failed_login_attempts = 0
    user.locked_until = None
    await queue_account_notification(
        db,
        user=user,
        kind="password_changed",
        context={
            "username": user.username,
            "message": "Your SentinelWatch password was reset and all active sessions were signed out.",
            "occurred_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "security_notice": "If you did not reset your password, contact an administrator immediately.",
        },
        idempotency_key=f"password_changed|{user.id}|{user.password_changed_at.isoformat()}",
        organization_id=await resolve_user_org_id(db, user.id),
        action_path="/settings",
        severity="high",
    )
    await db.commit()
    logger.info("password_reset_completed", user_id=user.id)
    return {"reset": True, "detail": "Password updated. Sign in with your new password."}


@router.post("/email/verify/resend", status_code=202)
async def resend_email_verification(
    body: MailRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Send a single-use email verification link to an unverified account."""
    config = get_config()
    email = str(body.email).strip().lower()
    now = int(time.time())
    await mailbox.budget(db, "verify-resend:sender:" + mailbox.peer(request), 12, 3600, now)
    await mailbox.budget(db, "verify-resend:recipient:" + email, 4, 3600, now)
    await db.commit()
    user = await db.scalar(select(User).where(func.lower(User.email) == email))
    if user is not None and user.is_active and user.email_verified_at is None:
        raw, row = await create_one_time_token(
            db,
            purpose="email_verify",
            email=user.email,
            user_id=user.id,
            expires_minutes=config.notifications.email_verify_expire_minutes,
        )
        verify_url = safe_url(config.notifications.frontend_url, "/verify-email", {"token": raw})
        await queue_account_notification(
            db,
            user=user,
            kind="email_verification",
            context={
                "username": user.username,
                "message": (
                    "Verify your email address for SentinelWatch. "
                    f"This link expires in {config.notifications.email_verify_expire_minutes} minutes."
                ),
                "action_url": verify_url,
                "action_label": "Verify email address",
                "occurred_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "security_notice": "If you did not request this, ignore this email.",
            },
            idempotency_key=f"email_verify|{user.id}|{row.token_hash[:24]}",
            organization_id=await resolve_user_org_id(db, user.id),
            severity="medium",
            in_app_body="A new email verification link was requested.",
        )
        await db.commit()
        logger.info("email_verification_requested", user_id=user.id)
    return {"detail": "If that account needs verification, a verification link has been sent."}


@router.post("/email/verify/confirm")
async def confirm_email_verification(
    body: EmailVerificationConfirm,
    db: AsyncSession = Depends(get_db),
):
    email = str(body.email).strip().lower()
    row = await consume_one_time_token(
        db, purpose="email_verify", raw_token=body.token, email=email
    )
    if row is None:
        raise HTTPException(status_code=400, detail="Invalid or expired verification link.")
    user = await db.get(User, row.user_id) if row.user_id else None
    if user is None or not user.is_active or user.email.lower() != email:
        await db.commit()
        raise HTTPException(status_code=400, detail="Invalid or expired verification link.")
    user.email_verified_at = datetime.now(timezone.utc)
    await db.commit()
    logger.info("email_verified", user_id=user.id)
    return {"verified": True}
