"""
JWT Token handling for SentinelWatch Backend.

Every token this module mints carries a mandatory ``type`` claim and is bound
to the configured issuer. Callers must state the type they expect when
decoding, so:

* a refresh token can never authenticate an API request, and
* an access token can never be exchanged for a new session.

Agent credentials use their own ``type`` value ("agent") because they are a
machine credential with a different subject table and a credential-generation
check; they are not interchangeable with user tokens either.
"""

import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any
from pydantic import BaseModel

import jwt
from jwt.exceptions import PyJWTError

from ..config import get_config


ACCESS_TOKEN_TYPE = "access"
REFRESH_TOKEN_TYPE = "refresh"
AGENT_TOKEN_TYPE = "agent"

# Claims this module owns. Callers cannot set or shadow them through ``data``.
_RESERVED_CLAIMS = frozenset({"exp", "iat", "type", "iss", "jti", "aud"})


class InvalidTokenError(ValueError):
    """Raised for a malformed, expired, wrongly-signed or wrong-type token."""


class TokenData(BaseModel):
    """Decoded token data."""
    sub: str
    role: str
    exp: int
    iat: int
    type: str = "access"


def _encode(
    data: Dict[str, Any],
    expires_delta: timedelta,
    token_type: str,
) -> str:
    """Sign ``data`` with the reserved claims set by this module."""
    config = get_config()
    now = datetime.now(timezone.utc)
    to_encode = {key: value for key, value in data.items() if key not in _RESERVED_CLAIMS}
    to_encode.update({
        "exp": now + expires_delta,
        "iat": now,
        "type": token_type,
        "iss": config.auth.jwt_issuer,
        "aud": config.auth.jwt_audience,
        # Unique id. Without it, two tokens minted for the same subject in the
        # same second carry identical claims and therefore identical bytes
        # (HMAC is deterministic), which makes rotation a no-op and lets a
        # rotated refresh token be replayed.
        "jti": str(uuid.uuid4()),
    })
    return jwt.encode(to_encode, config.auth.jwt_secret, algorithm=config.auth.jwt_algorithm)


def create_access_token(
    data: Dict[str, Any],
    expires_delta: Optional[timedelta] = None,
    token_type: str = ACCESS_TOKEN_TYPE,
) -> str:
    """Create a signed token.

    ``token_type`` defaults to an access token. Agent credentials pass
    ``AGENT_TOKEN_TYPE`` explicitly; nothing else should.
    """
    config = get_config()
    return _encode(
        data,
        expires_delta or timedelta(minutes=config.auth.access_token_expire_minutes),
        token_type,
    )


def create_refresh_token(
    data: Dict[str, Any],
    expires_delta: Optional[timedelta] = None
) -> str:
    """Create a JWT refresh token."""
    config = get_config()
    return _encode(
        data,
        expires_delta or timedelta(days=config.auth.refresh_token_expire_days),
        REFRESH_TOKEN_TYPE,
    )


def decode_token(token: str, *, expected_type: str) -> Dict[str, Any]:
    """Decode a token and require it to be of ``expected_type``.

    Verifies signature, allowed algorithm, expiration, issuer, audience and the
    token type. ``expected_type`` is keyword-only and mandatory so no call site
    can accidentally accept whatever token happens to be presented.
    """
    config = get_config()
    try:
        payload = jwt.decode(
            token,
            config.auth.jwt_secret,
            algorithms=[config.auth.jwt_algorithm],
            issuer=config.auth.jwt_issuer,
            audience=config.auth.jwt_audience,
            options={
                "require_exp": True,
                "require_iat": True,
                "require_sub": True,
                "require_iss": True,
                "require_aud": True,
            },
        )
    except PyJWTError as exc:
        raise InvalidTokenError("Invalid token") from exc

    if payload.get("type") != expected_type:
        raise InvalidTokenError("Unexpected token type")
    return payload


def verify_token(token: str, *, expected_type: str = ACCESS_TOKEN_TYPE) -> bool:
    """Verify if a token is valid for the given type."""
    try:
        decode_token(token, expected_type=expected_type)
        return True
    except ValueError:
        return False


def password_state_micros(changed_at: Optional[datetime]) -> int:
    """Opaque password-change state bound into newly issued access tokens."""
    if changed_at is None:
        return 0
    if changed_at.tzinfo is None:
        changed_at = changed_at.replace(tzinfo=timezone.utc)
    return int(changed_at.timestamp() * 1_000_000)


def access_token_matches_password_state(
    payload: Dict[str, Any],
    password_changed_at: Optional[datetime],
) -> bool:
    """Return False when an access token predates the current password state.

    Tokens minted since Phase 67 carry a ``pwd_ts`` claim with the microsecond
    password-change timestamp, so a token issued before a reset is rejected
    immediately even inside the same clock second. Older tokens without the
    claim fall back to comparing second-granularity ``iat`` with the floored
    change time.
    """
    current_state = password_state_micros(password_changed_at)
    if "pwd_ts" in payload:
        try:
            token_state = int(payload["pwd_ts"])
        except (TypeError, ValueError):
            return False
        return token_state == current_state
    if current_state == 0:
        return True
    if password_changed_at is None:
        return False
    changed_at = password_changed_at
    if changed_at.tzinfo is None:
        changed_at = changed_at.replace(tzinfo=timezone.utc)
    try:
        issued_at = datetime.fromtimestamp(float(payload["iat"]), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return False
    return issued_at >= changed_at.replace(microsecond=0)
