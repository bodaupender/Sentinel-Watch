"""Secret redaction for structured logs, audit details and error payloads.

Log lines and audit entries must never carry credentials. This module masks
well-known sensitive keys and common secret shapes (bearer tokens, JWTs,
``password=...`` pairs and URL userinfo) before any renderer sees the event.

The functions never raise on unusual input: redaction failure must not break
request handling, and returning the original value could leak a secret. On an
unexpected value type the value is stringified and passed through the text
patterns.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_TOKENS = (
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "jwt",
    "private_key",
    "credential",
    "session_id",
    "x-api-key",
)

_SENSITIVE_KEYS = frozenset({
    "authorization",
    "proxy_authorization",
    "cookie",
    "set_cookie",
    "password",
    "passwd",
    "current_password",
    "verification_code",
    "new_password",
    "password_hash",
    "secret",
    "jwt_secret",
    "mfa_secret",
    "enrollment_token",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "x_api_key",
    "client_secret",
    "private_key",
    "private_key_pem",
    "signing_key",
    "agent_token",
    "agent_refresh_token",
    "credential",
    "credentials",
})

_PATTERNS = (
    # Authorization header values (Bearer / Basic).
    (re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]{8,}=*"), r"\1 [REDACTED]"),
    # Three-part compact JWTs.
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        REDACTED,
    ),
    # key=value / key: value pairs with a sensitive key name.
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|token|access_token|refresh_token|"
            r"api[_-]?key|client_secret|jwt_secret|enrollment_token)\b"
            r"(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)"
        ),
        rf"\1\2{REDACTED}",
    ),
    # Credentials embedded in a URL: scheme://user:password@host
    (re.compile(r"(://[^/\s:@]+):([^/\s@]+)@"), r"\1:[REDACTED]@"),
)


def _normalize_key(key: str) -> str:
    return str(key).strip().lower().replace("-", "_")


def is_sensitive_key(key: str) -> bool:
    normalized = _normalize_key(key)
    if normalized in _SENSITIVE_KEYS:
        return True
    return any(token.replace("-", "_") in normalized for token in _SENSITIVE_KEY_TOKENS)


def redact_text(text: str) -> str:
    """Mask credential shapes inside a free-form string."""
    if not isinstance(text, str) or not text:
        return text
    try:
        result = text
        for pattern, replacement in _PATTERNS:
            result = pattern.sub(replacement, result)
        return result
    except Exception:
        return REDACTED


def redact_value(value: Any, *, depth: int = 0) -> Any:
    """Recursively redact mappings and sequences."""
    if depth > 12:
        return REDACTED
    if isinstance(value, str):
        return redact_text(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, Mapping):
        redacted = {}
        for key, item in value.items():
            if is_sensitive_key(str(key)):
                redacted[key] = REDACTED if item is not None else None
            else:
                redacted[key] = redact_value(item, depth=depth + 1)
        return redacted
    if isinstance(value, (list, tuple, set)):
        return [redact_value(item, depth=depth + 1) for item in value]
    try:
        return redact_text(str(value))
    except Exception:
        return REDACTED


def sanitize_details(details: Any) -> Any:
    """Return a JSON-safe, redacted copy of audit details."""
    return redact_value(details)


def redact_event(_logger: Any, _method_name: str, event_dict: dict) -> dict:
    """structlog processor that redacts both keys and free-form values."""
    try:
        return redact_value(event_dict)
    except Exception:
        safe = {}
        for key, value in list(event_dict.items()):
            safe[key] = REDACTED if is_sensitive_key(str(key)) else redact_text(str(value))
        return safe
