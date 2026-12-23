"""Secret redaction for agent logs.

Agent logs can include exception text, headers or configuration fragments.
This processor masks common credential keys and bearer/JWT/password shapes
before any renderer writes the event.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

REDACTED = "[REDACTED]"

_SENSITIVE_KEYS = frozenset({
    "authorization",
    "proxy_authorization",
    "cookie",
    "set_cookie",
    "password",
    "passwd",
    "secret",
    "jwt_secret",
    "mfa_secret",
    "token",
    "access_token",
    "refresh_token",
    "agent_token",
    "agent_refresh_token",
    "enrollment_token",
    "api_key",
    "x_api_key",
    "client_secret",
    "private_key",
    "private_key_pem",
    "credential",
    "credentials",
})

_SENSITIVE_KEY_TOKENS = (
    "authorization",
    "cookie",
    "password",
    "secret",
    "token",
    "api_key",
    "private_key",
    "credential",
)

_PATTERNS = (
    (re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]{8,}=*"), r"\1 [REDACTED]"),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        REDACTED,
    ),
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|token|access_token|refresh_token|"
            r"api[_-]?key|client_secret|jwt_secret|enrollment_token)\b"
            r"(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)"
        ),
        rf"\1\2{REDACTED}",
    ),
    (re.compile(r"(://[^/\s:@]+):([^/\s@]+)@"), r"\1:[REDACTED]@"),
)


def is_sensitive_key(key: str) -> bool:
    normalized = str(key).strip().lower().replace("-", "_")
    if normalized in _SENSITIVE_KEYS:
        return True
    return any(token in normalized for token in _SENSITIVE_KEY_TOKENS)


def redact_text(text: str) -> str:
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
    if depth > 12:
        return REDACTED
    if isinstance(value, str):
        return redact_text(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, Mapping):
        result = {}
        for key, item in value.items():
            if is_sensitive_key(str(key)):
                result[key] = REDACTED if item is not None else None
            else:
                result[key] = redact_value(item, depth=depth + 1)
        return result
    if isinstance(value, (list, tuple, set)):
        return [redact_value(item, depth=depth + 1) for item in value]
    try:
        return redact_text(str(value))
    except Exception:
        return REDACTED


def redact_event(_logger: Any, _method_name: str, event_dict: dict) -> dict:
    try:
        return redact_value(event_dict)
    except Exception:
        safe = {}
        for key, value in list(event_dict.items()):
            safe[key] = REDACTED if is_sensitive_key(str(key)) else redact_text(str(value))
        return safe
