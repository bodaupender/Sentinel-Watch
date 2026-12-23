"""
SentinelWatch Backend Logging Infrastructure.

Structured JSON logging with structlog, configurable output formats,
log rotation, audit logging, and request context binding.
"""

import hashlib
import json
import logging
import logging.handlers
import sys
import threading
from pathlib import Path
from typing import Any, Optional

import structlog
from structlog.types import Processor

from .config import BackendConfig, get_config
from .security.redaction import redact_event, redact_text, sanitize_details


class RedactionFilter(logging.Filter):
    """Mask credential shapes in records written by stdlib loggers."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
            record.msg = redact_text(message)
            record.args = ()
        except Exception:
            record.msg = "[REDACTED]"
            record.args = ()
        return True


def setup_logging(config: Optional[BackendConfig] = None) -> None:
    """Configure structured logging for the backend."""
    if config is None:
        config = get_config()

    log_config = config.logging
    log_file = Path(log_config.file) if log_config.file else None

    # Ensure log directory exists
    if log_file:
        log_file.parent.mkdir(parents=True, exist_ok=True)

    # Configure standard library logging
    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, log_config.level))

    # Clear existing handlers
    root_logger.handlers.clear()

    # Create formatters
    if log_config.format == "json":
        formatter = logging.Formatter(fmt="%(message)s")
    else:
        formatter = logging.Formatter(
            fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

    # Console handler
    redaction_filter = RedactionFilter()
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    console_handler.setLevel(getattr(logging, log_config.level))
    console_handler.addFilter(redaction_filter)
    root_logger.addHandler(console_handler)

    # File handler with rotation
    if log_file:
        file_handler = logging.handlers.RotatingFileHandler(
            log_file,
            maxBytes=log_config.max_size_mb * 1024 * 1024,
            backupCount=log_config.backup_count,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        file_handler.setLevel(getattr(logging, log_config.level))
        file_handler.addFilter(redaction_filter)
        root_logger.addHandler(file_handler)

    # Configure structlog
    processors: list[Processor] = [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.StackInfoRenderer(),
        structlog.dev.set_exc_info,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
    ]

    if log_config.structured:
        processors.append(structlog.processors.dict_tracebacks)
    # Redact after tracebacks are materialised so exception text is masked too.
    processors.append(redact_event)
    if log_config.structured:
        processors.append(structlog.processors.JSONRenderer())
    else:
        processors.append(structlog.dev.ConsoleRenderer(colors=False))

    structlog.configure(
        processors=processors,
        wrapper_class=structlog.make_filtering_bound_logger(
            getattr(logging, log_config.level)
        ),
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )


def setup_audit_logging(config: Optional[BackendConfig] = None) -> logging.Logger:
    """Configure separate audit logger."""
    if config is None:
        config = get_config()

    audit_config = config.audit
    if not audit_config.enabled:
        # Return a no-op logger
        logger = logging.getLogger("sentinelwatch.audit")
        logger.addHandler(logging.NullHandler())
        logger.setLevel(logging.CRITICAL + 1)
        return logger

    audit_file = Path(audit_config.file)
    audit_file.parent.mkdir(parents=True, exist_ok=True)

    audit_logger = logging.getLogger("sentinelwatch.audit")
    audit_logger.setLevel(logging.INFO)
    audit_logger.handlers.clear()
    audit_logger.propagate = False

    # JSON formatter for audit logs
    formatter = logging.Formatter(fmt="%(message)s")

    file_handler = logging.handlers.RotatingFileHandler(
        audit_file,
        maxBytes=audit_config.max_size_mb * 1024 * 1024,
        backupCount=audit_config.backup_count,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)
    file_handler.addFilter(RedactionFilter())
    audit_logger.addHandler(file_handler)

    # A new audit file starts a new chain; entries carry prev_hash/entry_hash.
    reset_audit_chain()

    return audit_logger


def get_logger(name: str) -> structlog.BoundLogger:
    """Get a structured logger instance."""
    return structlog.get_logger(name)


def get_audit_logger() -> logging.Logger:
    """Get the audit logger instance."""
    return logging.getLogger("sentinelwatch.audit")


class LoggerMixin:
    """Mixin to add structured logging to classes."""

    @property
    def logger(self) -> structlog.BoundLogger:
        if not hasattr(self, "_logger"):
            self._logger = get_logger(self.__class__.__module__ + "." + self.__class__.__name__)
        return self._logger


def bind_context(**kwargs: Any) -> None:
    """Bind context variables to current logging context."""
    structlog.contextvars.bind_contextvars(**kwargs)


def unbind_context(*keys: str) -> None:
    """Unbind context variables."""
    structlog.contextvars.unbind_contextvars(*keys)


def clear_context() -> None:
    """Clear all context variables."""
    structlog.contextvars.clear_contextvars()


# Context managers for structured logging
class LogContext:
    """Context manager for temporary log context."""

    def __init__(self, **kwargs: Any):
        self.kwargs = kwargs
        self.previous: dict[str, Any] = {}

    def __enter__(self) -> "LogContext":
        self.previous = structlog.contextvars.get_contextvars().copy()
        bind_context(**self.kwargs)
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        clear_context()
        for key, value in self.previous.items():
            structlog.contextvars.bind_contextvars(**{key: value})


# Request context binding (for FastAPI middleware)
def bind_request_context(
    request_id: str,
    method: str,
    path: str,
    client_ip: str,
    user_agent: str = "",
    user_id: str = "",
) -> None:
    """Bind request context for logging."""
    bind_context(
        request_id=request_id,
        http_method=method,
        http_path=path,
        client_ip=client_ip,
        user_agent=user_agent,
        user_id=user_id,
    )


# Audit logging helpers
_audit_chain_lock = threading.Lock()
_audit_chain_path: Optional[str] = None
_audit_last_hash: Optional[str] = None


def _canonical_audit_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def compute_audit_entry_hash(entry: dict) -> str:
    """SHA-256 over the canonical entry excluding its own ``entry_hash``."""
    material = {key: value for key, value in entry.items() if key != "entry_hash"}
    return hashlib.sha256(_canonical_audit_json(material).encode("utf-8")).hexdigest()


def reset_audit_chain(last_hash: Optional[str] = None) -> None:
    """Reset in-process chain state (used at startup and by tests)."""
    global _audit_chain_path, _audit_last_hash
    with _audit_chain_lock:
        _audit_chain_path = None
        _audit_last_hash = last_hash


def _audit_file_path() -> Optional[str]:
    for handler in get_audit_logger().handlers:
        path = getattr(handler, "baseFilename", None)
        if path:
            return str(path)
    return None


def load_last_audit_hash(path: Optional[str]) -> Optional[str]:
    """Return the last valid entry hash in an audit file, or None."""
    if not path:
        return None
    try:
        last_line = ""
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.strip():
                    last_line = line.strip()
        if not last_line:
            return None
        entry = json.loads(last_line)
        stored = entry.get("entry_hash")
        if isinstance(stored, str) and stored == compute_audit_entry_hash(entry):
            return stored
    except Exception:
        return None
    return None


def verify_audit_log_file(path: str) -> dict:
    """Verify the hash chain of an audit JSONL file.

    Returns ``{"valid", "entries", "failures"}``. Any modified, deleted,
    reordered or non-JSON line breaks the chain at that point.
    """
    failures: list[str] = []
    entries = 0
    expected_prev = ""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except OSError as exc:
        return {"valid": False, "entries": 0, "failures": [f"unreadable: {exc}"]}
    for line_number, raw in enumerate(lines, start=1):
        if not raw.strip():
            continue
        entries += 1
        try:
            entry = json.loads(raw)
        except json.JSONDecodeError:
            failures.append(f"line {line_number}: invalid JSON")
            continue
        if not isinstance(entry, dict):
            failures.append(f"line {line_number}: not an object")
            continue
        stored = entry.get("entry_hash")
        if entry.get("prev_hash", "") != expected_prev:
            failures.append(f"line {line_number}: prev_hash mismatch")
        if stored != compute_audit_entry_hash(entry):
            failures.append(f"line {line_number}: entry_hash mismatch")
        expected_prev = stored if isinstance(stored, str) else ""
    return {"valid": not failures and entries > 0, "entries": entries, "failures": failures}


def audit_log(
    action: str,
    actor_type: str,
    actor_id: str,
    resource_type: str = "",
    resource_id: str = "",
    details: dict | None = None,
    ip_address: str = "",
    user_agent: str = "",
    result: str = "success",
) -> None:
    """Log a redacted, hash-chained audit event.

    Each entry carries ``prev_hash`` (the previous entry's digest, or an empty
    string for the first entry) and ``entry_hash``. The chain makes changes to
    the audit file detectable with ``verify_audit_log_file``.
    """
    from datetime import datetime, timezone
    import uuid

    global _audit_chain_path, _audit_last_hash

    audit_logger = get_audit_logger()

    entry = {
        "id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "actor_type": actor_type,
        "actor_id": actor_id,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "details": sanitize_details(details or {}),
        "ip_address": ip_address,
        "user_agent": user_agent,
        "result": result,
    }

    with _audit_chain_lock:
        path = _audit_file_path()
        if path != _audit_chain_path:
            _audit_chain_path = path
            _audit_last_hash = load_last_audit_hash(path)
        entry["prev_hash"] = _audit_last_hash or ""
        entry["entry_hash"] = compute_audit_entry_hash(entry)
        try:
            audit_logger.info(_canonical_audit_json(entry))
            _audit_last_hash = entry["entry_hash"]
        except Exception:
            # A logging failure must not silently disable a security action;
            # callers proceed, and the error is visible on stderr.
            print("audit_log_write_failed", file=sys.stderr)


def audit_login(user_id: str, ip: str, user_agent: str, success: bool) -> None:
    """Log authentication event."""
    audit_log(
        action="auth.login",
        actor_type="user",
        actor_id=user_id,
        ip_address=ip,
        user_agent=user_agent,
        result="success" if success else "failure",
    )


def audit_agent_register(agent_id: str, ip: str, success: bool) -> None:
    """Log agent registration event."""
    audit_log(
        action="agent.register",
        actor_type="agent",
        actor_id=agent_id,
        ip_address=ip,
        result="success" if success else "failure",
    )


def audit_alert_action(alert_id: str, user_id: str, action: str, ip: str) -> None:
    """Log alert triage action."""
    audit_log(
        action=f"alert.{action}",
        actor_type="user",
        actor_id=user_id,
        resource_type="alert",
        resource_id=alert_id,
        ip_address=ip,
        result="success",
    )


def audit_rule_change(rule_id: str, user_id: str, action: str, ip: str) -> None:
    """Log detection rule change."""
    audit_log(
        action=f"rule.{action}",
        actor_type="user",
        actor_id=user_id,
        resource_type="rule",
        resource_id=rule_id,
        ip_address=ip,
        result="success",
    )


def audit_config_change(user_id: str, config_type: str, ip: str) -> None:
    """Log configuration change."""
    audit_log(
        action=f"config.{config_type}.change",
        actor_type="user",
        actor_id=user_id,
        resource_type="config",
        resource_id=config_type,
        ip_address=ip,
        result="success",
    )
