"""Typed validation for agent telemetry before it reaches the database.

The ingestion endpoint used to hand raw JSON records to the ORM constructor.
SQLAlchemy accepted what fitted the column types (and SQLite is permissive),
so a record such as ``{"pid": "abc", ...}`` was stored as ``pid = "abc"`` and
later confused the detection engine and the dashboard. This module defines the
ingestion contract explicitly:

* required identity fields per telemetry type,
* numeric ranges and string lengths,
* strict boolean/integer checks (``True`` is not an integer here),
* timestamp parsing where naive values are interpreted as UTC (never local),
* bounded payload size and JSON nesting depth.

Unknown keys are preserved rather than rejected: collectors legitimately add
fields (signatures, config audits, scheduled-task text) that the ingestion
layer either stores in a JSON column or forwards to the detection engine. The
contract therefore validates known fields and bounds everything else, instead
of silently accepting an unbounded blob.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

# Batch envelope limits. A real agent batch is <= 100 records (batching.max_size)
# and each record is far below these per-record values.
MAX_BATCH_RECORDS = 1000
MAX_RECORD_BYTES = 512_000
MAX_JSON_DEPTH = 12
MAX_EXTRA_FIELDS = 200

TELEMETRY_TYPES = ("process", "service", "startup", "eventlog")


class TelemetryValidationError(ValueError):
    """A single telemetry record violated the ingestion contract."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _coerce_datetime(value: Any, field: str) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp, treating naive values as UTC.

    Naive values are only accepted because older agents and fixtures emitted
    them; they are labelled UTC rather than silently interpreted as the
    server's local time.
    """
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise TelemetryValidationError(
                "invalid_timestamp", f"{field} must be ISO-8601"
            ) from exc
    else:
        raise TelemetryValidationError("invalid_timestamp", f"{field} must be a timestamp")
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _json_depth(value: Any, depth: int = 0) -> int:
    if depth > MAX_JSON_DEPTH:
        return depth
    if isinstance(value, dict):
        return max((_json_depth(v, depth + 1) for v in value.values()), default=depth)
    if isinstance(value, list):
        return max((_json_depth(v, depth + 1) for v in value), default=depth)
    return depth


class _Record(BaseModel):
    """Permissive base: unknown collector fields are retained and ignored."""

    model_config = ConfigDict(extra="allow", str_strip_whitespace=True)

    @field_validator("*", mode="before")
    @classmethod
    def _bound_strings(cls, value: Any) -> Any:
        if isinstance(value, str) and len(value) > 262_144:
            raise ValueError("string exceeds maximum length")
        return value


def _reject_boolean_integer(value: Any) -> Any:
    """``True`` is an ``int`` in Python but never a valid PID or event ID."""
    if isinstance(value, bool):
        raise ValueError("must be an integer, not a boolean")
    return value


class ProcessRecord(_Record):
    pid: int = Field(..., ge=0, le=4_194_304)
    ppid: int = Field(..., ge=0, le=4_194_304)
    name: str = Field(..., min_length=1, max_length=255)
    sequence: int = Field(..., ge=0)
    collected_at: Optional[datetime] = None
    observed_at: Optional[datetime] = None
    create_time: Optional[datetime] = None
    terminated_at: Optional[datetime] = None
    exe: Optional[str] = Field(None, max_length=4096)
    username: Optional[str] = Field(None, max_length=255)
    cmdline: Optional[str] = Field(None, max_length=32_768)
    cpu_percent: Optional[float] = Field(None, ge=0.0, le=100.0)
    memory_percent: Optional[float] = Field(None, ge=0.0, le=100.0)
    num_threads: Optional[int] = Field(None, ge=0)
    num_handles: Optional[int] = Field(None, ge=0)
    parent_name: Optional[str] = Field(None, max_length=255)
    parent_exe: Optional[str] = Field(None, max_length=4096)

    _ints = field_validator("pid", "ppid", "sequence", mode="before")(_reject_boolean_integer)


class ServiceRecord(_Record):
    name: str = Field(..., min_length=1, max_length=255)
    status: str = Field(..., min_length=1, max_length=50)
    start_type: str = Field(..., min_length=1, max_length=50)
    sequence: int = Field(..., ge=0)
    collected_at: Optional[datetime] = None
    pid: Optional[int] = Field(None, ge=0)
    display_name: Optional[str] = Field(None, max_length=255)
    description: Optional[str] = Field(None, max_length=1024)
    binary_path: Optional[str] = Field(None, max_length=4096)
    account: Optional[str] = Field(None, max_length=255)

    _ints = field_validator("pid", "sequence", mode="before")(_reject_boolean_integer)


class StartupRecord(_Record):
    source: str = Field(..., min_length=1, max_length=50)
    name: str = Field(..., min_length=1, max_length=255)
    sequence: int = Field(..., ge=0)
    collected_at: Optional[datetime] = None
    command: Optional[str] = Field(None, max_length=4096)
    user_context: Optional[str] = Field(None, max_length=255)
    enabled: bool = True

    _ints = field_validator("sequence", mode="before")(_reject_boolean_integer)


class EventLogRecord(_Record):
    event_id: int = Field(..., ge=0, le=65_535)
    record_id: int = Field(..., ge=0)
    level: str = Field(..., min_length=1, max_length=50)
    computer: str = Field(..., min_length=1, max_length=255)
    sequence: int = Field(..., ge=0)
    event_timestamp: Optional[datetime] = None
    collected_at: Optional[datetime] = None
    source: Optional[str] = Field(None, max_length=255)
    channel: Optional[str] = Field(None, max_length=255)
    message: Optional[str] = Field(None, max_length=65_536)
    raw_xml: Optional[str] = Field(None, max_length=262_144)

    _ints = field_validator("event_id", "record_id", "sequence", mode="before")(
        _reject_boolean_integer
    )


_MODELS = {
    "process": ProcessRecord,
    "service": ServiceRecord,
    "startup": StartupRecord,
    "eventlog": EventLogRecord,
}

_DATETIME_FIELDS = (
    "collected_at",
    "observed_at",
    "create_time",
    "terminated_at",
    "event_timestamp",
    "last_observed",
    "ingested_at",
)


def _check_json_record(record: Dict[str, Any]) -> None:
    try:
        encoded = json.dumps(record, default=str)
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise TelemetryValidationError("unserializable_record", "record is not JSON serializable") from exc
    if len(encoded.encode("utf-8")) > MAX_RECORD_BYTES:
        raise TelemetryValidationError("record_too_large", "record exceeds maximum size")
    if _json_depth(record) > MAX_JSON_DEPTH:
        raise TelemetryValidationError("nested_too_deep", "record nesting exceeds maximum depth")
    if len(record) > MAX_EXTRA_FIELDS:
        raise TelemetryValidationError("too_many_fields", "record has too many fields")


def validate_record(
    telemetry_type: str,
    record: Dict[str, Any],
) -> Tuple[Dict[str, Any], Optional[TelemetryValidationError]]:
    """Validate one record; return ``(cleaned_record, error)``.

    ``cleaned_record`` is the record with canonical timestamps coerced to
    timezone-aware UTC values. On error the record must not be persisted.
    """
    if telemetry_type not in _MODELS:
        return {}, TelemetryValidationError(
            "unsupported_telemetry_type", f"unsupported telemetry type: {telemetry_type}"
        )
    if not isinstance(record, dict):
        return {}, TelemetryValidationError("invalid_record", "record must be an object")

    try:
        _check_json_record(record)
    except TelemetryValidationError as exc:
        return {}, exc

    cleaned = dict(record)
    try:
        for field in _DATETIME_FIELDS:
            if field in cleaned:
                cleaned[field] = _coerce_datetime(cleaned[field], field)
    except TelemetryValidationError as exc:
        return {}, exc

    try:
        model = _MODELS[telemetry_type].model_validate(cleaned)
    except ValidationError as exc:
        first = exc.errors()[0]
        location = ".".join(str(part) for part in first.get("loc", ())) or "record"
        # Never echo the rejected value: command lines can contain credentials.
        return {}, TelemetryValidationError(
            "invalid_field", f"{location}: {first.get('msg', 'invalid value')}"
        )

    # ``extra="allow"`` keeps collector fields; dump back to a plain dict.
    validated = model.model_dump(exclude_none=False)
    # Preserve fields the model itself does not declare (extra keys are kept by
    # model_dump, but this also keeps fields whose value is None from changing
    # the collector's shape).
    for key, value in cleaned.items():
        validated.setdefault(key, value)
    for field in _DATETIME_FIELDS:
        if validated.get(field) is not None:
            validated[field] = _coerce_datetime(validated[field], field)
    return validated, None


# --------------------------------------------------------------------------
# Idempotency fingerprint
# --------------------------------------------------------------------------

# Fields that identify the *logical event* rather than a submission attempt.
# ``collected_at`` distinguishes two snapshots taken at different times, and
# ``sequence`` keeps two otherwise identical rows from the same snapshot
# distinct (startup inventories legitimately contain entries that share a
# source, name and empty command). Both are preserved when the agent retries a
# batch, so retries still deduplicate exactly.
_IDENTITY_FIELDS = {
    "process": ("pid", "name", "collected_at", "sequence"),
    "service": ("name", "status", "start_type", "collected_at", "sequence"),
    "startup": ("source", "name", "command", "collected_at", "sequence"),
    # Event log identity is the Windows record itself, never the agent's
    # per-payload ``sequence``. Re-reading the same record after a restart or
    # checkpoint replay assigns a new sequence and must still deduplicate.
    "eventlog": ("channel", "record_id", "event_id", "event_timestamp"),
}


def compute_dedup_key(telemetry_type: str, agent_id: str, record: Dict[str, Any]) -> str:
    """Return a stable, tenant-scoped fingerprint for one telemetry record.

    The fingerprint is scoped by ``agent_id`` (an agent belongs to exactly one
    organisation), so the same PID/record ID reported by two endpoints or two
    tenants can never suppress the other. Selected identity fields are
    canonicalised to JSON with sorted keys; free-form text such as command
    lines is deliberately not part of process identity because it may be
    redacted differently between retries.
    """
    import hashlib

    identity = {}
    for field in _IDENTITY_FIELDS.get(telemetry_type, ()):
        value = record.get(field)
        if telemetry_type == "eventlog" and field == "channel":
            # Ingestion renames ``channel`` to ``source`` before persistence;
            # accept either spelling so pre- and post-mapping retries match.
            value = value or record.get("source")
        if isinstance(value, datetime):
            value = value.astimezone(timezone.utc).isoformat()
        identity[field] = value
    payload = json.dumps(
        {"type": telemetry_type, "agent": agent_id, "identity": identity},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
