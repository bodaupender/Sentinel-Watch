"""
Agent Communication API endpoints for SentinelWatch Backend.

Implements secure agent-to-backend communication:
- Agent authentication and registration
- Telemetry ingestion
- Configuration distribution
- Heartbeat handling
"""

from typing import Optional, List, Dict, Any
from datetime import datetime, timezone, timedelta
import asyncio
import json
import os
import re
import secrets
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status, Header
from pydantic import BaseModel, Field
from sqlalchemy import DateTime, and_, case, cast, or_, select, update

from ...database import get_db
from ...models import Agent, AgentCredential, EnrollmentToken, EnrollmentTokenStatus, ProcessTelemetry, ServiceTelemetry, StartupInventory, EventLogEntry
from ...models.agent_status import (
    AgentStatus,
    STALE_THRESHOLD_SECONDS,
    normalize_agent_status,
)
from ...models.audit import AuditActorType
from ...config import get_config
from ...auth import decode_token, create_access_token
from ...auth.jwt import AGENT_TOKEN_TYPE
from ...logging import get_logger, audit_log
from ...realtime import publish_organization_update
from ...security.audit import record_audit_event
from ...security.agent_integrity import evaluate_integrity_report, raise_integrity_alerts
from ...notifications.service import notify_endpoint_event, notify_new_alerts
from ...security.config_signing import sign_config as _sign_config, sign_config_ed25519
from ...security.evidence_integrity import compute_evidence_hash
from ...security.mtls import enforce_agent_certificate
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter(prefix="/agent/v1", tags=["agent-communication"])

AGENT_ACCESS_TOKEN_TTL = timedelta(minutes=15)
AGENT_REFRESH_TOKEN_TTL = timedelta(days=90)
# A refresh token rotated by the server stays usable for this short window as
# the *previous* token. Without it, a response lost to a timeout or a crash
# leaves the agent with a token the server no longer knows, and the endpoint
# stays locked out with HTTP 401 until someone repairs it by hand.
AGENT_REFRESH_TOKEN_GRACE_SECONDS = 120

TELEMETRY_MODELS = {
    "process": ProcessTelemetry,
    "service": ServiceTelemetry,
    "startup": StartupInventory,
    "eventlog": EventLogEntry,
}


def _coerce_datetime_fields(record: Dict[str, Any], model) -> Dict[str, Any]:
    """Parse ISO-8601 strings for every ``DateTime`` column of *model*.

    The agent sends datetimes as ISO-8601 strings over JSON. Only three field
    names were converted, so any other timestamp a collector emits (notably
    ``observed_at`` on process records) reached the ORM as a string and every
    process/startup batch failed with "SQLite DateTime type only accepts Python
    datetime and date objects as input". Driving the conversion from the model
    metadata covers every timestamp column, including ones added later.
    """
    if model is None:
        return record
    for column in model.__table__.columns:
        value = record.get(column.name)
        if isinstance(value, str) and isinstance(column.type, DateTime):
            try:
                record[column.name] = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                # Leave the record to be rejected with a validation error rather
                # than storing a value that cannot be interpreted.
                record.pop(column.name, None)
    return record


def _sign_config_for_agent(config_data: dict, version: int) -> str:
    """Sign the config payload and version for agent-side verification.

    When ``config_signing.ed25519_private_key`` (or its file) is configured,
    the result is ``ed25519:<key_id>:<signature>`` and agents verify it with
    the matching public key. Without a signing key the legacy HMAC-SHA256
    hex digest is kept for compatibility with existing tests and deployments.
    """
    payload = {"v": version, "c": config_data}
    signing = get_config().config_signing
    if signing.ed25519_private_key or signing.ed25519_private_key_file:
        return sign_config_ed25519(
            payload,
            signing.ed25519_private_key,
            signing.key_id or "default",
            signing.ed25519_private_key_file,
        )
    secret = get_config().auth.jwt_secret.encode("utf-8")
    return _sign_config(payload, secret)


def _effective_agent_config(agent: Agent) -> tuple[dict, int]:
    """Return endpoint overrides when present, otherwise server defaults."""
    server_config = get_config().agent_config
    if isinstance(agent.assigned_config, dict):
        return agent.assigned_config, agent.config_version
    return server_config.model_dump(), max(agent.config_version, server_config.version)

logger = get_logger(__name__)


def _record_to_telemetry_dict(
    record, telemetry_type: str, extras: Optional[Dict[str, Any]] = None
) -> Optional[Dict[str, Any]]:
    """Convert a DB-orm record to a flat telemetry dict for rule evaluation.

    Normalises collector field names into canonical rule-facing names and
    redacts command-line content so credentials are never stored in alerts.

    ``extras`` carries collector-only fields that have no column in the storage
    model (process signature, service config audit, scheduled-task text) but are
    required by the detection rules that reason about them. Dropping them made
    those rules permanently unevaluable.
    """
    extras = extras or {}
    if record is None:
        return None


    base = {}
    try:
        base = {k: v for k, v in record.__dict__.items() if not k.startswith('_')}
    except (AttributeError, TypeError) as exc:
        logger.debug("telemetry_record_attributes_unavailable", error_type=type(exc).__name__)

    if telemetry_type == "process":
        # Canonicalise names used by process detection rules
        canon: Dict[str, Any] = {
            "source": "process",
            "process_name": base.get("name"),
            "process_exe": base.get("exe"),
            "parent_process_name": base.get("parent_name"),
            "parent_process_exe": base.get("parent_exe"),
            "process_pid": base.get("pid"),
            "process_started": base["create_time"].isoformat() if base.get("create_time") else None,
            "parent_pid": base.get("ppid"),
            "process_username": base.get("username"),
            "process_integrity_level": base.get("integrity_level"),

            "sequence": base.get("sequence"),
        }
        signature = extras.get("signature")
        if isinstance(signature, dict):
            canon["signature"] = signature
            canon["is_signed"] = bool(signature.get("is_signed", False))
        cmdline = base.get("cmdline")
        # Redact common credential tokens from command lines before storing
        if cmdline:
            redacted = cmdline
            for token in ("--password", "-p", "--secret", "token=", "password="):
                redacted = re.sub(re.escape(token) + r"\s*\S+", f"{token} **REDACTED**", redacted, flags=re.IGNORECASE)
            canon["process_cmdline"] = redacted
        else:
            canon["process_cmdline"] = None
        if base.get("exe_sha256"):
            canon["file_hash_sha256"] = base["exe_sha256"]

    elif telemetry_type == "service":
        canon = {
            "source": "service",
            "service_name": base.get("name"),
            "service_display_name": base.get("display_name"),
            "service_binary_path": base.get("binary_path"),
            "service_account": base.get("account"),
            "service_start_type": base.get("start_type"),
            "service_status": base.get("status"),
            "sequence": base.get("sequence"),
        }
        if base.get("exe_sha256"):
            canon["file_hash_sha256"] = base["exe_sha256"]
        bp = base.get("binary_path") or ""
        canon.setdefault("service_binary_directory", os.path.dirname(str(bp)))
        canon["service_signature"] = extras.get("signature")
        config_audit = extras.get("config_audit")
        if isinstance(config_audit, dict):
            canon["config_audit"] = config_audit

    elif telemetry_type == "startup":
        canon = {
            "source": "startup",
            "startup_source": base.get("source"),
            "startup_name": base.get("name"),
            "startup_command": base.get("command"),
            "startup_entry": base.get("name"),
            "startup_executable_path": extras.get("executable_path") or base.get("exe"),
            "startup_user_context": base.get("user_context"),
            "sequence": base.get("sequence"),
        }
        for optional in (
            "task_actions", "task_triggers", "task_conditions", "task_settings",
            "registry_key_path", "working_directory", "wmi_filter", "wmi_consumer",
        ):
            value = extras.get(optional)
            if value:
                if optional == "registry_key_path":
                    canon["startup_registry_key_path"] = value
                elif optional == "working_directory":
                    canon["startup_working_directory"] = value
                else:
                    canon[optional] = value
        if extras.get("run_as_admin") is not None:
            canon["startup_run_as_admin"] = bool(extras.get("run_as_admin"))
        startup_signature = {}
        for key in ("is_signed", "signer_name", "issuer_name", "is_trusted", "verification_error", "signature_verified"):
            if key in extras and extras.get(key) is not None:
                startup_signature[key] = extras.get(key)
        if startup_signature:
            startup_signature.setdefault("signature_verified", False)
            canon["startup_signature"] = startup_signature
        if base.get("exe_sha256"):
            canon["file_hash_sha256"] = base["exe_sha256"]

    elif telemetry_type == "eventlog":
        extracted = base.get("extracted") or {}
        canon = {
            "source": "eventlog",
            "event_log_event_id": base.get("event_id"),
            "event_log_record_id": base.get("record_id"),
            "event_log_source": base.get("source"),
            "event_log_level": base.get("level"),
            "event_log_message": base.get("message"),
            "event_timestamp": base["event_timestamp"].isoformat() if base.get("event_timestamp") else None,
            "sequence": base.get("sequence"),
            "extracted": extracted,
        }
        for key, val in list(extracted.items()):
            canon.setdefault(f"event_{key}", val)

    else:
        canon = {"source": telemetry_type, **base}

    # Carry the multipart snapshot envelope into baseline annotation so a
    # snapshot split across several 100-record HTTP batches seeds one baseline
    # instead of treating the first chunk as the whole inventory.
    if telemetry_type in ("process", "service", "startup"):
        boundary = extras.get("boundary")
        if isinstance(boundary, (tuple, list)) and len(boundary) == 2:
            canon["snapshot_size"] = boundary[0]
            canon["snapshot_slot"] = boundary[1]

    # This dict is stored verbatim as alert evidence in a JSON column, so every
    # value must be JSON-serialisable. Datetimes are emitted as ISO-8601 strings
    # rather than handed to the JSON encoder, which raised TypeError and turned
    # every alert-producing batch into HTTP 500.
    for timestamp_field in ("collected_at", "observed_at"):
        value = base.get(timestamp_field)
        canon[timestamp_field] = value.isoformat() if isinstance(value, datetime) else value
    canon["agent_id"] = base.get("agent_id")
    # Evidence rows display "Type"; carrying the telemetry contract type on
    # every raw record keeps that label truthful for all collectors.
    canon["telemetry_type"] = telemetry_type
    return canon


def agent_credential_is_current(payload: Dict[str, Any], agent: Optional[Agent]) -> bool:
    """Check that a signed agent token still matches the active credential generation."""
    return bool(
        agent is not None
        and agent.deleted_at is None
        and payload.get("type") == "agent"
        and payload.get("sub") == agent.id
        and payload.get("credential_version", 0) == agent.credential_version
    )


# Request/Response models
class AgentRegistrationRequest(BaseModel):
    """Agent registration request from agent."""
    hostname: str
    machine_guid: str
    os_version: str
    agent_version: str
    enrollment_token: str
    csr: Optional[str] = None  # Certificate signing request
    tags: Optional[str] = None


class AgentRegistrationResponse(BaseModel):
    agent_id: str
    agent_token: str
    agent_refresh_token: str
    client_certificate: Optional[str] = None
    ca_certificate: Optional[str] = None
    config: Dict[str, Any]
    config_signature: str
    config_version: int


class HeartbeatRequest(BaseModel):
    """Agent heartbeat request."""
    agent_id: str
    health: Dict[str, Any]
    version: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AgentTokenRefreshRequest(BaseModel):
    refresh_token: str = Field(..., min_length=40, max_length=128)


class AgentTokenRefreshResponse(BaseModel):
    agent_token: str
    agent_refresh_token: str
    expires_in_seconds: int


class HeartbeatResponse(BaseModel):
    config_update_available: bool
    config_version: int
    message: str = "OK"


class TelemetryBatchRequest(BaseModel):
    """Batch telemetry submission from agent."""
    agent_id: str
    telemetry_type: str  # process, service, startup, eventlog
    batch: List[Dict[str, Any]]
    compressed: bool = False
    sequence: int


class TelemetryBatchResponse(BaseModel):
    """Ingestion result.

    ``accepted`` counts records newly persisted, ``duplicates`` counts records
    already stored for this agent (a safe retry), and ``rejected`` counts
    records that violated the telemetry contract. The added fields default to
    zero so older agents that only read ``accepted``/``rejected`` keep working.
    """

    accepted: int
    rejected: int
    alerts_created: int
    next_sequence: int
    received: int = 0
    duplicates: int = 0
    rejected_details: List[Dict[str, Any]] = Field(default_factory=list)


class ConfigPollRequest(BaseModel):
    """Agent configuration poll request."""
    agent_id: str
    current_config_version: int


class ConfigPollResponse(BaseModel):
    config_update_available: bool
    config: Optional[Dict[str, Any]] = None
    config_signature: Optional[str] = None
    config_version: int


class AgentHealthResponse(BaseModel):
    cpu_percent: float
    memory_mb: float
    memory_percent: float
    disk_free_gb: float
    disk_total_gb: float
    network_bytes_sent: int
    network_bytes_recv: int
    queue_depth: int
    batches_created: int = 0
    batches_attempted: int = 0
    batches_sent: int
    batches_failed: int
    batches_retried: int = 0
    events_sent: int
    events_rejected: int
    records_acknowledged: int = 0
    # Additive diagnostics reported by newer agents; defaults keep older
    # stored heartbeats compatible.
    agent_id: Optional[str] = None
    degraded: bool = False
    disk_usage_percent: float = 0
    queue_bytes: int = 0
    records_dropped: int = 0
    network_packets_sent: int = 0
    network_packets_recv: int = 0
    endpoint_uptime_seconds: Optional[float] = None
    boot_time: Optional[str] = None
    collectors: Dict[str, Any] = Field(default_factory=dict)
    collector_capabilities: Dict[str, Any] = Field(default_factory=dict)
    eventlog_channels: Dict[str, Any] = Field(default_factory=dict)
    persistent_queue: Dict[str, Any] = Field(default_factory=dict)
    health_metrics: Dict[str, Any] = Field(default_factory=dict)
    system: Dict[str, Any] = Field(default_factory=dict)
    host: Dict[str, Any] = Field(default_factory=dict)


class ReEnrollmentRequest(BaseModel):
    """Agent re-enrollment request."""
    agent_id: str
    machine_guid: str
    hostname: str
    os_version: str
    agent_version: str
    enrollment_token: str
    csr: Optional[str] = None


class ReEnrollmentResponse(BaseModel):
    agent_id: str
    agent_token: str
    agent_refresh_token: str
    client_certificate: Optional[str] = None
    ca_certificate: Optional[str] = None
    config: Dict[str, Any]
    config_signature: str
    config_version: int


async def get_agent_from_token(db: AsyncSession, token: str) -> Optional[Agent]:
    """Extract agent from authorization token."""
    try:
        # A user access or refresh token must never authenticate an agent.
        payload = decode_token(token, expected_type=AGENT_TOKEN_TYPE)
        agent_id = payload.get("sub")
        if not agent_id:
            return None
        result = await db.execute(select(Agent).where(Agent.id == agent_id, Agent.deleted_at.is_(None)))
        agent = result.scalar_one_or_none()
        if not agent_credential_is_current(payload, agent):
            return None
        return agent
    except Exception:
        return None


def hash_agent_refresh_token(token: str) -> str:
    """Hash an opaque refresh token before storing or querying it."""
    import hashlib

    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _make_agent_access_token(agent: Agent) -> str:
    return create_access_token(
        {
            "sub": agent.id,
            "role": "agent",
            "credential_version": agent.credential_version,
        },
        expires_delta=AGENT_ACCESS_TOKEN_TTL,
        token_type=AGENT_TOKEN_TYPE,
    )


async def _rotate_agent_refresh_token(db: AsyncSession, agent: Agent) -> str:
    """Replace the agent's only refresh token, invalidating any previous value."""
    now = datetime.now(timezone.utc)
    raw_token = secrets.token_urlsafe(48)
    result = await db.execute(
        select(AgentCredential)
        .where(AgentCredential.agent_id == agent.id)
        .with_for_update()
    )
    credential = result.scalar_one_or_none()
    if credential is None:
        credential = AgentCredential(
            agent_id=agent.id,
            token_hash=hash_agent_refresh_token(raw_token),
            credential_version=agent.credential_version,
            expires_at=now + AGENT_REFRESH_TOKEN_TTL,
            created_at=now,
            rotated_at=now,
            revoked_at=None,
        )
        db.add(credential)
    else:
        credential.token_hash = hash_agent_refresh_token(raw_token)
        credential.credential_version = agent.credential_version
        credential.expires_at = now + AGENT_REFRESH_TOKEN_TTL
        credential.rotated_at = now
        credential.revoked_at = None
    return raw_token


@router.post("/token/refresh", response_model=AgentTokenRefreshResponse)
async def refresh_agent_token(
    request: AgentTokenRefreshRequest,
    db: AsyncSession = Depends(get_db),
):
    """Atomically rotate a refresh token and return a short-lived access token."""
    now = datetime.now(timezone.utc)
    old_hash = hash_agent_refresh_token(request.refresh_token)
    result = await db.execute(
        select(AgentCredential, Agent)
        .join(Agent, Agent.id == AgentCredential.agent_id)
        .where(
            or_(
                AgentCredential.token_hash == old_hash,
                and_(
                    AgentCredential.previous_token_hash == old_hash,
                    AgentCredential.previous_token_expires_at > now,
                ),
            ),
            AgentCredential.revoked_at.is_(None),
            AgentCredential.expires_at > now,
            Agent.deleted_at.is_(None),
        )
        .with_for_update()
    )
    row = result.one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or revoked agent refresh token",
        )

    credential, agent = row
    if credential.credential_version != agent.credential_version:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Agent credential has been rotated or revoked",
        )

    new_raw_token = secrets.token_urlsafe(48)
    # Compare against the hash that matched (current or grace token), so a
    # retry that arrives with the previous token still rotates exactly once.
    matched_hash = credential.token_hash
    update_result = await db.execute(
        update(AgentCredential)
        .where(
            AgentCredential.id == credential.id,
            AgentCredential.token_hash == matched_hash,
            AgentCredential.revoked_at.is_(None),
            AgentCredential.expires_at > now,
            AgentCredential.credential_version == agent.credential_version,
        )
        .values(
            token_hash=hash_agent_refresh_token(new_raw_token),
            previous_token_hash=matched_hash,
            previous_token_expires_at=now + timedelta(seconds=AGENT_REFRESH_TOKEN_GRACE_SECONDS),
            expires_at=now + AGENT_REFRESH_TOKEN_TTL,
            rotated_at=now,
        )
        # The row was already loaded and validated above. Letting SQLAlchemy
        # re-evaluate `expires_at > now` in Python fails on SQLite, whose
        # DATETIME columns come back naive and cannot be compared with the
        # timezone-aware `now`. The WHERE clause still runs in SQL, so the
        # rotation remains conditional and single-use.
        .execution_options(synchronize_session=False)
    )
    if update_result.rowcount != 1:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Agent refresh token was already used",
        )

    await db.commit()
    return AgentTokenRefreshResponse(
        agent_token=_make_agent_access_token(agent),
        agent_refresh_token=new_raw_token,
        expires_in_seconds=int(AGENT_ACCESS_TOKEN_TTL.total_seconds()),
    )


async def _resolve_enrollment_token(db: AsyncSession, raw_token: str):
    """Resolve a one-time organization token, or a legacy local-development token."""
    result = await db.execute(
        select(EnrollmentToken)
        .where(EnrollmentToken.token_hash == EnrollmentToken.hash_token(raw_token))
        .with_for_update()
    )
    enrollment = result.scalar_one_or_none()
    if enrollment is not None:
        if not enrollment.is_valid() or not enrollment.organization_id:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired enrollment token")
        return enrollment, enrollment.organization_id

    # Preserve the existing single-organization local installer flow. This configured
    # bootstrap secret can only enroll into the migration's legacy tenant.
    configured_token = get_config().agent_enrollment_token
    if get_config().server.debug and configured_token and secrets.compare_digest(raw_token, configured_token):
        return None, "00000000-0000-4000-8000-000000000001"
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired enrollment token")


async def _consume_enrollment_token(db: AsyncSession, enrollment: EnrollmentToken, agent_id: str) -> None:
    """Atomically redeem an active token so concurrent enrollments cannot exceed max_uses."""
    now = datetime.now(timezone.utc)
    # Normalize expires_at to UTC for comparison.
    # Handles both naive datetimes (from SQLite) and timezone-aware datetimes.
    expires_at = enrollment.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    else:
        # Already timezone-aware: convert to UTC if not already
        expires_at = expires_at.astimezone(timezone.utc)
    statement = (
        update(EnrollmentToken)
        .where(
            EnrollmentToken.id == enrollment.id,
            EnrollmentToken.status == EnrollmentTokenStatus.ACTIVE,
            EnrollmentToken.used_count < EnrollmentToken.max_uses,
            or_(EnrollmentToken.expires_at.is_(None), expires_at > now),
        )
        .values(
            used_count=EnrollmentToken.used_count + 1,
            used_at=now,
            used_by_agent_id=agent_id,
            # PostgreSQL requires a CASE result to be explicitly cast to the
            # native enum column type; SQLite accepts the equivalent VARCHAR.
            status=cast(
                case(
                    (
                    EnrollmentToken.used_count + 1 >= EnrollmentToken.max_uses,
                    EnrollmentTokenStatus.USED,
                ),
                    else_=EnrollmentTokenStatus.ACTIVE,
                ),
                EnrollmentToken.__table__.c.status.type,
            ),
        )
    )
    result = await db.execute(statement)
    if result.rowcount != 1:
        await db.rollback()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid, expired, or redeemed enrollment token")


@router.post("/register", response_model=AgentRegistrationResponse, status_code=status.HTTP_201_CREATED)
async def register_agent(
    request: AgentRegistrationRequest,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Register a new agent endpoint or re-enroll existing."""
    client_ip = http_request.client.host if http_request.client else None
    try:
        enrollment, organization_id = await _resolve_enrollment_token(db, request.enrollment_token)
    except HTTPException:
        audit_log(
            action="agent.register",
            actor_type="agent",
            actor_id=request.machine_guid,
            result="failure",
            ip_address=client_ip or "",
            details={"reason": "invalid_or_expired_enrollment_token", "hostname": request.hostname},
        )
        raise

    # Check if agent already exists by machine_guid
    result = await db.execute(select(Agent).filter(Agent.machine_guid == request.machine_guid))
    existing = result.scalar_one_or_none()
    if existing and existing.organization_id != organization_id:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Endpoint identity is already enrolled")

    # Also check for duplicate hostname with different machine_guid (copied VM scenario)
    hostname_conflict = await db.execute(
        select(Agent).filter(
            Agent.hostname == request.hostname,
            Agent.machine_guid != request.machine_guid,
            Agent.organization_id == organization_id,
            Agent.deleted_at.is_(None)
        )
    )
    conflicting_hostname = hostname_conflict.scalar_one_or_none()

    if existing:
        # Verify hostname consistency
        if existing.hostname != request.hostname:
            logger.warning(
                "hostname_changed",
                agent_id=existing.id,
                old_hostname=existing.hostname,
                new_hostname=request.hostname,
            )

        existing.enrollment_token = None
        existing.hostname = request.hostname
        existing.os_version = request.os_version
        existing.agent_version = request.agent_version
        existing.ip_address = client_ip or existing.ip_address
        existing.last_seen_ip = client_ip or existing.last_seen_ip
        existing.deleted_at = None
        existing.credential_version += 1
        existing.last_seen = datetime.now(timezone.utc)
        # Enrollment is not proof of liveness. The endpoint becomes online only
        # after the first authenticated heartbeat with the new credential.
        existing.last_heartbeat = None
        existing.enrolled_at = datetime.now(timezone.utc)
        existing.status = AgentStatus.PENDING.value
        refresh_token = await _rotate_agent_refresh_token(db, existing)
        if enrollment:
            await _consume_enrollment_token(db, enrollment, existing.id)
        record_audit_event(
            db,
            action="agent.re_enrolled",
            organization_id=existing.organization_id,
            actor_type=AuditActorType.AGENT,
            actor_id=existing.id,
            actor_name=existing.hostname,
            resource_type="agent",
            resource_id=existing.id,
            details={"hostname": request.hostname, "credential_version": existing.credential_version},
            request=http_request,
        )
        await db.commit()
        await db.refresh(existing)
        publish_organization_update(existing.organization_id)
        logger.info("agent_re_enrolled", agent_id=existing.id, hostname=request.hostname)
        audit_log(
            action="agent.enroll",
            actor_type="agent",
            actor_id=existing.id,
            resource_type="agent",
            resource_id=existing.id,
            ip_address=client_ip or "",
            details={"hostname": request.hostname, "mode": "re_enroll"},
        )

        config_data, config_version = _effective_agent_config(existing)
        return AgentRegistrationResponse(
            agent_id=existing.id,
            agent_token=_make_agent_access_token(existing),
            agent_refresh_token=refresh_token,
            client_certificate=None,
            ca_certificate=None,
            config=config_data,
            config_signature=_sign_config_for_agent(config_data, config_version),
            config_version=config_version,
        )

    if conflicting_hostname:
        # Same hostname, different machine_guid - likely a copied VM
        logger.warning(
            "potential_copied_vm_detected",
            existing_agent_id=conflicting_hostname.id,
            existing_machine_guid=conflicting_hostname.machine_guid,
            new_machine_guid=request.machine_guid,
            hostname=request.hostname,
        )
        # Create new agent but log the conflict - backend admin must review
        # We allow registration but mark it for review

    # Create new agent
    agent = Agent(
        hostname=request.hostname,
        machine_guid=request.machine_guid,
        os_version=request.os_version,
        agent_version=request.agent_version,
        organization_id=organization_id,
        enrollment_token=None,
        enrolled_at=datetime.now(timezone.utc),
        ip_address=client_ip,
        last_seen_ip=client_ip,
        tags=request.tags,
        status=AgentStatus.PENDING.value,
        last_seen=datetime.now(timezone.utc),
        last_heartbeat=None,
    )

    db.add(agent)
    await db.flush()
    refresh_token = await _rotate_agent_refresh_token(db, agent)
    if enrollment:
        await _consume_enrollment_token(db, enrollment, agent.id)
    record_audit_event(
        db,
        action="agent.enrolled",
        organization_id=agent.organization_id,
        actor_type=AuditActorType.AGENT,
        actor_id=agent.id,
        actor_name=agent.hostname,
        resource_type="agent",
        resource_id=agent.id,
        details={"hostname": request.hostname, "machine_guid": request.machine_guid},
        request=http_request,
    )
    await db.commit()
    await db.refresh(agent)
    publish_organization_update(agent.organization_id)

    # This local bearer-token flow does not claim to issue an mTLS certificate.
    client_cert = None
    ca_cert = None

    logger.info("agent_registered", agent_id=agent.id, hostname=request.hostname)
    audit_log(
        action="agent.enroll",
        actor_type="agent",
        actor_id=agent.id,
        resource_type="agent",
        resource_id=agent.id,
        ip_address=client_ip or "",
        details={"hostname": request.hostname, "mode": "new"},
    )

    # Return configuration
    config_data, config_version = _effective_agent_config(agent)
    return AgentRegistrationResponse(
        agent_id=agent.id,
        agent_token=_make_agent_access_token(agent),
        agent_refresh_token=refresh_token,
        client_certificate=client_cert,
        ca_certificate=ca_cert,
        config=config_data,
        config_signature=_sign_config_for_agent(config_data, config_version),
        config_version=config_version,
    )


@router.post("/heartbeat", response_model=HeartbeatResponse)
async def agent_heartbeat(
    request: HeartbeatRequest,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    authorization: Optional[str] = Header(None),
):
    """Agent heartbeat endpoint."""
    # Verify agent token
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid authorization header"
        )

    token = authorization[7:]  # Remove "Bearer "
    agent = await get_agent_from_token(db, token)
    if not agent:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired agent token"
        )
    enforce_agent_certificate(http_request, agent)

    # Update agent status. The authenticated heartbeat is the authoritative
    # liveness signal: only this path can mark an endpoint online.
    now = datetime.now(timezone.utc)
    previous_status = normalize_agent_status(getattr(agent, "status", None))
    previous_heartbeat = agent.last_heartbeat
    if previous_heartbeat is not None and previous_heartbeat.tzinfo is None:
        previous_heartbeat = previous_heartbeat.replace(tzinfo=timezone.utc)
    agent.last_seen = now
    agent.last_heartbeat = now
    health_payload = request.health if isinstance(request.health, dict) else {}
    reported_agent_id = health_payload.get("agent_id")
    identity_mismatch = bool(reported_agent_id and str(reported_agent_id) != str(agent.id))
    if identity_mismatch:
        logger.warning(
            "heartbeat_health_identity_mismatch",
            agent_id=agent.id,
            reported_agent_id=str(reported_agent_id),
        )
    collector_capabilities = health_payload.get("collector_capabilities")
    unavailable_collectors = [
        str(name)
        for name, capability in (
            collector_capabilities.items() if isinstance(collector_capabilities, dict) else []
        )
        if isinstance(capability, dict)
        and bool(capability.get("supported"))
        and not bool(capability.get("available"))
    ]
    degraded = (
        bool(health_payload.get("degraded"))
        or identity_mismatch
        or bool(unavailable_collectors)
        or bool(
            health_payload.get("persistent_queue", {}).get("dropped_records")
            if isinstance(health_payload.get("persistent_queue"), dict)
            else False
        )
    )
    agent.status = AgentStatus.DEGRADED.value if degraded else AgentStatus.ONLINE.value
    stale_recovery = bool(
        previous_heartbeat is not None
        and (now - previous_heartbeat).total_seconds() > STALE_THRESHOLD_SECONDS
    )
    if previous_status in (AgentStatus.OFFLINE.value, AgentStatus.DEGRADED.value) or stale_recovery:
        logger.info(
            "agent_connectivity_restored",
            agent_id=agent.id,
            previous_status=previous_status,
            status=agent.status,
        )
    if (previous_status == AgentStatus.OFFLINE.value or stale_recovery) and not degraded:
        await notify_endpoint_event(
            db,
            agent=agent,
            kind="endpoint_recovered",
            severity="info",
            message=f"Endpoint {agent.hostname} is sending authenticated heartbeats again.",
            event_key=now.strftime("%Y-%m-%dT%H:%M"),
        )
    if degraded and previous_status != AgentStatus.DEGRADED.value:
        await notify_endpoint_event(
            db,
            agent=agent,
            kind="agent_health_degraded",
            severity="high",
            message=f"Agent on {agent.hostname} reported degraded health or a dropped telemetry queue.",
            event_key=now.strftime("%Y-%m-%dT%H:%M"),
        )
    collectors = health_payload.get("collectors")
    failed_collectors: list[str] = list(unavailable_collectors)
    failure_states = {"failed", "error", "degraded", "unhealthy"}
    if isinstance(collectors, dict):
        for name, state in collectors.items():
            if isinstance(state, dict) and str(state.get("status", "")).lower() in failure_states:
                failed_collectors.append(str(name))
            elif isinstance(state, str) and state.lower() in failure_states:
                failed_collectors.append(str(name))
    elif isinstance(collectors, list):
        for item in collectors:
            if isinstance(item, dict) and str(item.get("status", "")).lower() in failure_states:
                failed_collectors.append(str(item.get("name") or item.get("collector") or "unknown"))
    if failed_collectors:
        await notify_endpoint_event(
            db,
            agent=agent,
            kind="collector_failure",
            severity="high",
            message=(
                f"Telemetry collectors on {agent.hostname} reported failures: "
                f"{', '.join(sorted(set(failed_collectors))[:10])}."
            ),
            event_key=now.strftime("%Y-%m-%dT%H"),
        )
    client_ip = http_request.client.host if http_request.client else None
    if client_ip:
        agent.ip_address = client_ip
        agent.last_seen_ip = client_ip

    # Tamper detection: compare the reported integrity block with the previous
    # heartbeat and with the agent's own baseline report.
    previous_health = agent.health_data if isinstance(agent.health_data, dict) else None
    findings = evaluate_integrity_report(previous_health, request.health)
    integrity_alerts = [
        {"rule_id": f["rule_id"], "summary": f["summary"], "severity": f["severity"]}
        for f in findings
    ]
    if findings:
        attached_agent = agent
        created = await raise_integrity_alerts(db, agent=attached_agent, findings=findings)
        if created:
            logger.warning(
                "agent_tamper_detected",
                agent_id=agent.id,
                findings=[f["rule_id"] for f in findings],
            )
            audit_log(
                action="agent.tamper_detected",
                actor_type="agent",
                actor_id=agent.id,
                resource_type="agent",
                resource_id=agent.id,
                ip_address=client_ip or "",
                details={"rule_ids": [f["rule_id"] for f in findings]},
            )

    # ``health`` already carries both metric blocks (``health_metrics.session``
    # and ``health_metrics.lifetime``). Store the payload verbatim: the server
    # must never derive lifetime totals from session counters.
    agent.health_data = request.health
    agent.health_alerts = integrity_alerts

    await db.commit()
    publish_organization_update(agent.organization_id)

    # Check if config update needed
    _, config_version = _effective_agent_config(agent)
    config_update = request.health.get("config_version", 0) < config_version

    return HeartbeatResponse(
        config_update_available=config_update,
        config_version=config_version,
    )


@router.post("/telemetry", response_model=TelemetryBatchResponse)
async def submit_telemetry(
    request: TelemetryBatchRequest,
    http_request: Request = None,
    db: AsyncSession = Depends(get_db),
    authorization: Optional[str] = Header(None),
):
    """Receive telemetry batch from agent."""
    # Import telemetry models at function start to avoid scoping issues
    from ...models.telemetry import ProcessTelemetry, ServiceTelemetry, StartupInventory, EventLogEntry

    # Verify agent token
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid authorization header"
        )

    token = authorization[7:]
    agent = await get_agent_from_token(db, token)
    if not agent:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired agent token"
        )
    if request.agent_id != agent.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Agent token cannot submit for another endpoint")
    if http_request is not None:
        enforce_agent_certificate(http_request, agent)

    # Validate telemetry type
    valid_types = ["process", "service", "startup", "eventlog"]
    if request.telemetry_type not in valid_types:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid telemetry type. Must be one of: {valid_types}"
        )

    # The agent transport never compresses telemetry (WP-08) and the request
    # schema accepts only a JSON array of records, so a compressed payload has
    # no defined wire format. Reject it instead of expanding untrusted bytes in
    # memory; the previous zstd branch was unreachable and had no output bound.
    batch = request.batch
    if request.compressed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Compressed telemetry batches are not supported",
        )

    from ...telemetry_validation import (
        MAX_BATCH_RECORDS,
        compute_dedup_key,
        validate_record,
    )

    if len(batch) > MAX_BATCH_RECORDS:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Batch exceeds the maximum of {MAX_BATCH_RECORDS} records",
        )

    from ...storage import controller
    from ...snapshots import prepare, promote
    controller.admit(get_config().retention, agent, request.telemetry_type, len(batch))
    # Serialize before inserting FK children. PostgreSQL NO KEY UPDATE is
    # compatible with FK readers. SQLite serializes writes at the first insert.
    if db.get_bind().dialect.name == "postgresql":
        original_scope = (agent.organization_id, agent.credential_version)
        await db.refresh(agent, with_for_update={"key_share": True})
        if original_scope != (agent.organization_id, agent.credential_version):
            raise HTTPException(status_code=403, detail="Endpoint authorization changed")
        if agent.deleted_at or not agent.organization_id:
            raise HTTPException(status_code=403, detail="Endpoint no longer active")
    ingest_started = asyncio.get_event_loop().time()
    # Insert telemetry records
    received = len(batch)
    accepted = 0
    rejected = 0
    duplicates = 0
    alerts_created = 0
    rejected_details: List[Dict[str, Any]] = []
    accepted_sequences: List[int] = []
    accepted_records: List[Any] = []
    # Collector-only fields consumed by detection rules but not stored in the
    # telemetry tables, keyed by the sequence number of the accepted record.
    detection_extras: Dict[int, Dict[str, Any]] = {}
    # (ORM object, extras, dedup_key)
    pending: List[tuple[Any, Dict[str, Any], str]] = []

    for index, raw_record in enumerate(batch):
        if not isinstance(raw_record, dict):
            rejected += 1
            rejected_details.append({"index": index, "error": "invalid_record"})
            continue

        record = dict(raw_record)
        extras: Dict[str, Any] = {"boundary": (record.get("snapshot_size"), record.get("snapshot_slot"))}
        for collector_field in (
            "signature",
            "config_audit",
            "executable_path",
            "task_actions",
            "task_triggers",
            "task_conditions",
            "task_settings",
            "registry_key_path",
            "working_directory",
            "wmi_filter",
            "wmi_consumer",
            "run_as_admin",
            "is_signed",
            "signer_name",
            "issuer_name",
            "is_trusted",
            "verification_error",
            "signature_verified",
        ):
            if record.get(collector_field) is not None:
                extras[collector_field] = record[collector_field]

        record["agent_id"] = request.agent_id
        record.setdefault("collected_at", datetime.now(timezone.utc))
        record.setdefault("sequence", request.sequence + index)

        # Reject malformed telemetry before it can reach the ORM, the database
        # or the detection engine. A record such as pid="abc" is not stored.
        record, validation_error = validate_record(request.telemetry_type, record)
        if validation_error is not None:
            rejected += 1
            rejected_details.append(
                {
                    "index": index,
                    "error": validation_error.code,
                    "detail": validation_error.message,
                }
            )
            continue

        try:
            prepare(record, request.telemetry_type)
            dedup_key = compute_dedup_key(request.telemetry_type, request.agent_id, record)
            record["dedup_key"] = dedup_key

            if request.telemetry_type == "process":
                hashes = record.pop("hashes", None)
                if isinstance(hashes, dict):
                    record["exe_sha256"] = hashes.get("sha256")
                for collector_only_field in (
                    "memory_vms_bytes",
                    "signature", "collection_error", "is_complete",
                ):
                    record.pop(collector_only_field, None)
                # Preserve parent process fields for detection rules
                if "parent_name" not in record and "parent_process_name" in record:
                    record["parent_name"] = record.pop("parent_process_name")
                if "parent_exe" not in record and "parent_process_exe" in record:
                    record["parent_exe"] = record.pop("parent_process_exe")
                orm_record = ProcessTelemetry(**record)
            elif request.telemetry_type == "service":
                account = record.pop("service_account", None)
                if account is not None:
                    record["account"] = account
                hashes = record.pop("hashes", None)
                if isinstance(hashes, dict):
                    record["exe_sha256"] = hashes.get("sha256")
                for collector_only_field in (
                    "load_order_group", "error_control",
                    "signature", "config_audit", "collection_error", "is_complete",
                ):
                    record.pop(collector_only_field, None)
                orm_record = ServiceTelemetry(**record)
            elif request.telemetry_type == "startup":
                hashes = record.pop("hashes", None)
                if isinstance(hashes, dict):
                    record["exe_sha256"] = hashes.get("sha256")
                for collector_only_field in (
                    "source_key", "arguments", "user_sid", "run_as_admin",
                    "executable_path", "working_directory", "exe_md5",
                    "is_signed", "signer_name", "issuer_name", "is_trusted",
                    "verification_error", "signature_verified", "last_observed",
                    "registry_hive", "registry_key_path", "registry_value_type",
                    "task_triggers", "task_actions", "task_conditions",
                    "task_settings", "wmi_filter", "wmi_consumer",
                    "collection_error", "is_complete",
                ):
                    record.pop(collector_only_field, None)
                orm_record = StartupInventory(**record)
            elif request.telemetry_type == "eventlog":
                record["source"] = record.pop("channel", record.get("source", "unknown"))
                extra_fields = (
                    "provider_name", "provider_guid", "level_value", "task",
                    "opcode", "keywords", "keywords_value", "user_sid",
                    "user_name", "user_domain", "process_id", "process_name",
                    "process_command_line", "parent_process_id",
                    "parent_process_name", "process_hash_sha256", "source_ip",
                    "destination_ip", "source_port", "destination_port",
                    "protocol", "file_path", "file_hash_sha256", "registry_key",
                    "registry_value", "registry_data", "service_name",
                    "service_display_name", "service_binary_path", "service_account",
                    "collection_error", "is_complete",
                )
                extracted = dict(record.get("extracted") or {})
                for field in extra_fields:
                    value = record.pop(field, None)
                    if value is not None:
                        extracted[field] = value
                record["extracted"] = extracted
                orm_record = EventLogEntry(**record)
            else:  # pragma: no cover - guarded by the type check above
                raise ValueError("unsupported telemetry type")
        except Exception as exc:
            # Keep rejected input values (which may contain credentials) out of logs.
            logger.warning("telemetry_record_rejected", error_type=type(exc).__name__)
            rejected += 1
            rejected_details.append({"index": index, "error": "invalid_record"})
            continue

        pending.append((orm_record, extras, dedup_key))

    # One indexed lookup removes records this agent already submitted. The
    # database unique constraint remains the authority for concurrent retries.
    existing_keys: set[str] = set()
    if pending:
        model = TELEMETRY_MODELS[request.telemetry_type]
        keys = [key for _, _, key in pending]
        existing_keys = set(
            (
                await db.execute(
                    select(model.dedup_key).where(
                        model.agent_id == request.agent_id,
                        model.dedup_key.in_(keys),
                    )
                )
            ).scalars().all()
        )

    from sqlalchemy.exc import IntegrityError, InvalidRequestError

    insert_started = asyncio.get_event_loop().time()
    candidates: List[tuple[Any, Dict[str, Any], str]] = []
    for orm_record, extras, dedup_key in pending:
        if dedup_key in existing_keys:
            duplicates += 1
            continue
        candidates.append((orm_record, extras, dedup_key))

    def _accept(orm_record, extras) -> None:
        nonlocal accepted
        accepted += 1
        accepted_sequences.append(orm_record.sequence)
        accepted_records.append(orm_record)
        if extras:
            detection_extras[id(orm_record)] = extras

    if candidates:
        # Common path: insert the batch in one savepoint and one flush. A
        # savepoint per record made SQLite write a journal frame per row
        # (~5.8 s for 500 records, measured by measure_phase7_ingestion.py).
        try:
            async with db.begin_nested():
                for orm_record, _extras, _key in candidates:
                    db.add(orm_record)
                await db.flush()
            for orm_record, extras, _key in candidates:
                _accept(orm_record, extras)
        except IntegrityError:
            # A concurrent writer won the unique constraint for at least one
            # record. Roll back only the batch savepoint, then fall back to
            # one savepoint per record so unaffected records still persist.
            for orm_record, _extras, _key in candidates:
                try:
                    db.expunge(orm_record)
                except InvalidRequestError:
                    pass
            for orm_record, extras, _key in candidates:
                try:
                    async with db.begin_nested():
                        db.add(orm_record)
                        await db.flush()
                    _accept(orm_record, extras)
                except IntegrityError:
                    # A slot collision or other invalid insert is not proof of delivery.
                    if not await db.scalar(select(model.id).where(model.agent_id == request.agent_id,
                                                                  model.dedup_key == _key)):
                        raise HTTPException(409, "Telemetry identity conflict") from None
                    duplicates += 1
                    try:
                        db.expunge(orm_record)
                    except InvalidRequestError:
                        # A nested rollback may already have detached this duplicate.
                        logger.debug("duplicate_telemetry_record_already_detached")

    detect_started = asyncio.get_event_loop().time()
    findings_total = 0
    eval_seconds = 0.0
    annotate_ms = 0.0
    commit_ms = 0.0
    pending_detection_state = None
    detection_state_dirty = False
    notifications_pending = []
    # Run detection engine on accepted records
    if accepted > 0:
        from ...detection_rules.correlation import LEVELS, compute_state_update, fingerprint
        if db.get_bind().dialect.name == "sqlite":
            scope = (agent.organization_id, agent.credential_version)
            await db.refresh(agent, ["detection_state", "organization_id", "credential_version", "deleted_at"])
            if agent.deleted_at or scope != (agent.organization_id, agent.credential_version):
                raise HTTPException(status_code=403, detail="Endpoint authorization changed")
        # Keep the bounded detection state out of the long ingestion
        # transaction. The pure update is computed beside detection and
        # persisted in a short transaction after the main commit, so the
        # agents row is not locked while CPU-heavy rule evaluation runs.
        detection_state_before = dict(agent.detection_state or {})
        # Flush the session to ensure records are persisted before querying
        await db.flush()

        from ...detection_rules import DetectionEngine, ALL_RULES
        from ...detection_rules.baseline import get_baseline_store
        from ...detection_rules.db_rules import load_active_db_rules
        from ...detection_rules.suppression import (
            evaluate_suppressions,
            load_active_suppressions,
        )
        from ...models.alert import Alert, Evidence
        from ...models.audit import AuditActorType, AuditLog

        # Built-in rules ship with the product; database rules belong to the
        # organisation that owns the reporting agent. Without the second set a
        # rule created through the API was stored, listed and editable but never
        # evaluated, so its alerts could never be generated.
        db_rules = await load_active_db_rules(db, agent.organization_id)
        engine = DetectionEngine(ALL_RULES + db_rules, baseline=get_baseline_store())

        # Suppression is tenant scoped and loaded once for the whole batch.
        suppressions = await load_active_suppressions(db, agent.organization_id)

        # Use the objects accepted by this request. Re-selecting them by
        # sequence scanned every telemetry row of the agent (no index on
        # sequence) and took ~16 seconds per 100-record batch, which starved
        # ingestion and grew the agent queue without bound.
        telemetry_records = accepted_records

        # Run detection over the whole snapshot. The baseline must observe every
        # record of the batch before any record is judged "new", otherwise the
        # second process of a snapshot looks familiar only because it followed
        # the first.
        alerts_created = 0
        telemetry_dicts = []
        boundaries = []
        for record in telemetry_records:
            telemetry_dict = _record_to_telemetry_dict(
                record,
                request.telemetry_type,
                detection_extras.get(id(record), {}),
            )
            if not telemetry_dict:
                continue
            boundaries.append(detection_extras.get(id(record), {}).get("boundary", (None, None)))
            telemetry_dicts.append(telemetry_dict)

        # Baseline annotation, correlation-state computation and rule
        # evaluation are pure-Python CPU work. Running them on the event loop
        # blocked /ready, heartbeats and other ingestion requests for seconds
        # per batch; run them in a worker thread while the loop stays
        # responsive. The database session is not touched inside the thread.
        agent_org_id = agent.organization_id
        agent_db_id = agent.id
        telemetry_type = request.telemetry_type

        def _run_detection():
            import time as _time

            annotate_started = _time.perf_counter()
            annotated = engine.annotate_baseline(
                telemetry_dicts, f"{agent_org_id}:{agent_db_id}"
            )
            for item in annotated:
                item["source"] = telemetry_type
            new_state, state_changes, state_dirty = compute_state_update(
                agent_db_id, agent_org_id, detection_state_before, annotated, boundaries
            )
            annotated.extend(state_changes)
            annotate_elapsed = _time.perf_counter() - annotate_started

            eval_elapsed = 0.0
            raw_findings = []
            for telemetry_dict in annotated:
                eval_started = _time.perf_counter()
                results = engine.evaluate(telemetry_dict)
                eval_elapsed += _time.perf_counter() - eval_started
                for result in results:
                    rule = engine.rules.get(result.rule_id)
                    if rule is None:
                        logger.warning(
                            "detection_rule_lookup_failed",
                            rule_id=result.rule_id,
                        )
                        continue
                    raw_findings.append((telemetry_dict, result, rule))
            return (
                raw_findings,
                new_state,
                state_dirty,
                annotate_elapsed,
                eval_elapsed,
            )

        (
            raw_findings,
            pending_detection_state,
            detection_state_dirty,
            annotate_seconds,
            eval_seconds,
        ) = await asyncio.to_thread(_run_detection)
        annotate_ms = annotate_seconds * 1000

        findings = []
        for telemetry_dict, result, rule in raw_findings:
            suppression = evaluate_suppressions(
                suppressions, rule_id=result.rule_id, rule_name=result.rule_name,
                severity=result.severity, agent_id=agent.id, telemetry=telemetry_dict,
            )
            key = fingerprint(agent, result.rule_id, telemetry_dict, suppression)
            findings.append((telemetry_dict, result, rule, suppression, key))

        findings_total = len(findings)
        loop_started = asyncio.get_event_loop().time()
        now_utc = datetime.now(timezone.utc)
        new_alerts: List[Alert] = []
        escalations = {}
        keys = sorted({item[-1] for item in findings})
        active = {}
        for start in range(0, len(keys), 400):
            rows = await db.scalars(
                select(Alert).where(
                    Alert.agent_id == agent.id,
                    Alert.active_fingerprint.in_(keys[start:start + 400]),
                ).with_for_update()
            )
            active.update({row.active_fingerprint: row for row in rows})

        for telemetry_dict, result, rule, suppression, dedup_key_hash in findings:
            existing = active.get(dedup_key_hash)
            seconds = rule.duplicate_window_seconds
            if existing is not None:
                opened = existing.created_at
                if opened.tzinfo is None:
                    opened = opened.replace(tzinfo=timezone.utc)
                statuses = {"suppressed"} if suppression else {"new", "investigating"}
                if (existing.status in statuses and not existing.deleted_at and seconds
                        and opened + timedelta(seconds=seconds) > now_utc):
                    existing.occurrence_count += 1
                    existing.finding_count += 1
                    existing.last_seen = existing.updated_at = now_utc
                    existing.confidence = max(existing.confidence or 0, result.confidence)
                    if LEVELS.index(result.severity) > LEVELS.index(existing.severity):
                        existing.severity = result.severity
                        if not suppression and existing not in new_alerts:
                            escalations[existing.id] = existing
                        # Evidence is one-to-one and immutable. Store only a bounded
                        # escalation summary and a reference to the new observation.
                        existing.escalation = {
                            "severity": result.severity, "confidence": result.confidence,
                            "seen": now_utc.isoformat(), "sequence": telemetry_dict.get("sequence"),
                            "digest": compute_evidence_hash([telemetry_dict]),
                        }
                    continue
                existing.active_fingerprint = None
                await db.flush()

            correlation_id = dedup_key_hash
            alert_id = str(uuid.uuid4())


            evidence_records = [telemetry_dict]
            size_bytes = sum(len(json.dumps(r, default=str).encode()) for r in evidence_records)

            alert = Alert(
                id=alert_id,
                agent_id=request.agent_id,
                rule_id=result.rule_id,
                rule_name=result.rule_name,
                severity=result.severity,
                status="suppressed" if suppression else "new",
                resolution="suppressed" if suppression else None,
                resolution_notes=(
                    f"Suppressed at creation: {suppression.reason}"
                    if suppression
                    else None
                ),
                triage_notes=(
                    f"Suppressed at creation by \"{suppression.name}"
                    f" ({suppression.suppression_id})"
                    if suppression
                    else None
                ),
                mitre_techniques=[result.mitre_technique] if result.mitre_technique else [],
                mitre_tactics=rule.mitre_tactics or [],
                correlation_key=correlation_id,
                correlation_id=correlation_id,
                finding_count=1,
                summary=result.description,
                description=result.description_details or result.description,
                active_fingerprint=dedup_key_hash if seconds else None,
                confidence=result.confidence,
                dedup_key=dedup_key_hash[:16],
                dedup_window_seconds=rule.duplicate_window_seconds,
                created_at=now_utc,
                first_seen=now_utc,
                last_seen=now_utc,
                occurrence_count=1,
            )
            # Both IDs are generated above or below in Python. Let the ORM order
            # the parent and child inserts together, without a per-alert UPDATE.
            db.add(alert)

            evidence = Evidence(
                id=str(uuid.uuid4()),
                alert_id=alert.id,
                telemetry_type=request.telemetry_type,
                raw_records=evidence_records,
                sha256=compute_evidence_hash(evidence_records),
                size_bytes=size_bytes,
            )
            alert.evidence = evidence
            alert.evidence_id = evidence.id

            if suppression is not None:
                # Suppression removes the alert from the "new alert" count; it
                # never discards the finding, its evidence or its audit trail.
                db.add(AuditLog.create(
                    action="alert.suppressed",
                    organization_id=agent.organization_id,
                    actor_type=AuditActorType.SYSTEM,
                    actor_id="detection-engine",
                    actor_name="detection-engine",
                    resource_type="alert",
                    resource_id=alert.id,
                    details={
                        **suppression.to_details(),
                        "rule_id": result.rule_id,
                        "rule_name": result.rule_name,
                        "severity": result.severity,
                        "agent_id": request.agent_id,
                    },
                ))
                logger.info(
                    "alert_suppressed",
                    alert_id=alert.id,
                    rule_id=result.rule_id,
                    suppression_rule_id=suppression.suppression_id,
                )
            else:
                alerts_created += 1
                new_alerts.append(alert)

            if seconds:
                active[dedup_key_hash] = alert
        if findings:
            await db.flush()
        new_alerts.extend(escalations.values())
        # Notification fan-out performs several queries and nested savepoints.
        # Run it after the telemetry/alerts transaction commits so it never
        # holds the ingestion transaction or row locks open.
        notifications_pending = list(new_alerts)

    if accepted and request.telemetry_type in ("process", "service"):
        policy = get_config().retention
        # Compact consecutive identical snapshots whenever storage cleanup is
        # enabled. Gating this on ``not findings_total`` skipped compaction on
        # almost every real endpoint batch (routine low-severity findings),
        # letting duplicate full snapshots grow process/service tables without
        # bound even though new alerts were deduplicated.
        await promote(db, TELEMETRY_MODELS[request.telemetry_type], agent.id, accepted_records,
                      compact=policy.enabled and not policy.dry_run)
    try:
        _commit_started = asyncio.get_event_loop().time()
        await db.commit()
        commit_ms = (asyncio.get_event_loop().time() - _commit_started) * 1000
    except Exception:
        await db.rollback()
        raise

    # Persist derived correlation state only after telemetry/alerts commit, in
    # a short transaction. This avoids holding an agents row update across rule
    # evaluation and alert fan-out, which blocked concurrent heartbeats.
    if accepted > 0 and detection_state_dirty:
        try:
            from sqlalchemy.orm.attributes import flag_modified

            agent.detection_state = pending_detection_state
            flag_modified(agent, "detection_state")
            await db.commit()
        except Exception as exc:
            await db.rollback()
            logger.warning(
                "detection_state_persist_failed",
                error_type=type(exc).__name__,
            )

    if notifications_pending:
        try:
            await notify_new_alerts(
                db, agent=agent, alerts=notifications_pending, hostname=agent.hostname
            )
            await db.commit()
        except Exception as exc:
            try:
                await db.rollback()
            except Exception:
                pass
            logger.warning(
                "alert_notification_commit_failed",
                error_type=type(exc).__name__,
            )

    finished = asyncio.get_event_loop().time()
    if received >= 50 or (finished - ingest_started) > 1.0:
        # Slow-ingestion visibility: shows which phase holds the write lock.
        logger.info(
            "telemetry_ingest_timing",
            telemetry_type=request.telemetry_type,
            received=received,
            accepted=accepted,
            duplicates=duplicates,
            rejected=rejected,
            alerts_created=alerts_created,
            findings=findings_total,
            parse_ms=round((insert_started - ingest_started) * 1000, 1),
            insert_ms=round((detect_started - insert_started) * 1000, 1),
            detect_ms=round((finished - detect_started) * 1000, 1),
            evaluate_ms=round(eval_seconds * 1000, 1),
            annotate_ms=round(annotate_ms, 1),
            alert_loop_ms=round(max(0.0, (finished - commit_ms / 1000.0 - loop_started) * 1000) if accepted > 0 else 0.0, 1),
            commit_ms=round(commit_ms, 1),
            total_ms=round((finished - ingest_started) * 1000, 1),
        )

    if accepted or alerts_created:
        publish_organization_update(agent.organization_id)

    return TelemetryBatchResponse(
        accepted=accepted,
        rejected=rejected,
        alerts_created=alerts_created,
        next_sequence=(max([request.sequence, *accepted_sequences]) + 1),
        received=received,
        duplicates=duplicates,
        rejected_details=rejected_details,
    )


@router.post("/config/poll", response_model=ConfigPollResponse)
async def poll_config(
    request: ConfigPollRequest,
    http_request: Request = None,
    db: AsyncSession = Depends(get_db),
    authorization: Optional[str] = Header(None),
):
    """Agent configuration polling endpoint."""
    # Verify agent token
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid authorization header"
        )

    token = authorization[7:]
    agent = await get_agent_from_token(db, token)
    if not agent:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired agent token"
        )
    if http_request is not None:
        enforce_agent_certificate(http_request, agent)

    # Check if config update available
    current_version = request.current_config_version
    config_data, config_version = _effective_agent_config(agent)

    if current_version < config_version:
        return ConfigPollResponse(
            config_update_available=True,
            config=config_data,
            config_signature=_sign_config_for_agent(config_data, config_version),
            config_version=config_version,
        )

    return ConfigPollResponse(
        config_update_available=False,
        config_version=config_version,
    )


@router.get("/health", response_model=AgentHealthResponse)
async def get_agent_health(
    agent_id: str,
    http_request: Request = None,
    db: AsyncSession = Depends(get_db),
    authorization: Optional[str] = Header(None),
):
    """Get agent health metrics."""
    # Verify agent token
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid authorization header"
        )

    token = authorization[7:]
    agent = await get_agent_from_token(db, token)
    if not agent or agent.id != agent_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    if http_request is not None:
        enforce_agent_certificate(http_request, agent)

    health = agent.health_data or {}
    if not isinstance(health, dict):
        health = {}

    def _dict_field(name: str) -> Dict[str, Any]:
        value = health.get(name)
        return value if isinstance(value, dict) else {}

    return AgentHealthResponse(
        cpu_percent=health.get("cpu_percent", 0),
        memory_mb=health.get("memory_mb", 0),
        memory_percent=health.get("memory_percent", 0),
        disk_free_gb=health.get("disk_free_gb", 0),
        disk_total_gb=health.get("disk_total_gb", 0),
        network_bytes_sent=health.get("network_bytes_sent", 0),
        network_bytes_recv=health.get("network_bytes_recv", 0),
        queue_depth=health.get("queue_depth", 0),
        batches_created=health.get("batches_created", 0),
        batches_attempted=health.get("batches_attempted", 0),
        batches_sent=health.get("batches_sent", 0),
        batches_failed=health.get("batches_failed", 0),
        batches_retried=health.get("batches_retried", 0),
        events_sent=health.get("events_sent", 0),
        events_rejected=health.get("events_rejected", 0),
        records_acknowledged=health.get("records_acknowledged", 0),
        agent_id=health.get("agent_id") or agent.id,
        degraded=bool(health.get("degraded")),
        disk_usage_percent=health.get("disk_usage_percent", 0) or 0,
        queue_bytes=health.get("queue_bytes", 0) or 0,
        records_dropped=health.get("records_dropped", 0) or 0,
        network_packets_sent=health.get("network_packets_sent", 0) or 0,
        network_packets_recv=health.get("network_packets_recv", 0) or 0,
        endpoint_uptime_seconds=health.get("endpoint_uptime_seconds"),
        boot_time=health.get("boot_time"),
        collectors=_dict_field("collectors"),
        collector_capabilities=_dict_field("collector_capabilities"),
        eventlog_channels=_dict_field("eventlog_channels"),
        persistent_queue=_dict_field("persistent_queue"),
        health_metrics=_dict_field("health_metrics"),
        system=_dict_field("system"),
        host=_dict_field("host"),
    )


@router.post("/re-enroll", response_model=ReEnrollmentResponse)
async def re_enroll_agent(
    request: ReEnrollmentRequest,
    db: AsyncSession = Depends(get_db),
):
    """Handle agent re-enrollment (e.g., after VM copy, certificate expiry, etc.)."""
    try:
        enrollment, organization_id = await _resolve_enrollment_token(db, request.enrollment_token)
    except HTTPException:
        audit_log(
            action="agent.re_enroll",
            actor_type="agent",
            actor_id=request.agent_id or request.machine_guid,
            result="failure",
            details={"reason": "invalid_or_expired_enrollment_token"},
        )
        raise

    # Find existing agent by machine_guid
    result = await db.execute(select(Agent).filter(Agent.machine_guid == request.machine_guid))
    existing = result.scalar_one_or_none()

    if not existing:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No agent found with this machine GUID"
        )

    if existing.organization_id != organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No agent found with this enrollment token")

    # Verify the agent_id matches
    if existing.id != request.agent_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Agent ID mismatch: requested {request.agent_id}, found {existing.id}"
        )

    # Verify hostname consistency
    if existing.hostname != request.hostname:
        logger.warning(
            "hostname_changed_on_re_enroll",
            agent_id=existing.id,
            old_hostname=existing.hostname,
            new_hostname=request.hostname,
        )

    # Update agent info
    existing.hostname = request.hostname
    existing.os_version = request.os_version
    existing.agent_version = request.agent_version
    existing.last_seen = datetime.now(timezone.utc)
    existing.last_heartbeat = None
    existing.status = AgentStatus.PENDING.value
    existing.enrolled_at = datetime.now(timezone.utc)
    existing.credential_version += 1
    refresh_token = await _rotate_agent_refresh_token(db, existing)
    if enrollment:
        await _consume_enrollment_token(db, enrollment, existing.id)
    record_audit_event(
        db,
        action="agent.re_enrolled",
        organization_id=existing.organization_id,
        actor_type=AuditActorType.AGENT,
        actor_id=existing.id,
        actor_name=existing.hostname,
        resource_type="agent",
        resource_id=existing.id,
        details={"hostname": request.hostname, "credential_version": existing.credential_version},
    )

    await db.commit()
    await db.refresh(existing)

    # Generate new token
    agent_token = _make_agent_access_token(existing)

    logger.info("agent_re_enrolled", agent_id=existing.id, hostname=request.hostname)
    audit_log(
        action="agent.enroll",
        actor_type="agent",
        actor_id=existing.id,
        resource_type="agent",
        resource_id=existing.id,
        details={"hostname": request.hostname, "mode": "re_enroll"},
    )

    config_data, config_version = _effective_agent_config(existing)
    return ReEnrollmentResponse(
        agent_id=existing.id,
        agent_token=agent_token,
        agent_refresh_token=refresh_token,
        client_certificate=None,
        ca_certificate=None,
        config=config_data,
        config_signature=_sign_config_for_agent(config_data, config_version),
        config_version=config_version,
    )
