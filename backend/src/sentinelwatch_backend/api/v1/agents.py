"""
Agent/Endpoint API endpoints for SentinelWatch Backend.
"""

from typing import Optional
import secrets
from copy import deepcopy
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status, Query
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import and_, func, desc, asc, or_

from ...database import get_db
from ...models import Agent, Organization, User
from ...models.audit import AuditActorType
from ...models.agent_status import (
    AgentStatus,
    ONLINE_THRESHOLD_SECONDS,
    STALE_THRESHOLD_SECONDS,
    normalize_agent_status,
)
from ...config import get_config
from ...logging import get_logger, audit_log
from ...security.audit import record_audit_event
from ..deps import get_current_user, get_current_organization, get_current_organization_admin
from .agent_communication import _sign_config_for_agent
from ...realtime import publish_organization_update
from sqlalchemy import select

router = APIRouter(prefix="/agents", tags=["agents"])
logger = get_logger(__name__)

# Request/Response models
class AgentRegister(BaseModel):
    hostname: str
    machine_guid: str
    os_version: str
    agent_version: str
    enrollment_token: str
    tags: Optional[str] = None

class AgentResponse(BaseModel):
    id: str
    hostname: str
    machine_guid: str
    os_version: str
    agent_version: str
    ip_address: Optional[str]
    status: str
    last_seen: Optional[datetime]
    last_heartbeat: Optional[datetime]
    config_version: int
    tags: Optional[str]
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class AgentDetailResponse(AgentResponse):
    config_applied_at: Optional[datetime]
    assigned_config: Optional[dict]
    health_data: Optional[dict]
    health_alerts: Optional[list]


class AgentConfigUpdate(BaseModel):
    collection_intervals: Optional[dict] = None
    batching: Optional[dict] = None
    eventlog_channels: Optional[list] = None
    eventlog_event_ids: Optional[list] = None
    process: Optional[dict] = None
    service: Optional[dict] = None
    startup: Optional[dict] = None
    redaction: Optional[dict] = None

    @field_validator("collection_intervals")
    @classmethod
    def validate_collection_intervals(cls, value):
        if value is None:
            return value
        bounds = {
            "process": (3, 300), "service": (5, 3600), "startup": (30, 86400),
            "eventlog": (1, 3600), "health": (5, 3600),
            "heartbeat": (5, 300), "config": (10, 3600),
        }
        unknown = set(value) - bounds.keys()
        if unknown:
            raise ValueError(f"Unsupported collection interval(s): {', '.join(sorted(unknown))}")
        for name, interval in value.items():
            minimum, maximum = bounds[name]
            if isinstance(interval, bool) or not isinstance(interval, int) or not minimum <= interval <= maximum:
                raise ValueError(f"{name} interval must be an integer from {minimum} to {maximum} seconds")
        return value


class AgentConfigResponse(BaseModel):
    collection_intervals: dict
    batching: dict
    eventlog_channels: list
    eventlog_event_ids: list
    process: dict
    service: dict
    startup: dict
    redaction: dict
    config_version: int
    signature: str


def _reported_status(agent: Agent) -> str:
    """Presence derived from verified heartbeat freshness.

    A stored row is never trusted to mean "online" on its own: ``pending`` is
    returned until a valid heartbeat has been recorded, fresh heartbeats map
    to ``online`` (or ``degraded`` when the agent reported impaired
    collection), late heartbeats map to ``degraded`` and older ones to
    ``offline``. Legacy ``ONLINE`` / ``UNREGISTERED`` / ``STALE`` spellings are
    normalised first.
    """
    stored_status = normalize_agent_status(getattr(agent, "status", None))
    if stored_status in (AgentStatus.PENDING.value, AgentStatus.UNREGISTERED.value):
        return AgentStatus.PENDING.value
    if stored_status == AgentStatus.OFFLINE.value:
        return AgentStatus.OFFLINE.value
    heartbeat = agent.last_heartbeat
    if not heartbeat:
        return AgentStatus.OFFLINE.value
    if heartbeat.tzinfo is None:
        heartbeat = heartbeat.replace(tzinfo=timezone.utc)
    age_seconds = (datetime.now(timezone.utc) - heartbeat).total_seconds()
    if stored_status == AgentStatus.UNKNOWN.value and age_seconds <= STALE_THRESHOLD_SECONDS:
        return AgentStatus.UNKNOWN.value
    if age_seconds <= ONLINE_THRESHOLD_SECONDS:
        if stored_status in (AgentStatus.DEGRADED.value, AgentStatus.STALE.value):
            return AgentStatus.DEGRADED.value
        return AgentStatus.ONLINE.value
    if age_seconds <= STALE_THRESHOLD_SECONDS:
        return AgentStatus.DEGRADED.value
    return AgentStatus.OFFLINE.value


def _effective_agent_config(agent: Agent) -> tuple[dict, int]:
    """Return endpoint overrides or the server defaults with a matching version."""
    server_config = get_config().agent_config
    if isinstance(agent.assigned_config, dict):
        return agent.assigned_config, agent.config_version
    return server_config.model_dump(), max(agent.config_version, server_config.version)


@router.post("/register", response_model=AgentResponse, status_code=status.HTTP_201_CREATED)
async def register_agent(
    agent_data: AgentRegister,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    organization: Organization = Depends(get_current_organization_admin),
):
    """Admin-only compatibility registration with the configured enrollment secret."""
    config = get_config()
    if not config.server.debug:
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="Metadata-only registration is disabled. Create an organization enrollment token and enroll the endpoint with the agent.",
        )
    if not config.agent_enrollment_token:
        raise HTTPException(status_code=503, detail="Agent enrollment is not configured")
    if not secrets.compare_digest(agent_data.enrollment_token, config.agent_enrollment_token):
        raise HTTPException(status_code=401, detail="Invalid enrollment token")

    # Check if agent already exists
    result = await db.execute(select(Agent).filter(Agent.machine_guid == agent_data.machine_guid))
    existing = result.scalar_one_or_none()

    client_ip = http_request.client.host if http_request.client else None

    if existing:
        if existing.organization_id != organization.id:
            raise HTTPException(status_code=409, detail="Endpoint identity is already enrolled")
        # Update existing agent
        existing.hostname = agent_data.hostname
        existing.os_version = agent_data.os_version
        existing.agent_version = agent_data.agent_version
        existing.ip_address = client_ip or existing.ip_address
        existing.last_seen_ip = client_ip or existing.last_seen_ip
        existing.enrollment_token = None
        if not existing.last_heartbeat:
            existing.status = AgentStatus.PENDING.value
        await db.commit()
        await db.refresh(existing)
        logger.info("agent_updated", agent_id=existing.id)
        return existing

    # Create new agent
    agent = Agent(
        hostname=agent_data.hostname,
        machine_guid=agent_data.machine_guid,
        agent_version=agent_data.agent_version,
        organization_id=organization.id,
        enrollment_token=None,
        ip_address=client_ip,
        last_seen_ip=client_ip,
        tags=agent_data.tags,
        status=AgentStatus.PENDING.value,
    )
    db.add(agent)
    await db.commit()
    await db.refresh(agent)

    logger.info("agent_registered", agent_id=agent.id, hostname=agent.hostname)
    return agent


@router.get("", response_model=dict)
async def list_agents(
    status_filter: Optional[str] = Query(None, description="Filter by status"),
    search: Optional[str] = Query(None, description="Search hostname"),
    status: Optional[str] = Query(None, description="Status filter used by the UI"),
    page: int = Query(1, ge=1),
    skip: Optional[int] = Query(None, ge=0),
    limit: int = Query(50, ge=1, le=1000),
    sort: str = Query("last_seen", pattern="^(last_seen|hostname|status|os_version)$"),
    order: str = Query("desc", pattern="^(asc|desc)$"),
    db = Depends(get_db),
    current_user: User = Depends(get_current_user),
    organization: Organization = Depends(get_current_organization),
):
    """List registered agents using the UI's paginated response contract."""
    filters = [Agent.organization_id == organization.id, Agent.deleted_at.is_(None)]

    selected_status = (status_filter or status or "").lower()
    now = datetime.now(timezone.utc)
    online_cutoff = now - timedelta(seconds=ONLINE_THRESHOLD_SECONDS)
    stale_cutoff = now - timedelta(seconds=STALE_THRESHOLD_SECONDS)
    # TRIM+LOWER keeps the filter correct against pre-migration rows that may
    # still hold `` ONLINE `` or ``ONLINE`` while the migration is rolling out.
    normalised_status = func.lower(func.trim(Agent.status))
    pending = normalised_status.in_(["pending", "unregistered"])
    active = normalised_status.in_(["online", "degraded", "stale", "unknown"])
    if selected_status == "online":
        filters.extend([normalised_status == "online", Agent.last_heartbeat >= online_cutoff])
    elif selected_status in ("degraded", "stale"):
        filters.extend([
            Agent.last_heartbeat >= stale_cutoff,
            or_(normalised_status.in_(["degraded", "stale"]),
                and_(normalised_status == "online", Agent.last_heartbeat < online_cutoff)),
        ])
    elif selected_status == "unknown":
        filters.extend([normalised_status == "unknown", Agent.last_heartbeat >= stale_cutoff])
    elif selected_status == "offline":
        filters.extend([~pending, or_(~active, Agent.last_heartbeat.is_(None),
                                      Agent.last_heartbeat < stale_cutoff)])
    elif selected_status in ("pending", "unregistered"):
        filters.append(pending)

    if search:
        filters.append(Agent.hostname.ilike(f"%{search}%"))

    total = await db.scalar(select(func.count(Agent.id)).where(*filters)) or 0
    offset = skip if skip is not None else (page - 1) * limit
    sort_column = getattr(Agent, sort)
    # Null ordering differs between SQLite and PostgreSQL (they order NULLs on
    # opposite ends). Pin it so pagination is stable across both engines.
    sort_order = (desc(sort_column) if order == "desc" else asc(sort_column)).nulls_last()
    result = await db.execute(
        select(Agent).where(*filters).order_by(sort_order).offset(offset).limit(limit)
    )
    agents = result.scalars().all()
    data = []
    for agent in agents:
        item = AgentResponse.model_validate(agent, from_attributes=True).model_dump()
        item["status"] = _reported_status(agent)
        data.append(item)
    return {
        "data": data,
        "total": total,
        "page": page if skip is None else offset // limit + 1,
        "page_size": limit,
        "total_pages": max(1, (total + limit - 1) // limit),
    }


@router.get("/{agent_id}", response_model=AgentDetailResponse)
async def get_agent(
    agent_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    organization: Organization = Depends(get_current_organization),
):
    """Get agent details."""
    result = await db.execute(select(Agent).where(
        Agent.id == agent_id, Agent.organization_id == organization.id, Agent.deleted_at.is_(None)
    ))
    agent = result.scalar_one_or_none()
    if not agent:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Agent not found"
        )
    item = AgentDetailResponse.model_validate(agent, from_attributes=True).model_dump()
    item["status"] = _reported_status(agent)
    return item


@router.get("/{agent_id}/config", response_model=AgentConfigResponse)
async def get_agent_config(
    agent_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    organization: Organization = Depends(get_current_organization),
):
    """Get agent configuration."""
    result = await db.execute(select(Agent).where(
        Agent.id == agent_id, Agent.organization_id == organization.id, Agent.deleted_at.is_(None)
    ))
    agent = result.scalar_one_or_none()
    if not agent:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Agent not found"
        )

    agent_config, config_version = _effective_agent_config(agent)

    return AgentConfigResponse(
        collection_intervals=agent_config["collection_intervals"],
        batching=agent_config["batching"],
        eventlog_channels=agent_config["eventlog_channels"],
        eventlog_event_ids=agent_config["eventlog_event_ids"],
        process=agent_config["process"],
        service=agent_config["service"],
        startup=agent_config["startup"],
        redaction=agent_config["redaction"],
        config_version=config_version,
        signature=_sign_config_for_agent(agent_config, config_version),
    )


@router.put("/{agent_id}/config", response_model=AgentConfigResponse)
async def update_agent_config(
    agent_id: str,
    config_update: AgentConfigUpdate,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    organization: Organization = Depends(get_current_organization_admin),
):
    """Update agent configuration."""
    result = await db.execute(select(Agent).where(
        Agent.id == agent_id, Agent.organization_id == organization.id, Agent.deleted_at.is_(None)
    ))
    agent = result.scalar_one_or_none()
    if not agent:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Agent not found"
        )

    # Merge config updates
    current_config, _ = _effective_agent_config(agent)
    updated_config = deepcopy(current_config)

    if config_update.collection_intervals:
        updated_config["collection_intervals"].update(config_update.collection_intervals)
    if config_update.batching:
        updated_config["batching"].update(config_update.batching)
    if config_update.eventlog_channels:
        updated_config["eventlog_channels"] = config_update.eventlog_channels
    if config_update.eventlog_event_ids:
        updated_config["eventlog_event_ids"] = config_update.eventlog_event_ids
    if config_update.process:
        updated_config["process"].update(config_update.process)
    if config_update.service:
        updated_config["service"].update(config_update.service)
    if config_update.startup:
        updated_config["startup"].update(config_update.startup)
    if config_update.redaction:
        updated_config["redaction"].update(config_update.redaction)

    previous_version = agent.config_version
    agent.assigned_config = updated_config
    agent.config_version = max(agent.config_version + 1, get_config().agent_config.version + 1)
    agent.config_applied_at = datetime.now(timezone.utc)
    record_audit_event(
        db,
        action="agent.config_changed",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_user.id,
        actor_name=current_user.username,
        resource_type="agent",
        resource_id=agent.id,
        details={
            "previous_version": previous_version,
            "new_version": agent.config_version,
            "changed_sections": sorted(config_update.model_dump(exclude_none=True).keys()),
        },
        request=http_request,
    )
    await db.commit()

    # Sign the same payload the agent receives at config poll.
    signature = _sign_config_for_agent(updated_config, agent.config_version)

    logger.info("agent_config_updated", agent_id=agent_id, updated_by=current_user.id)
    audit_log(
        action="config.agent.change",
        actor_type="user",
        actor_id=current_user.id,
        resource_type="agent",
        resource_id=agent.id,
        ip_address=http_request.client.host if http_request.client else "",
        details={"config_version": agent.config_version},
    )
    return AgentConfigResponse(
        collection_intervals=updated_config["collection_intervals"],
        batching=updated_config["batching"],
        eventlog_channels=updated_config["eventlog_channels"],
        eventlog_event_ids=updated_config["eventlog_event_ids"],
        process=updated_config["process"],
        service=updated_config["service"],
        startup=updated_config["startup"],
        redaction=updated_config["redaction"],
        config_version=agent.config_version,
        signature=signature,
    )


@router.delete("/{agent_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_agent(
    agent_id: str,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    organization: Organization = Depends(get_current_organization_admin),
):
    """Unenroll agent."""
    result = await db.execute(select(Agent).where(
        Agent.id == agent_id, Agent.organization_id == organization.id, Agent.deleted_at.is_(None)
    ))
    agent = result.scalar_one_or_none()
    if not agent:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Agent not found"
        )

    # Soft delete; bumping credential_version revokes outstanding agent tokens.
    agent.deleted_at = datetime.now(timezone.utc)
    agent.status = "offline"
    agent.credential_version += 1
    record_audit_event(
        db,
        action="agent.revoked",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_user.id,
        actor_name=current_user.username,
        resource_type="agent",
        resource_id=agent.id,
        details={"hostname": agent.hostname, "credential_version": agent.credential_version},
        request=http_request,
    )
    await db.commit()
    publish_organization_update(organization.id)

    logger.info("agent_deleted", agent_id=agent_id, deleted_by=current_user.id)
    audit_log(
        action="agent.revoke",
        actor_type="user",
        actor_id=current_user.id,
        resource_type="agent",
        resource_id=agent_id,
        ip_address=http_request.client.host if http_request.client else "",
        details={"hostname": agent.hostname},
    )


@router.get("/{agent_id}/health", response_model=dict)
async def get_agent_health(
    agent_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    organization: Organization = Depends(get_current_organization),
):
    """Get agent health metrics."""
    result = await db.execute(select(Agent).where(
        Agent.id == agent_id, Agent.organization_id == organization.id, Agent.deleted_at.is_(None)
    ))
    agent = result.scalar_one_or_none()
    if not agent:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Agent not found"
        )

    return agent.health_data or {}


class StartupReview(BaseModel):
    revision: str
    reason: str = Field(min_length=1, max_length=256)


@router.get("/{agent_id}/startup-baseline")
async def review_startup(
    agent_id: str, db: AsyncSession = Depends(get_db),
    organization: Organization = Depends(get_current_organization_admin),
):
    agent = await db.scalar(select(Agent).where(
        Agent.id == agent_id, Agent.organization_id == organization.id, Agent.deleted_at.is_(None)
    ))
    if not agent:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    state = agent.detection_state or {}
    view = state.get("startup", {}) if state.get("org") == organization.id else {}
    return {"revision": view.get("revision"), "observed": view.get("rows", {}),
            "approved": view.get("approved", {}), "pending": bool(view.get("pending"))}


@router.post("/{agent_id}/startup-baseline/approve")
async def approve_startup(
    agent_id: str, review: StartupReview, db: AsyncSession = Depends(get_db),
    organization: Organization = Depends(get_current_organization_admin),
    current_user: User = Depends(get_current_user),
):
    # Compare-and-set on the reviewed version. Acquire the SQLite writer before reading.
    from sqlalchemy import update
    from sqlalchemy.orm.attributes import flag_modified
    filters = (Agent.id == agent_id, Agent.organization_id == organization.id, Agent.deleted_at.is_(None))
    if db.get_bind().dialect.name == "sqlite":
        await db.execute(update(Agent).where(*filters).values(detection_state=Agent.detection_state))
    agent = await db.scalar(select(Agent).where(*filters).with_for_update().execution_options(populate_existing=True))
    if agent is None:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    state = agent.detection_state or {}
    view = state.get("startup", {})
    if (state.get("org") != organization.id or not view.get("rows") or view.get("pending")
            or review.revision != view.get("revision") or not review.reason.strip()):
        raise HTTPException(status_code=409, detail="Review the current complete startup inventory first")
    view["approved"] = {k: row[0] for k, row in view["rows"].items()}
    flag_modified(agent, "detection_state")
    record_audit_event(db, action="startup.approved", organization_id=organization.id,
                       actor_type=AuditActorType.USER, actor_id=current_user.id, actor_name=current_user.username,
                       resource_type="agent", resource_id=agent.id,
                       details={"revision": review.revision, "reason": review.reason})
    await db.commit()
    return {"approved": len(view["approved"])}
