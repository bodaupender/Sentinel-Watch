"""
Alert Lifecycle API endpoints for SentinelWatch Backend.

Implements alert lifecycle: NEW → TRIAGED → INVESTIGATING → RESOLVED
"""

from typing import Optional, List
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import func, desc, or_, select

from ...database import get_db
from ...models import Alert, Evidence, Agent, User, AuditLog, Organization
from ...models.audit import AuditActorType, AuditResult
from ..deps import get_current_analyst, get_current_organization
from ...logging import get_logger
from ...security.audit import record_audit_event
from ...security.evidence_integrity import verify_evidence_integrity
from ...realtime import publish_organization_update
from ...notifications.service import notify_org_security_event, notify_user_in_org

logger = get_logger(__name__)

router = APIRouter(prefix="/alerts", tags=["alerts"])


async def _check_assignment(db, organization, assignee):
    if assignee is None:
        return
    from ...models.organization import OrganizationMembership, OrganizationRole
    from ...models.user import UserStatus
    matches = (await db.scalars(
        select(User.id).join(OrganizationMembership, OrganizationMembership.user_id == User.id)
        .where(OrganizationMembership.organization_id == organization.id,
               OrganizationMembership.role.in_([OrganizationRole.OWNER, OrganizationRole.ADMIN, OrganizationRole.ANALYST]),
               User.status == UserStatus.ACTIVE,
               or_(User.username == assignee, User.email == assignee))
    )).all()
    if len(matches) != 1:
        raise HTTPException(status_code=422, detail="Select an active analyst in this organization")


def _organization_agents(organization_id: str):
    return select(Agent.id).where(Agent.organization_id == organization_id, Agent.deleted_at.is_(None))

# Request/Response models
class AlertResponse(BaseModel):
    id: str
    agent_id: str
    rule_id: Optional[str]
    rule_name: Optional[str]
    severity: str
    status: str
    mitre_techniques: Optional[list]
    mitre_tactics: Optional[list]
    correlation_key: Optional[str]
    finding_count: int
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    escalation: Optional[dict] = None
    confidence: Optional[float] = None
    occurrence_count: int = 1
    summary: str
    description: Optional[str]
    evidence_id: Optional[str]
    assignee: Optional[str]
    triage_notes: Optional[str]
    triaged_at: Optional[datetime]
    resolution: Optional[str]
    resolution_notes: Optional[str]
    resolved_at: Optional[datetime]
    resolved_by: Optional[str]
    evidence_pinned: bool = False
    created_at: datetime
    updated_at: datetime
    agent_hostname: Optional[str] = None

    class Config:
        from_attributes = True


class AlertListResponse(BaseModel):
    """Paginated alert list.

    The dashboard reads ``data``/``total``/``page``/``page_size``/``total_pages``
    here, exactly as it does for ``/agents`` and ``/audit``. Returning a bare
    array made every alert list render "Alerts (0)" even while the stats
    endpoint reported thousands of alerts.
    """

    data: List[AlertResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class AlertEvidenceResponse(BaseModel):
    id: str
    alert_id: str
    telemetry_type: str
    raw_records: list
    process_tree: Optional[list]
    network_connections: Optional[list]
    file_hashes: Optional[dict]
    threat_intel: Optional[dict]
    collected_at: datetime
    size_bytes: int
    sha256: Optional[str] = None
    integrity_verified: Optional[bool] = None
    integrity_status: str = "legacy_unverified"

    class Config:
        from_attributes = True


class AlertTriageRequest(BaseModel):
    status: str
    assignee: Optional[str] = None
    notes: Optional[str] = None


class AlertResolveRequest(BaseModel):
    resolution: str
    notes: Optional[str] = None


class BulkTriageRequest(BaseModel):
    alert_ids: List[str]
    status: str
    assignee: Optional[str] = None
    notes: Optional[str] = None


@router.get("", response_model=AlertListResponse)
async def list_alerts(
    agent_id: Optional[str] = Query(None),
    status_filter: Optional[str] = Query(None, description="Filter by alert status"),
    # The same filter is also addressed as ?status=...; without this alias such a
    # request was silently unfiltered and returned every alert.
    status_query: Optional[str] = Query(None, alias="status", description="Filter by alert status"),
    severity: Optional[str] = Query(None),
    rule_id: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    start_time: Optional[datetime] = Query(None),
    end_time: Optional[datetime] = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    page: int = Query(1, ge=1, description="1-based page number; overrides skip when > 1"),
    sort: str = Query("created_at", pattern="^(created_at|severity|status)$"),
    order: str = Query("desc", pattern="^(asc|desc)$"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    filters = [Alert.deleted_at.is_(None), Alert.agent_id.in_(_organization_agents(organization.id))]
    if agent_id: filters.append(Alert.agent_id == agent_id)
    requested_status = status_filter or status_query
    if requested_status: filters.append(Alert.status == requested_status)
    if severity: filters.append(Alert.severity == severity)
    if rule_id: filters.append(Alert.rule_id == rule_id)
    if search:
        term = f"%{search}%"
        filters.append(or_(Alert.summary.ilike(term), Alert.description.ilike(term), Alert.rule_name.ilike(term)))
    if start_time: filters.append(Alert.created_at >= start_time)
    if end_time: filters.append(Alert.created_at <= end_time)
    sort_column = getattr(Alert, sort)
    ordering = desc(sort_column) if order == "desc" else sort_column.asc()
    offset = (page - 1) * limit if page > 1 else skip
    rows = (await db.execute(
        select(Alert, Agent.hostname).outerjoin(Agent, Alert.agent_id == Agent.id)
        .where(*filters).order_by(ordering).offset(offset).limit(limit)
    )).all()
    response = []
    for alert, hostname in rows:
        data = AlertResponse.model_validate(alert, from_attributes=True).model_dump()
        data["agent_hostname"] = hostname
        response.append(AlertResponse(**data))
    total = (await db.execute(
        select(func.count()).select_from(Alert).where(*filters)
    )).scalar_one()
    return AlertListResponse(
        data=response,
        total=total,
        page=(offset // limit) + 1,
        page_size=limit,
        total_pages=max(1, -(-total // limit)),
    )


@router.get("/{alert_id}", response_model=AlertResponse)
async def get_alert(
    alert_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """Get alert details."""
    alert = (await db.execute(select(Alert).where(Alert.id == alert_id, Alert.deleted_at.is_(None), Alert.agent_id.in_(_organization_agents(organization.id))))).scalar_one_or_none()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )

    # The list endpoint resolves the endpoint hostname; the detail page showed
    # "Agent: Unknown" without it.
    hostname = (await db.execute(
        select(Agent.hostname).where(Agent.id == alert.agent_id)
    )).scalar_one_or_none()
    return AlertResponse.model_validate(alert, from_attributes=True).model_copy(
        update={"agent_hostname": hostname}
    )


@router.get("/{alert_id}/evidence", response_model=AlertEvidenceResponse)
async def get_alert_evidence(
    alert_id: str,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """Get evidence for an alert with an integrity verification result."""
    alert = (await db.execute(select(Alert).where(Alert.id == alert_id, Alert.deleted_at.is_(None), Alert.agent_id.in_(_organization_agents(organization.id))))).scalar_one_or_none()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )

    if not alert.evidence_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No evidence found for this alert"
        )

    evidence = (await db.execute(select(Evidence).where(Evidence.id == alert.evidence_id))).scalar_one_or_none()
    if not evidence:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence not found"
        )

    verified, integrity_status = verify_evidence_integrity(evidence.raw_records, evidence.sha256)
    audit_result = AuditResult.FAILURE if verified is False else AuditResult.SUCCESS
    if verified is False:
        logger.warning(
            "evidence_integrity_failure",
            alert_id=alert.id,
            evidence_id=evidence.id,
            integrity_status=integrity_status,
        )
    record_audit_event(
        db,
        action="evidence.accessed",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=getattr(current_user, "id", None),
        actor_name=getattr(current_user, "username", None),
        resource_type="evidence",
        resource_id=evidence.id,
        details={
            "alert_id": alert.id,
            "integrity_verified": verified,
            "integrity_status": integrity_status,
        },
        result=audit_result,
        request=http_request,
    )
    await db.commit()
    return AlertEvidenceResponse.model_validate(evidence).model_copy(
        update={
            "sha256": evidence.sha256,
            "integrity_verified": verified,
            "integrity_status": integrity_status,
        }
    )


@router.post("/bulk/triage", response_model=List[AlertResponse])
async def bulk_triage(
    bulk_data: BulkTriageRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """Triage multiple alerts at once."""
    alerts = (await db.execute(select(Alert).where(
        Alert.deleted_at.is_(None), Alert.id.in_(bulk_data.alert_ids), Alert.agent_id.in_(_organization_agents(organization.id))
    ))).scalars().all()
    if len(alerts) != len(bulk_data.alert_ids):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="One or more alerts not found"
        )

    valid_statuses = ["new", "investigating", "true_positive", "false_positive", "benign", "resolved", "suppressed"]
    await _check_assignment(db, organization, bulk_data.assignee)
    if bulk_data.status not in valid_statuses:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid status. Must be one of: {valid_statuses}"
        )

    for alert in alerts:
        previous_status = str(getattr(alert.status, "value", alert.status))
        alert.status = bulk_data.status
        alert.assignee = bulk_data.assignee or current_user.username
        alert.triage_notes = bulk_data.notes
        alert.triaged_at = datetime.now(timezone.utc)
        alert.updated_at = datetime.now(timezone.utc)
        # Bulk actions are state changes like any other and must leave the same
        # audit trail as single-alert triage.
        db.add(AuditLog.create(
            action="alert.triaged", organization_id=organization.id,
            actor_type=AuditActorType.USER, actor_id=current_user.id,
            actor_name=current_user.username, resource_type="alert", resource_id=alert.id,
            details={"old_status": previous_status, "new_status": bulk_data.status,
                     "notes": bulk_data.notes, "bulk": True},
        ))

    await db.commit()
    publish_organization_update(organization.id)

    for alert in alerts:
        await db.refresh(alert)

    logger.info("bulk_triage", alert_ids=bulk_data.alert_ids, status=bulk_data.status, assignee=current_user.username)

    return [AlertResponse.model_validate(a, from_attributes=True) for a in alerts]


@router.post("/{alert_id}/triage", response_model=AlertResponse)
async def triage_alert(
    alert_id: str,
    triage_data: AlertTriageRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """Triage an alert."""
    alert = (await db.execute(select(Alert).where(Alert.id == alert_id, Alert.deleted_at.is_(None), Alert.agent_id.in_(_organization_agents(organization.id))))).scalar_one_or_none()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )

    valid_statuses = ["new", "investigating", "true_positive", "false_positive", "benign", "resolved", "suppressed"]
    await _check_assignment(db, organization, triage_data.assignee)
    if triage_data.status not in valid_statuses:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid status. Must be one of: {valid_statuses}"
        )

    previous_status = alert.status
    previous_assignee = alert.assignee
    alert.status = triage_data.status
    alert.assignee = triage_data.assignee or current_user.username
    alert.triage_notes = triage_data.notes
    alert.triaged_at = datetime.now(timezone.utc)
    alert.updated_at = datetime.now(timezone.utc)
    now = datetime.now(timezone.utc)
    db.add(AuditLog.create(
        action="alert.triaged", organization_id=organization.id,
        actor_type=AuditActorType.USER, actor_id=current_user.id,
        actor_name=current_user.username, resource_type="alert", resource_id=alert.id,
        details={"old_status": previous_status, "new_status": alert.status, "notes": triage_data.notes},
    ))
    context = {
        "rule_name": alert.rule_name or alert.rule_id or "Security alert",
        "severity": alert.severity,
        "message": f"Alert '{alert.rule_name or alert.rule_id}' was assigned to {alert.assignee} by {current_user.username}.",
        "occurred_at": now.isoformat(timespec="seconds"),
        "alert_id": alert.id,
        "status": alert.status,
    }
    if alert.assignee and alert.assignee != previous_assignee:
        kind = "incident_reassigned" if previous_assignee else "incident_assigned"
        await notify_user_in_org(
            db,
            organization_id=organization.id,
            username_or_email=alert.assignee,
            kind=kind,
            severity=alert.severity,
            context=context,
            idempotency_base=f"alert|{alert.id}|{kind}|{alert.assignee}|{now.isoformat(timespec='microseconds')}",
            action_path=f"/alert/{alert.id}",
        )
    if alert.status == "investigating" and previous_status != "investigating" and alert.severity in {"high", "critical"}:
        await notify_org_security_event(
            db,
            organization_id=organization.id,
            kind="incident_escalated",
            severity=alert.severity,
            context={
                **context,
                "message": f"Alert '{alert.rule_name or alert.rule_id}' is under investigation by {current_user.username}.",
            },
            idempotency_base=f"alert|{alert.id}|escalated|{now.isoformat(timespec='microseconds')}",
            action_path=f"/alert/{alert.id}",
            respect_cooldown=True,
            use_min_severity=True,
        )
    if alert.status == "resolved" and previous_status != "resolved":
        resolved_context = {
            **context,
            "message": f"Alert '{alert.rule_name or alert.rule_id}' was resolved by {current_user.username}.",
        }
        resolved_base = f"alert|{alert.id}|resolved|{now.isoformat(timespec='microseconds')}"
        if alert.assignee:
            await notify_user_in_org(
                db,
                organization_id=organization.id,
                username_or_email=alert.assignee,
                kind="incident_resolved",
                severity=alert.severity,
                context=resolved_context,
                idempotency_base=resolved_base,
                action_path=f"/alert/{alert.id}",
            )
        else:
            await notify_org_security_event(
                db,
                organization_id=organization.id,
                kind="incident_resolved",
                severity=alert.severity,
                context=resolved_context,
                idempotency_base=resolved_base,
                action_path=f"/alert/{alert.id}",
                respect_cooldown=True,
                use_min_severity=False,
            )

    await db.commit()
    publish_organization_update(organization.id)
    await db.refresh(alert)

    logger.info("alert_triaged", alert_id=alert_id, status=triage_data.status, assignee=current_user.username)

    return AlertResponse.model_validate(alert, from_attributes=True)


@router.post("/{alert_id}/reopen", response_model=AlertResponse)
async def reopen_alert(
    alert_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """Reopen a closed alert, clearing the resolution it was closed with."""
    alert = (await db.execute(select(Alert).where(Alert.id == alert_id, Alert.deleted_at.is_(None), Alert.agent_id.in_(_organization_agents(organization.id))))).scalar_one_or_none()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )

    if alert.status == "new" and not alert.resolution:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Alert is already open"
        )

    previous_status = str(getattr(alert.status, "value", alert.status))
    previous_resolution = alert.resolution
    alert.status = "new"
    alert.resolution = None
    alert.resolution_notes = None
    alert.resolved_at = None
    alert.resolved_by = None
    alert.triaged_at = None
    alert.updated_at = datetime.now(timezone.utc)
    db.add(AuditLog.create(
        action="alert.reopened", organization_id=organization.id,
        actor_type=AuditActorType.USER, actor_id=current_user.id,
        actor_name=current_user.username, resource_type="alert", resource_id=alert.id,
        details={"old_status": previous_status, "new_status": "new",
                 "previous_resolution": previous_resolution},
    ))

    await db.commit()
    publish_organization_update(organization.id)
    await db.refresh(alert)

    logger.info("alert_reopened", alert_id=alert_id, reopened_by=current_user.username)

    return AlertResponse.model_validate(alert, from_attributes=True)


@router.post("/{alert_id}/resolve", response_model=AlertResponse)
async def resolve_alert(
    alert_id: str,
    resolve_data: AlertResolveRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """Resolve an alert."""
    alert = (await db.execute(select(Alert).where(Alert.id == alert_id, Alert.deleted_at.is_(None), Alert.agent_id.in_(_organization_agents(organization.id))))).scalar_one_or_none()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )

    valid_resolutions = ["true_positive", "false_positive", "benign", "suppressed"]
    if resolve_data.resolution not in valid_resolutions:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid resolution. Must be one of: {valid_resolutions}"
        )

    previous_status = alert.status
    alert.status = "resolved"
    alert.resolution = resolve_data.resolution
    alert.resolution_notes = resolve_data.notes
    alert.resolved_at = datetime.now(timezone.utc)
    alert.resolved_by = current_user.username
    alert.updated_at = datetime.now(timezone.utc)
    db.add(AuditLog.create(
        action="alert.resolved", organization_id=organization.id,
        actor_type=AuditActorType.USER, actor_id=current_user.id,
        actor_name=current_user.username, resource_type="alert", resource_id=alert.id,
        details={"old_status": previous_status, "new_status": alert.status,
                 "resolution": resolve_data.resolution, "notes": resolve_data.notes},
    ))
    resolved_at = datetime.now(timezone.utc)
    resolved_context = {
        "rule_name": alert.rule_name or alert.rule_id or "Security alert",
        "severity": alert.severity,
        "message": (
            f"Alert '{alert.rule_name or alert.rule_id}' was resolved as {resolve_data.resolution} "
            f"by {current_user.username}."
        ),
        "occurred_at": resolved_at.isoformat(timespec="seconds"),
        "alert_id": alert.id,
        "status": "resolved",
    }
    resolved_base = f"alert|{alert.id}|resolved|{resolved_at.isoformat(timespec='microseconds')}"
    if alert.assignee:
        await notify_user_in_org(
            db,
            organization_id=organization.id,
            username_or_email=alert.assignee,
            kind="incident_resolved",
            severity=alert.severity,
            context=resolved_context,
            idempotency_base=resolved_base,
            action_path=f"/alert/{alert.id}",
        )
    else:
        await notify_org_security_event(
            db,
            organization_id=organization.id,
            kind="incident_resolved",
            severity=alert.severity,
            context=resolved_context,
            idempotency_base=resolved_base,
            action_path=f"/alert/{alert.id}",
            respect_cooldown=True,
            use_min_severity=False,
        )

    await db.commit()
    publish_organization_update(organization.id)
    await db.refresh(alert)

    logger.info("alert_resolved", alert_id=alert_id, resolution=resolve_data.resolution, resolved_by=current_user.username)

    return AlertResponse.model_validate(alert, from_attributes=True)




@router.get("/{alert_id}/history")
async def get_alert_history(
    alert_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    alert = (await db.execute(select(Alert).where(Alert.id == alert_id, Alert.deleted_at.is_(None), Alert.agent_id.in_(_organization_agents(organization.id))))).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    rows = (await db.execute(select(AuditLog).where(
        AuditLog.resource_type == "alert", AuditLog.resource_id == alert_id,
        AuditLog.organization_id == organization.id,
        AuditLog.action.in_([
            "alert.triaged", "alert.resolved", "alert.reopened",
            "alert.note_added", "alert.suppressed",
        ]),
    ).order_by(AuditLog.timestamp))).scalars().all()
    return {"history": [{
        "id": row.id, "alert_id": alert_id, "action": row.action,
        "old_status": (row.details or {}).get("old_status"),
        "new_status": (row.details or {}).get("new_status") or alert.status,
        "notes": (row.details or {}).get("notes"), "user_id": row.actor_id,
        "user_name": row.actor_name or row.actor_id, "created_at": row.timestamp,
    } for row in rows]}


@router.get("/{alert_id}/notes")
async def get_alert_notes(
    alert_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    alert = (await db.execute(select(Alert).where(Alert.id == alert_id, Alert.deleted_at.is_(None), Alert.agent_id.in_(_organization_agents(organization.id))))).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    rows = (await db.execute(select(AuditLog).where(
        AuditLog.resource_type == "alert", AuditLog.resource_id == alert_id,
        AuditLog.organization_id == organization.id,
        AuditLog.action == "alert.note_added",
    ).order_by(AuditLog.timestamp.desc()))).scalars().all()
    return {"notes": [{"id": row.id, "note": (row.details or {}).get("note", ""),
                        "user_name": row.actor_name or row.actor_id, "created_at": row.timestamp}
                       for row in rows]}


@router.post("/{alert_id}/notes", status_code=status.HTTP_201_CREATED)
async def add_alert_note(
    alert_id: str,
    note_data: dict,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    alert = (await db.execute(select(Alert).where(Alert.id == alert_id, Alert.deleted_at.is_(None), Alert.agent_id.in_(_organization_agents(organization.id))))).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    note = str(note_data.get("note", "")).strip()
    if not note or len(note) > 10000:
        raise HTTPException(status_code=400, detail="Note must contain 1 to 10000 characters")
    row = AuditLog.create(
        action="alert.note_added", organization_id=organization.id,
        actor_type=AuditActorType.USER, actor_id=current_user.id,
        actor_name=current_user.username, resource_type="alert", resource_id=alert.id,
        details={"note": note},
    )
    db.add(row)
    await db.commit()
    publish_organization_update(organization.id)
    await db.refresh(row)
    return {"id": row.id, "note": note, "user_name": row.actor_name, "created_at": row.timestamp}


@router.get("/stats/summary")
async def get_alert_stats(
    start_time: Optional[datetime] = Query(None, description="Start time"),
    end_time: Optional[datetime] = Query(None, description="End time"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """Get alert statistics using the async database session."""
    filters = [Alert.deleted_at.is_(None), Alert.agent_id.in_(_organization_agents(organization.id))]
    if start_time:
        filters.append(Alert.created_at >= start_time)
    if end_time:
        filters.append(Alert.created_at <= end_time)

    total = (await db.execute(select(func.count(Alert.id)).where(*filters))).scalar_one()
    by_severity = dict((await db.execute(
        select(Alert.severity, func.count(Alert.id)).where(*filters).group_by(Alert.severity)
    )).all())
    by_status = dict((await db.execute(
        select(Alert.status, func.count(Alert.id)).where(*filters).group_by(Alert.status)
    )).all())
    # Unique alert records differ from correlated occurrences: a recurring
    # detection increments occurrence_count on the same alert instead of
    # creating a new row. Both totals are returned so the UI can label them
    # accurately.
    total_occurrences = int((await db.execute(
        select(func.coalesce(func.sum(func.coalesce(Alert.occurrence_count, 1)), 0)).where(*filters)
    )).scalar_one() or 0)
    unassigned_active = int((await db.execute(
        select(func.count(Alert.id)).where(
            *filters,
            Alert.status.in_(["new", "investigating"]),
            or_(Alert.assignee.is_(None), Alert.assignee == ""),
        )
    )).scalar_one() or 0)
    return {
        "total": total,
        "unique_alerts": total,
        "total_occurrences": total_occurrences,
        "unassigned_active": unassigned_active,
        "by_severity": by_severity,
        "by_status": by_status,
    }
