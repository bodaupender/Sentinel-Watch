"""
Reports API endpoints for SentinelWatch Backend.
"""

from typing import Optional
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import func, select, desc

from ...database import get_db
from ...logging import get_logger
from ...models import Alert, Agent, AgentCredential, Organization, User
from ...models.audit import AuditActorType, AuditResult
from ...security.audit import record_audit_event
from ...security.csv_safety import sanitize_csv_row
from ...security.evidence_integrity import verify_evidence_integrity
from ..deps import get_current_analyst, get_current_organization
from .agents import _reported_status

logger = get_logger(__name__)

router = APIRouter(prefix="/reports", tags=["reports"])


# Response models
class AlertReport(BaseModel):
    total_alerts: int
    by_severity: dict
    by_status: dict
    by_agent: dict
    by_rule: dict
    timeline: list


class EndpointReport(BaseModel):
    total_endpoints: int
    by_status: dict
    by_os: dict
    by_version: dict
    alerts_per_endpoint: dict


class InvestigationExport(BaseModel):
    alert_id: str
    alert_data: dict
    evidence: dict
    related_events: list
    investigation_notes: list
    generated_at: datetime


@router.get("/alerts", response_model=dict)
async def get_alert_report(
    start_time: Optional[datetime] = Query(None, description="Start time"),
    end_time: Optional[datetime] = Query(None, description="End time"),
    agent_id: Optional[str] = Query(None, description="Filter by agent"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """Generate an alert report from the async database session."""
    organization_agents = select(Agent.id).where(
        Agent.organization_id == organization.id, Agent.deleted_at.is_(None)
    )
    filters = [Alert.agent_id.in_(organization_agents)]
    if start_time:
        filters.append(Alert.created_at >= start_time)
    if end_time:
        filters.append(Alert.created_at <= end_time)
    if agent_id:
        filters.append(Alert.agent_id == agent_id)

    total = (await db.execute(select(func.count(Alert.id)).where(*filters))).scalar_one()
    by_severity = dict((await db.execute(
        select(Alert.severity, func.count(Alert.id)).where(*filters).group_by(Alert.severity)
    )).all())
    by_status = dict((await db.execute(
        select(Alert.status, func.count(Alert.id)).where(*filters).group_by(Alert.status)
    )).all())
    by_agent = dict((await db.execute(
        select(Agent.hostname, func.count(Alert.id))
        .join(Alert, Alert.agent_id == Agent.id)
        .where(*filters)
        .group_by(Agent.hostname)
    )).all())
    by_rule = dict((await db.execute(
        select(Alert.rule_id, func.count(Alert.id)).where(*filters).group_by(Alert.rule_id)
    )).all())

    end = end_time or datetime.now(timezone.utc)
    start = start_time or (end - timedelta(hours=24))
    timestamps = (await db.execute(
        select(Alert.created_at).where(*filters, Alert.created_at >= start, Alert.created_at <= end)
    )).scalars().all()
    hourly_counts = {}
    for timestamp in timestamps:
        hour = timestamp.replace(minute=0, second=0, microsecond=0)
        hourly_counts[hour.isoformat()] = hourly_counts.get(hour.isoformat(), 0) + 1

    return {
        "total_alerts": total,
        "by_severity": by_severity,
        "by_status": by_status,
        "by_agent": by_agent,
        "by_rule": by_rule,
        "timeline": [{"hour": hour, "count": count} for hour, count in sorted(hourly_counts.items())],
    }


@router.get("/endpoints", response_model=dict)
async def get_endpoint_report(
    start_time: Optional[datetime] = Query(None, description="Start time"),
    end_time: Optional[datetime] = Query(None, description="End time"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """Generate endpoint inventory report."""
    filters = [Agent.organization_id == organization.id, Agent.deleted_at.is_(None)]
    if start_time:
        filters.append(Agent.created_at >= start_time)
    if end_time:
        filters.append(Agent.created_at <= end_time)

    total = (await db.execute(select(func.count(Agent.id)).where(*filters))).scalar_one()
    agents = (await db.execute(select(Agent).where(*filters))).scalars().all()
    enrolled = (await db.execute(
        select(func.count(Agent.id))
        .join(AgentCredential, AgentCredential.agent_id == Agent.id)
        .where(
            *filters,
            AgentCredential.credential_version == Agent.credential_version,
            AgentCredential.revoked_at.is_(None),
        )
    )).scalar_one()
    by_status: dict[str, int] = {}
    for agent in agents:
        reported_status = _reported_status(agent)
        by_status[reported_status] = by_status.get(reported_status, 0) + 1
    by_os = dict((await db.execute(
        select(Agent.os_version, func.count(Agent.id)).where(*filters).group_by(Agent.os_version)
    )).all())
    by_version = dict((await db.execute(
        select(Agent.agent_version, func.count(Agent.id)).where(*filters).group_by(Agent.agent_version)
    )).all())
    alerts_per_endpoint = dict((await db.execute(
        select(Alert.agent_id, func.count(Alert.id))
        .where(Alert.agent_id.in_(select(Agent.id).where(*filters)),
               Alert.created_at >= datetime.now(timezone.utc) - timedelta(days=7))
        .group_by(Alert.agent_id)
    )).all())

    return {
        "total_endpoints": total,
        "enrolled_endpoints": enrolled,
        "unregistered_endpoints": total - enrolled,
        "by_status": by_status,
        "by_os": by_os,
        "by_version": by_version,
        "alerts_per_endpoint": alerts_per_endpoint,
    }


@router.get("/investigation/{alert_id}", response_model=dict)
async def export_investigation(
    alert_id: str,
    http_request: Request = None,
    response: Response = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """Export investigation data for an alert with evidence integrity checks."""
    from ...models import Evidence, EventLogEntry, AuditLog

    # The tenant guard and the hostname are resolved in one statement. Reading
    # alert.agent here would emit a lazy load that an AsyncSession cannot serve
    # outside a greenlet context.
    alert_row = (await db.execute(
        select(Alert, Agent.hostname)
        .join(Agent, Agent.id == Alert.agent_id)
        .where(
            Alert.id == alert_id,
            Agent.organization_id == organization.id,
            Agent.deleted_at.is_(None),
        )
    )).first()
    if alert_row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )
    alert, agent_hostname = alert_row

    evidence = (await db.execute(
        select(Evidence).where(Evidence.alert_id == alert.id)
    )).scalar_one_or_none()
    if evidence is not None:
        evidence_verified, evidence_status = verify_evidence_integrity(
            evidence.raw_records, evidence.sha256
        )
    else:
        evidence_verified, evidence_status = None, "missing"
    if evidence_verified is False:
        logger.warning(
            "evidence_integrity_failure",
            alert_id=alert.id,
            evidence_id=evidence.id if evidence else None,
            integrity_status=evidence_status,
        )

    related_events = (await db.execute(
        select(EventLogEntry).where(
            EventLogEntry.agent_id == alert.agent_id,
            EventLogEntry.event_timestamp >= alert.created_at - timedelta(hours=1),
            EventLogEntry.event_timestamp <= alert.created_at + timedelta(hours=1),
        )
    )).scalars().all()

    investigation_notes = (await db.execute(
        select(AuditLog).where(
            AuditLog.organization_id == organization.id,
            AuditLog.resource_type == "alert",
            AuditLog.resource_id == alert_id,
        )
    )).scalars().all()

    record_audit_event(
        db,
        action="report.investigation.export",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=getattr(current_user, "id", None),
        actor_name=getattr(current_user, "username", None),
        resource_type="alert",
        resource_id=alert.id,
        details={
            "alert_id": alert.id,
            "evidence_id": evidence.id if evidence else None,
            "evidence_integrity_status": evidence_status,
            "evidence_integrity_verified": evidence_verified,
            "related_events": len(related_events),
        },
        result=AuditResult.FAILURE if evidence_verified is False else AuditResult.SUCCESS,
        request=http_request,
    )
    await db.commit()

    # The JSON response shape is pinned by existing clients/tests; integrity
    # metadata is carried in headers instead of adding new JSON keys.
    if response is not None:
        response.headers["X-Evidence-Integrity"] = evidence_status
        response.headers["X-Evidence-Integrity-Verified"] = (
            "" if evidence_verified is None else str(evidence_verified).lower()
        )
        response.headers["X-Evidence-SHA256"] = evidence.sha256 if evidence and evidence.sha256 else ""

    return {
        "alert_id": alert.id,
        "alert_data": {
            "id": alert.id,
            "summary": alert.summary,
            "severity": alert.severity,
            "status": alert.status,
            "rule_name": alert.rule_name,
            "created_at": alert.created_at.isoformat(),
            "agent_hostname": agent_hostname,
        },
        "evidence": evidence.raw_records if evidence else {},
        "related_events": [
            {
                "event_id": e.event_id,
                "timestamp": e.event_timestamp.isoformat(),
                "source": e.source,
                "message": e.message,
            }
            for e in related_events
        ],
        "investigation_notes": [
            {
                "timestamp": n.timestamp.isoformat(),
                "action": n.action,
                "actor": n.actor_name,
                "details": n.details,
            }
            for n in investigation_notes
        ],
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/alerts/export")
async def export_alerts_csv(
    http_request: Request = None,
    start_time: Optional[datetime] = Query(None),
    end_time: Optional[datetime] = Query(None),
    severity: Optional[str] = Query(None),
    status_filter: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """Export alerts as CSV."""
    from fastapi.responses import StreamingResponse
    import csv
    import io

    statement = (
        select(Alert, Agent.hostname)
        .join(Agent, Agent.id == Alert.agent_id)
        .where(Agent.organization_id == organization.id, Agent.deleted_at.is_(None))
    )

    if start_time:
        statement = statement.where(Alert.created_at >= start_time)
    if end_time:
        statement = statement.where(Alert.created_at <= end_time)
    if severity:
        statement = statement.where(Alert.severity == severity)
    if status_filter:
        statement = statement.where(Alert.status == status_filter)

    # The agent hostname is selected with the alert: a per-row alert.agent access
    # would both lazy-load on an AsyncSession and issue one query per alert.
    alert_rows = (await db.execute(
        statement.order_by(desc(Alert.created_at)).limit(10000)
    )).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Alert ID", "Rule ID", "Rule Name", "Severity", "Status",
        "Agent", "Summary", "Created At", "Updated At",
        "Resolved At", "Resolution", "Assignee"
    ])

    for alert, agent_hostname in alert_rows:
        writer.writerow(sanitize_csv_row([
            alert.id,
            alert.rule_id or "",
            alert.rule_name or "",
            alert.severity,
            alert.status,
            agent_hostname or "",
            alert.summary,
            alert.created_at.isoformat(),
            alert.updated_at.isoformat(),
            alert.resolved_at.isoformat() if alert.resolved_at else "",
            alert.resolution or "",
            alert.assignee or "",
        ]))

    record_audit_event(
        db,
        action="report.alerts.export",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=getattr(current_user, "id", None),
        actor_name=getattr(current_user, "username", None),
        resource_type="report",
        resource_id="alerts_csv",
        details={"row_count": len(alert_rows), "format": "csv"},
        request=http_request,
    )
    await db.commit()

    output.seek(0)
    return StreamingResponse(
        io.BytesIO(output.getvalue().encode()),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=alerts_{datetime.now().strftime('%Y%m%d')}.csv"}
    )


@router.get("/endpoints/export")
async def export_endpoints_csv(
    http_request: Request = None,
    start_time: Optional[datetime] = Query(None),
    end_time: Optional[datetime] = Query(None),
    status_filter: Optional[str] = Query(None, alias="status"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """Export the organization's endpoint inventory as CSV (max 10,000 rows)."""
    from fastapi.responses import StreamingResponse
    import csv
    import io

    statement = select(Agent).where(
        Agent.organization_id == organization.id, Agent.deleted_at.is_(None)
    )
    if start_time:
        statement = statement.where(Agent.created_at >= start_time)
    if end_time:
        statement = statement.where(Agent.created_at <= end_time)
    agents = (await db.execute(
        statement.order_by(Agent.hostname).limit(10000)
    )).scalars().all()

    enrolled_ids = set((await db.execute(
        select(AgentCredential.agent_id).join(Agent, Agent.id == AgentCredential.agent_id).where(
            Agent.organization_id == organization.id,
            Agent.deleted_at.is_(None),
            AgentCredential.credential_version == Agent.credential_version,
            AgentCredential.revoked_at.is_(None),
        )
    )).scalars().all())
    requested_status = (status_filter or "").strip().lower()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Endpoint ID", "Hostname", "OS Version", "Agent Version", "Status",
        "Enrolled", "Last Heartbeat", "Last Seen", "IP Address", "Created At",
    ])
    written = 0
    for agent in agents:
        reported = _reported_status(agent)
        if requested_status and requested_status != "all" and reported != requested_status:
            continue
        writer.writerow(sanitize_csv_row([
            agent.id,
            agent.hostname,
            agent.os_version or "",
            agent.agent_version or "",
            reported,
            "yes" if agent.id in enrolled_ids else "no",
            agent.last_heartbeat.isoformat() if agent.last_heartbeat else "",
            agent.last_seen.isoformat() if agent.last_seen else "",
            agent.ip_address or "",
            agent.created_at.isoformat() if agent.created_at else "",
        ]))
        written += 1

    record_audit_event(
        db,
        action="report.endpoints.export",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=getattr(current_user, "id", None),
        actor_name=getattr(current_user, "username", None),
        resource_type="report",
        resource_id="endpoints_csv",
        details={"row_count": written, "format": "csv"},
        request=http_request,
    )
    await db.commit()

    return StreamingResponse(
        io.BytesIO(output.getvalue().encode()),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=endpoints_{datetime.now().strftime('%Y%m%d')}.csv"}
    )


@router.get("/events/export")
async def export_events_csv(
    http_request: Request = None,
    start_time: Optional[datetime] = Query(None),
    end_time: Optional[datetime] = Query(None),
    agent_id: Optional[str] = Query(None),
    event_id: Optional[int] = Query(None),
    channel: Optional[str] = Query(None),
    level: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """Export Windows event telemetry for the organization as CSV (max 10,000 rows)."""
    from fastapi.responses import StreamingResponse
    import csv
    import io
    from ...models import EventLogEntry

    org_agents = select(Agent.id).where(
        Agent.organization_id == organization.id, Agent.deleted_at.is_(None)
    )
    filters = [EventLogEntry.agent_id.in_(org_agents)]
    if start_time:
        filters.append(EventLogEntry.event_timestamp >= start_time)
    if end_time:
        filters.append(EventLogEntry.event_timestamp <= end_time)
    if agent_id:
        filters.append(EventLogEntry.agent_id == agent_id)
    if event_id is not None:
        filters.append(EventLogEntry.event_id == event_id)
    if channel:
        filters.append(EventLogEntry.source.ilike(f"%{channel}%"))
    if level:
        filters.append(EventLogEntry.level.ilike(level))

    rows = (await db.execute(
        select(EventLogEntry, Agent.hostname)
        .join(Agent, Agent.id == EventLogEntry.agent_id)
        .where(*filters)
        .order_by(desc(EventLogEntry.event_timestamp), EventLogEntry.id)
        .limit(10000)
    )).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Event ID", "Channel", "Provider", "Level", "Timestamp",
        "Endpoint", "Computer", "Message",
    ])
    for event, hostname in rows:
        extracted = event.extracted or {}
        writer.writerow(sanitize_csv_row([
            event.event_id,
            event.source or "",
            extracted.get("provider_name", event.source or ""),
            event.level or "",
            (event.event_timestamp or event.collected_at).isoformat() if (event.event_timestamp or event.collected_at) else "",
            hostname or "",
            event.computer or "",
            (event.message or "")[:4000],
        ]))

    record_audit_event(
        db,
        action="report.events.export",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=getattr(current_user, "id", None),
        actor_name=getattr(current_user, "username", None),
        resource_type="report",
        resource_id="events_csv",
        details={"row_count": len(rows), "format": "csv"},
        request=http_request,
    )
    await db.commit()

    return StreamingResponse(
        io.BytesIO(output.getvalue().encode()),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=events_{datetime.now().strftime('%Y%m%d')}.csv"}
    )
