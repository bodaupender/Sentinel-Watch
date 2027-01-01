"""Alert-backed investigation endpoints.

SentinelWatch has no separate incident/case record. An investigation workspace
is an alert lifecycle record (triage, notes, evidence, history). These routes
expose server-side organization-scoped aggregates and paginated workspaces so
the UI does not fetch a bounded sample of alerts and compute dashboard metrics
from that subset.
"""

from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ...database import get_db
from ...models import Agent, Alert, Organization, User
from ..deps import get_current_analyst, get_current_organization
from .alert_lifecycle import AlertResponse

router = APIRouter(prefix="/investigations", tags=["investigations"])

ACTIVE_STATUSES = ("new", "investigating")


def _organization_agents(organization_id: str):
    return select(Agent.id).where(
        Agent.organization_id == organization_id,
        Agent.deleted_at.is_(None),
    )


def _org_alert_filters(organization_id: str):
    return [
        Alert.agent_id.in_(_organization_agents(organization_id)),
        Alert.deleted_at.is_(None),
    ]


@router.get("/stats")
async def get_investigation_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """Organization-scoped counts and mean resolution time over ALL alerts."""
    base = _org_alert_filters(organization.id)

    total = (await db.execute(
        select(func.count(Alert.id)).where(*base)
    )).scalar_one()

    by_status = dict((await db.execute(
        select(Alert.status, func.count(Alert.id))
        .where(*base).group_by(Alert.status)
    )).all())

    unassigned = (await db.execute(
        select(func.count(Alert.id)).where(
            *base,
            Alert.status.in_(ACTIVE_STATUSES),
            or_(Alert.assignee.is_(None), Alert.assignee == ""),
        )
    )).scalar_one()

    critical_active = (await db.execute(
        select(func.count(Alert.id)).where(
            *base,
            Alert.status.in_(ACTIVE_STATUSES),
            func.lower(Alert.severity) == "critical",
        )
    )).scalar_one()

    resolved_rows = (await db.execute(
        select(Alert.created_at, Alert.resolved_at).where(
            *base,
            Alert.resolved_at.is_not(None),
        )
    )).all()
    durations = []
    for created_at, resolved_at in resolved_rows:
        if created_at is None or resolved_at is None:
            continue
        # Database drivers return naive UTC for SQLite and aware UTC for
        # PostgreSQL. Subtract after normalising both sides to naive UTC to keep
        # one code path across engines.
        created_naive = created_at.replace(tzinfo=None)
        resolved_naive = resolved_at.replace(tzinfo=None)
        seconds = (resolved_naive - created_naive).total_seconds()
        if seconds >= 0:
            durations.append(seconds)
    mean_hours = round((sum(durations) / len(durations)) / 3600.0, 2) if durations else None

    total_occurrences = int((await db.execute(
        select(func.coalesce(func.sum(func.coalesce(Alert.occurrence_count, 1)), 0)).where(*base)
    )).scalar_one() or 0)

    new_count = by_status.get("new", 0)
    investigating = by_status.get("investigating", 0)
    return {
        "total": total,
        "total_occurrences": total_occurrences,
        "active": new_count + investigating,
        "new": new_count,
        "investigating": investigating,
        "unassigned": unassigned,
        "critical_active": critical_active,
        "resolved": by_status.get("resolved", 0),
        "suppressed": by_status.get("suppressed", 0),
        "by_status": by_status,
        "mean_time_to_resolve_hours": mean_hours,
        "resolved_sample_size": len(durations),
        "evidence_note": (
            "Each investigation workspace is backed by one alert record. "
            "There is no separate case-management record."
        ),
    }


@router.get("")
async def list_investigation_workspaces(
    status_filter: Optional[str] = Query(None, alias="status"),
    severity: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    agent_id: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    limit: int = Query(25, ge=1, le=200),
    sort: str = Query("created_at", pattern="^(created_at|updated_at|severity|status)$"),
    order: str = Query("desc", pattern="^(asc|desc)$"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """Paginated alert-backed investigation workspaces."""
    filters = _org_alert_filters(organization.id)
    if status_filter == "active":
        filters.append(Alert.status.in_(ACTIVE_STATUSES))
    elif status_filter and status_filter != "all":
        filters.append(Alert.status == status_filter)
    if severity:
        filters.append(func.lower(Alert.severity) == severity.lower())
    if agent_id:
        filters.append(Alert.agent_id == agent_id)
    if search:
        term = f"%{search}%"
        filters.append(or_(
            Alert.summary.ilike(term),
            Alert.description.ilike(term),
            Alert.rule_name.ilike(term),
            Alert.assignee.ilike(term),
            Alert.agent_id.in_(
                select(Agent.id).where(
                    Agent.organization_id == organization.id,
                    Agent.deleted_at.is_(None),
                    Agent.hostname.ilike(term),
                )
            ),
        ))

    sort_column = getattr(Alert, sort)
    ordering = desc(sort_column) if order == "desc" else sort_column.asc()
    offset = (page - 1) * limit
    rows = (await db.execute(
        select(Alert, Agent.hostname)
        .outerjoin(Agent, Alert.agent_id == Agent.id)
        .where(*filters)
        .order_by(ordering, Alert.id)
        .offset(offset)
        .limit(limit)
    )).all()
    total = (await db.execute(
        select(func.count(Alert.id)).where(*filters)
    )).scalar_one()

    data = []
    for alert, hostname in rows:
        item = AlertResponse.model_validate(alert, from_attributes=True).model_dump()
        item["agent_hostname"] = hostname
        data.append(item)

    return {
        "data": data,
        "total": total,
        "page": page,
        "page_size": limit,
        "total_pages": max(1, -(-total // limit)),
        "source": "alert_lifecycle",
        "evidence_note": (
            "Each item is one alert record with its evidence, notes and history. "
            "A separate investigation/case entity does not exist."
        ),
    }
