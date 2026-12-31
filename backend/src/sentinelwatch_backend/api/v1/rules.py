"""
Detection Rules API endpoints for SentinelWatch Backend.
"""

from typing import Optional, List
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import func, select

from ...database import get_db
from ...models import Rule, Organization, User
from ...models.audit import AuditActorType
from ...models.detection_rule import RuleSeverity as RuleSeverityEnum, RuleStatus as RuleStatusEnum
from ...security.audit import record_audit_event
from ...detection_rules import ALL_RULES
from ...detection_rules.condition_evaluator import ConditionEvaluationError, validate_condition
from ...detection_rules.db_rules import EVALUABLE_RULE_TYPES, rule_from_orm
from ..deps import get_current_admin, get_current_analyst, get_current_organization
from ...logging import get_logger

logger = get_logger(__name__)

router = APIRouter(prefix="/rules", tags=["rules"])

VALID_RULE_TYPES = ("condition", "correlation", "threshold")

# Request/Response models
class RuleResponse(BaseModel):
    id: str
    name: str
    display_name: str
    description: Optional[str]
    rule_type: str
    condition: str
    condition_version: int
    status: str
    severity: str
    mitre_techniques: Optional[list]
    mitre_tactics: Optional[list]
    tags: Optional[list]
    version: int
    previous_version_id: Optional[str]
    promoted_from_staging_at: Optional[datetime]
    promoted_by: Optional[str]
    author: Optional[str]
    owner: Optional[str]
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class RuleCreate(BaseModel):
    name: str
    display_name: str
    description: Optional[str] = None
    rule_type: str
    condition: str
    severity: str
    status: str = "draft"
    mitre_techniques: Optional[list] = None
    mitre_tactics: Optional[list] = None
    tags: Optional[list] = None
    condition_version: int = 1


class RuleUpdate(BaseModel):
    display_name: Optional[str] = None
    description: Optional[str] = None
    condition: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    mitre_techniques: Optional[list] = None
    mitre_tactics: Optional[list] = None
    tags: Optional[list] = None


class RuleTestRequest(BaseModel):
    telemetry: dict
    # Optional: supplying an expectation turns the call into an assertion, but a
    # plain dry run is the common case and must not fail validation.
    expected: Optional[bool] = None


class RuleListResponse(BaseModel):
    """Paginated rule list, matching the envelope the dashboard expects."""

    data: List[dict]
    total: int
    page: int
    page_size: int
    total_pages: int


class RuleTestResponse(BaseModel):
    rule_id: str
    rule_name: str
    matched: bool
    result: Optional[dict] = None


# ---------------------------------------------------------------------------
# validation helpers
# ---------------------------------------------------------------------------


def _validate_rule_type(value: str) -> str:
    rule_type = (value or "").strip().lower()
    if rule_type not in VALID_RULE_TYPES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid rule_type {value!r}. Must be one of: {list(VALID_RULE_TYPES)}",
        )
    return rule_type


def _validate_condition(condition: str, rule_type: str) -> str:
    """Reject an unparseable condition when it is authored, not at first telemetry.

    Only ``condition`` rules are evaluated by the engine, so only their condition
    is parsed with the condition evaluator. A correlation/threshold rule keeps
    its text untouched (it is stored for authoring, and the API reports that it
    is not evaluated yet).
    """

    value = (condition or "").strip()
    if not value:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Rule condition must not be empty",
        )
    if rule_type in EVALUABLE_RULE_TYPES:
        try:
            validate_condition(value)
        except ConditionEvaluationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Rule condition is invalid: {exc}",
            ) from exc
    return value


def _validate_severity(value: str) -> RuleSeverityEnum:
    try:
        return RuleSeverityEnum(str(value).strip().lower())
    except ValueError as exc:
        allowed = [member.value for member in RuleSeverityEnum]
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid severity {value!r}. Must be one of: {allowed}",
        ) from exc


def _validate_status(value: str) -> RuleStatusEnum:
    try:
        return RuleStatusEnum(str(value).strip().lower())
    except ValueError as exc:
        allowed = [member.value for member in RuleStatusEnum]
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid status {value!r}. Must be one of: {allowed}",
        ) from exc


def _rule_payload(rule: Rule) -> dict:
    return {
        "id": rule.id,
        "name": rule.name,
        "display_name": rule.display_name,
        "description": rule.description,
        "rule_type": rule.rule_type,
        "condition": rule.condition,
        "condition_version": rule.condition_version,
        "severity": str(getattr(rule.severity, "value", rule.severity)),
        "status": str(getattr(rule.status, "value", rule.status)),
        "mitre_techniques": rule.mitre_techniques,
        "mitre_tactics": rule.mitre_tactics,
        "tags": rule.tags,
        "version": rule.version,
        "previous_version_id": rule.previous_version_id,
        "promoted_from_staging_at": rule.promoted_from_staging_at,
        "promoted_by": rule.promoted_by,
        "author": rule.author,
        "owner": rule.owner,
        "created_at": rule.created_at,
        "updated_at": rule.updated_at,
    }


async def _get_rule_or_404(db: AsyncSession, rule_id: str, organization_id: str) -> Rule:
    result = await db.execute(select(Rule).where(
        Rule.id == rule_id,
        Rule.organization_id == organization_id,
        Rule.deleted_at.is_(None),
    ))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Rule not found"
        )
    return rule


# ---------------------------------------------------------------------------
# endpoints
# ---------------------------------------------------------------------------


@router.get("", response_model=RuleListResponse)
async def list_rules(
    status_filter: Optional[str] = Query(None, description="Filter by status"),
    rule_type: Optional[str] = Query(None, description="Filter by rule type"),
    search: Optional[str] = Query(None, description="Search by name"),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    page: int = Query(1, ge=1, description="1-based page number; overrides skip when > 1"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """List detection rules with filtering and pagination."""
    query = select(Rule).where(
        Rule.organization_id == organization.id,
        Rule.deleted_at.is_(None),
    )

    if status_filter:
        # Filtering on the raw string would never match: the column is an
        # Enum(RuleStatus), so a member (not a string) is bound to the query.
        query = query.filter(Rule.status == _validate_status(status_filter))
    if rule_type:
        query = query.filter(Rule.rule_type == _validate_rule_type(rule_type))
    if search:
        query = query.filter(Rule.display_name.ilike(f"%{search}%") | Rule.name.ilike(f"%{search}%"))

    offset = (page - 1) * limit if page > 1 else skip
    result = await db.execute(query.order_by(Rule.name).offset(offset).limit(limit))
    rules = result.scalars().all()
    total = (await db.execute(select(func.count()).select_from(query.subquery()))).scalar_one()

    data = [
        {
            "id": r.id,
            "name": r.name,
            "display_name": r.display_name,
            "description": r.description,
            "rule_type": r.rule_type,
            "condition": r.condition,
            "severity": str(getattr(r.severity, "value", r.severity)),
            "status": str(getattr(r.status, "value", r.status)),
            "mitre_techniques": r.mitre_techniques,
            "tags": r.tags,
            "version": r.version,
            "created_at": r.created_at,
            "updated_at": r.updated_at,
        }
        for r in rules
    ]
    return RuleListResponse(
        data=data,
        total=total,
        page=(offset // limit) + 1,
        page_size=limit,
        total_pages=max(1, -(-total // limit)),
    )


@router.get("/builtin", response_model=List[dict])
async def list_builtin_rules(
    category: Optional[str] = Query(None, description="Filter by category"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    current_user: User = Depends(get_current_analyst),
):
    """List built-in detection rules from the detection engine."""
    rules = ALL_RULES

    if category:
        rules = [r for r in rules if r.category == category]
    if severity:
        rules = [r for r in rules if r.severity == severity]

    return [
        {
            "rule_id": r.rule_id,
            "rule_name": r.rule_name,
            "description": r.description,
            "category": r.category,
            "severity": r.severity,
            "confidence": r.confidence,
            "condition": r.condition,
            "mitre_techniques": r.mitre_techniques,
            "evidence_requirements": r.evidence_requirements,
            "investigation_guidance": r.investigation_guidance,
            "false_positive_rate": r.false_positive_rate,
            "enabled": r.enabled,
        }
        for r in rules
    ]


@router.get("/{rule_id}", response_model=dict)
async def get_rule(
    rule_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """Get rule details."""
    # First check database
    result = await db.execute(select(Rule).where(
        Rule.id == rule_id, Rule.organization_id == organization.id
    ))
    rule = result.scalar_one_or_none()
    if rule:
        return _rule_payload(rule)

    # Fallback to built-in rules
    for builtin in ALL_RULES:
        if builtin.rule_id == rule_id:
            return {
                "id": builtin.rule_id,
                "name": builtin.rule_id,
                "display_name": builtin.rule_name,
                "description": builtin.description,
                "rule_type": builtin.category,
                "severity": builtin.severity,
                "status": "active" if builtin.enabled else "inactive",
                "mitre_techniques": builtin.mitre_techniques,
                "mitre_tactics": builtin.mitre_tactics,
                "tags": [],
                "version": 1,
                "created_at": None,
                "updated_at": None,
            }
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="Rule not found"
    )


@router.post("", response_model=dict, status_code=status.HTTP_201_CREATED)
async def create_rule(
    rule_data: RuleCreate,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_admin),
    organization: Organization = Depends(get_current_organization),
):
    """Create a new custom detection rule."""
    rule_type = _validate_rule_type(rule_data.rule_type)
    condition = _validate_condition(rule_data.condition, rule_type)
    severity = _validate_severity(rule_data.severity)
    rule_status = _validate_status(rule_data.status)

    duplicate = (await db.execute(select(Rule).where(
        Rule.organization_id == organization.id,
        Rule.name == rule_data.name,
    ))).scalar_one_or_none()
    if duplicate is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"A rule named {rule_data.name!r} already exists in this organization",
        )

    rule = Rule(
        organization_id=organization.id,
        name=rule_data.name,
        display_name=rule_data.display_name,
        description=rule_data.description,
        rule_type=rule_type,
        condition=condition,
        condition_version=rule_data.condition_version,
        severity=severity,
        status=rule_status,
        mitre_techniques=rule_data.mitre_techniques,
        mitre_tactics=rule_data.mitre_tactics,
        tags=rule_data.tags,
        author=current_user.username,
        owner=current_user.username,
    )

    db.add(rule)
    await db.flush()
    record_audit_event(
        db,
        action="rule.created",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_user.id,
        actor_name=current_user.username,
        resource_type="rule",
        resource_id=rule.id,
        details={"name": rule.name, "severity": severity.value, "status": rule_status.value, "rule_type": rule_type},
        request=http_request,
    )
    await db.commit()
    await db.refresh(rule)

    logger.info("rule_created", rule_id=rule.id, name=rule.name, created_by=current_user.username)

    payload = _rule_payload(rule)
    payload["evaluation_supported"] = rule_type in EVALUABLE_RULE_TYPES
    if rule_type not in EVALUABLE_RULE_TYPES:
        payload["warning"] = (
            f"Rule type {rule_type!r} is stored but not evaluated by the detection "
            "engine; only 'condition' rules run."
        )
    return payload


@router.put("/{rule_id}", response_model=dict)
async def update_rule(
    rule_id: str,
    rule_data: RuleUpdate,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_admin),
    organization: Organization = Depends(get_current_organization),
):
    """Update a custom detection rule."""
    rule = await _get_rule_or_404(db, rule_id, organization.id)

    new_condition = None
    if rule_data.condition is not None:
        new_condition = _validate_condition(rule_data.condition, rule.rule_type)
    new_severity = _validate_severity(rule_data.severity) if rule_data.severity is not None else None
    new_status = _validate_status(rule_data.status) if rule_data.status is not None else None

    if rule_data.display_name is not None:
        rule.display_name = rule_data.display_name
    if rule_data.description is not None:
        rule.description = rule_data.description
    if new_condition is not None:
        rule.condition = new_condition
        rule.condition_version += 1
    if new_severity is not None:
        rule.severity = new_severity
    if new_status is not None:
        rule.status = new_status
    if rule_data.mitre_techniques is not None:
        rule.mitre_techniques = rule_data.mitre_techniques
    if rule_data.mitre_tactics is not None:
        rule.mitre_tactics = rule_data.mitre_tactics
    if rule_data.tags is not None:
        rule.tags = rule_data.tags

    # A change to a stored rule is a new version of that rule. The previous
    # implementation incremented ``version`` after its return statement, so the
    # bump never happened.
    rule.version += 1
    rule.updated_at = datetime.now(timezone.utc)
    record_audit_event(
        db,
        action="rule.updated",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_user.id,
        actor_name=current_user.username,
        resource_type="rule",
        resource_id=rule.id,
        details={"version": rule.version, "changed_fields": sorted(rule_data.model_dump(exclude_none=True).keys())},
        request=http_request,
    )

    await db.commit()
    await db.refresh(rule)

    logger.info("rule_updated", rule_id=rule.id, updated_by=current_user.username)

    payload = _rule_payload(rule)
    payload["evaluation_supported"] = (rule.rule_type or "condition") in EVALUABLE_RULE_TYPES
    return payload


@router.post("/{rule_id}/test", response_model=RuleTestResponse)
async def test_rule(
    rule_id: str,
    test_data: RuleTestRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_analyst),
    organization: Organization = Depends(get_current_organization),
):
    """Test a rule against sample telemetry data."""
    from ...detection_rules.rule_model import DetectionEngine

    result = await db.execute(select(Rule).where(
        Rule.id == rule_id, Rule.organization_id == organization.id
    ))
    row = result.scalar_one_or_none()

    if row is not None:
        # A stored rule is a SQLAlchemy row; the engine evaluates DetectionRule
        # objects. Passing the row straight through failed on ``rule.rule_id``
        # and surfaced as HTTP 500 for every valid request.
        condition = _validate_condition(row.condition or "", row.rule_type or "condition")
        row.condition = condition
        engine_rule = rule_from_orm(row)
        # Testing asks "would this condition match this sample". That question is
        # exactly what an analyst needs answered for a draft, staging or disabled
        # rule; lifecycle state only decides whether *live* telemetry is
        # evaluated. Without this the dry run reported matched=false for every
        # rule that was not already active.
        engine_rule = engine_rule.model_copy(update={"enabled": True, "status": "active"})
        engine = DetectionEngine([engine_rule])
        return _dry_run(engine_rule.rule_id, engine_rule.rule_name, engine, test_data)

    for builtin in ALL_RULES:
        if builtin.rule_id == rule_id:
            engine = DetectionEngine([builtin])
            return _dry_run(builtin.rule_id, builtin.rule_name, engine, test_data)

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="Rule not found"
    )


def _dry_run(
    rule_id: str,
    rule_name: str,
    engine,
    test_data: "RuleTestRequest",
) -> RuleTestResponse:
    """Evaluate a rule against the supplied sample telemetry.

    A structurally invalid rule is reported as an error rather than as
    "did not match": the two are different facts and an analyst needs to know
    which one they are looking at.
    """
    try:
        results = engine.evaluate(test_data.telemetry)
    except ConditionEvaluationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Rule condition is invalid: {exc}",
        ) from exc

    result = results[0] if results else None
    matched = result is not None

    if test_data.expected is not None and test_data.expected != matched:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                f"Rule {rule_id} expected matched={test_data.expected} "
                f"but evaluated to matched={matched}"
            ),
        )

    return RuleTestResponse(
        rule_id=rule_id,
        rule_name=rule_name,
        matched=matched,
        result=result.to_alert_dict() if result else None,
    )


@router.post("/{rule_id}/promote", response_model=dict)
async def promote_rule(
    rule_id: str,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_admin),
    organization: Organization = Depends(get_current_organization),
):
    """Promote a rule from staging to active."""
    rule = await _get_rule_or_404(db, rule_id, organization.id)

    # Promoting hands the rule to live detection, so it must be evaluable first.
    condition = _validate_condition(rule.condition or "", rule.rule_type or "condition")

    rule.condition = condition
    rule.status = RuleStatusEnum.ACTIVE
    rule.promoted_from_staging_at = datetime.now(timezone.utc)
    rule.promoted_by = current_user.username
    rule.updated_at = datetime.now(timezone.utc)
    record_audit_event(
        db,
        action="rule.promoted",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_user.id,
        actor_name=current_user.username,
        resource_type="rule",
        resource_id=rule.id,
        details={"status": "active"},
        request=http_request,
    )

    await db.commit()

    logger.info("rule_promoted", rule_id=rule_id, promoted_by=current_user.username)

    return {"message": "Rule promoted to active", "rule_id": rule_id, "status": "active"}


@router.post("/{rule_id}/demote", response_model=dict)
async def demote_rule(
    rule_id: str,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_admin),
    organization: Organization = Depends(get_current_organization),
):
    """Demote a rule from active to staging."""
    rule = await _get_rule_or_404(db, rule_id, organization.id)

    rule.status = RuleStatusEnum.STAGING
    rule.updated_at = datetime.now(timezone.utc)
    record_audit_event(
        db,
        action="rule.demoted",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_user.id,
        actor_name=current_user.username,
        resource_type="rule",
        resource_id=rule.id,
        details={"status": "staging"},
        request=http_request,
    )

    await db.commit()

    logger.info("rule_demoted", rule_id=rule_id, demoted_by=current_user.username)

    return {"message": "Rule demoted to staging", "rule_id": rule_id, "status": "staging"}


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_rule(
    rule_id: str,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_admin),
    organization: Organization = Depends(get_current_organization),
):
    """Delete a custom detection rule."""
    rule = await _get_rule_or_404(db, rule_id, organization.id)

    record_audit_event(
        db,
        action="rule.deleted",
        organization_id=organization.id,
        actor_type=AuditActorType.USER,
        actor_id=current_user.id,
        actor_name=current_user.username,
        resource_type="rule",
        resource_id=rule.id,
        details={"name": rule.name},
        request=http_request,
    )
    await db.delete(rule)
    await db.commit()

    logger.info("rule_deleted", rule_id=rule_id, deleted_by=current_user.username)
