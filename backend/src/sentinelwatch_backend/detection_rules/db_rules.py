"""Bridge between organisation-owned database rules and the detection engine.

The rules API stores custom rules as SQLAlchemy rows (``models.Rule``) while the
detection engine evaluates ``DetectionRule`` objects. Handing the ORM row to
``DetectionEngine`` (what the API and the telemetry-ingestion path used to do)
fails on the first attribute the detector reads, ``rule.rule_id``, so database
rules were never evaluated and rule testing returned HTTP 500.

This module is the single place where the two representations meet.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import List

from sqlalchemy import select

from ..models.detection_rule import Rule, RuleStatus
from .condition_evaluator import ConditionEvaluationError, validate_condition
from .rule_model import DetectionRule

logger = logging.getLogger(__name__)

# Database rule ids are prefixed so they can never collide with a built-in
# rule id ("PR-001") and so an alert's rule_id says where the rule came from.
DB_RULE_PREFIX = "db:"

# The engine executes ``condition`` rules only; correlation and threshold rules
# are stored for authoring but have no evaluator. Loading them would add rules
# that can never fire, so they are skipped and reported by the API instead.
EVALUABLE_RULE_TYPES = ("condition",)

# ``Rule`` has no confidence or duplicate-window column. These defaults keep the
# engine's contract satisfied without inventing per-rule values the analyst
# never chose.
DEFAULT_RULE_CONFIDENCE = 50.0
DEFAULT_DUPLICATE_WINDOW_SECONDS = 3600


def db_rule_id(row_id: str) -> str:
    """Engine-facing id for a stored rule."""

    return f"{DB_RULE_PREFIX}{row_id}"


def is_db_rule_id(rule_id: str) -> bool:
    """Whether an engine rule id refers to a stored (database) rule."""

    return bool(rule_id) and rule_id.startswith(DB_RULE_PREFIX)


def _enum_value(value: object, default: str) -> str:
    if value is None:
        return default
    return str(getattr(value, "value", value))


def rule_from_orm(row: Rule) -> DetectionRule:
    """Convert a stored rule row into the engine's rule model.

    Raises whatever ``DetectionRule`` validation raises; callers that accept
    user input must validate the condition first.
    """

    now = datetime.now(timezone.utc)
    status = _enum_value(row.status, RuleStatus.DRAFT.value)
    active = status == RuleStatus.ACTIVE.value
    created_at = row.created_at or now
    updated_at = row.updated_at or created_at

    return DetectionRule(
        rule_id=db_rule_id(row.id),
        rule_name=row.display_name or row.name,
        description=row.description or row.display_name or row.name,
        rule_type=row.rule_type or "condition",
        category="custom",
        severity=_enum_value(row.severity, "medium"),
        confidence=DEFAULT_RULE_CONFIDENCE,
        condition=row.condition or "",
        condition_version=row.condition_version or 1,
        mitre_techniques=list(row.mitre_techniques) if row.mitre_techniques else None,
        mitre_tactics=list(row.mitre_tactics) if row.mitre_tactics else None,
        version=row.version or 1,
        created_at=created_at,
        created_by=row.author,
        last_modified=updated_at,
        last_modified_by=row.owner,
        status=status,
        enabled=active,
        duplicate_window_seconds=DEFAULT_DUPLICATE_WINDOW_SECONDS,
    )


async def load_active_db_rules(db, organization_id: str) -> List[DetectionRule]:
    """Load the organisation's active stored rules as engine rules.

    A row that cannot be evaluated (unsupported rule type, invalid condition) is
    skipped and logged. Ingestion must not fail for every agent because one
    analyst saved a rule the evaluator cannot parse: the fault is with that one
    rule, and the remaining rules still run.
    """

    rows = (
        await db.execute(
            select(Rule)
            .where(
                Rule.organization_id == organization_id,
                Rule.status == RuleStatus.ACTIVE,
                Rule.deleted_at.is_(None),
            )
            .order_by(Rule.name)
        )
    ).scalars().all()

    rules: List[DetectionRule] = []
    for row in rows:
        rule_type = row.rule_type or "condition"
        if rule_type not in EVALUABLE_RULE_TYPES:
            logger.info(
                "db_rule_type_not_evaluable rule_id=%s rule_type=%s", row.id, rule_type
            )
            continue
        try:
            validate_condition(row.condition or "")
            rules.append(rule_from_orm(row))
        except (ConditionEvaluationError, ValueError, TypeError) as exc:
            logger.warning("db_rule_condition_invalid rule_id=%s error=%s", row.id, exc)
            continue

    return rules
