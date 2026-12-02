"""Suppression evaluation for alerts as they are created.

``SuppressionRule`` rows were stored, listed and editable, but nothing consulted
them: an alert was created as ``new`` even when an analyst had suppressed the
rule, the agent, or a matching condition. This module decides, for one candidate
alert, whether an active suppression applies.

Design rules:

* Tenant scope is not negotiable — callers pass the agent's organisation and only
  that organisation's suppressions are ever loaded.
* Expiry and ``is_active`` are evaluated at matching time, not only at load time,
  so a suppression that lapses mid-batch stops applying.
* A suppression with an unparseable condition matches nothing. An unreadable
  expression must never behave like "match everything".
* Scope, severity and condition must all agree. A ``rule``-scoped suppression
  never touches another rule's alert, which is what stops suppression from
  quietly discarding unrelated alerts.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from sqlalchemy import select

from ..models.suppression import SuppressionRule, SuppressionType
from .condition_evaluator import ConditionEvaluationError, ConditionEvaluator

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SuppressionMatch:
    """The suppression that applied to one candidate alert."""

    suppression_id: str
    name: str
    scope: str
    reason: str

    def to_details(self) -> Dict[str, Any]:
        return {
            "suppression_rule_id": self.suppression_id,
            "suppression_rule_name": self.name,
            "scope": self.scope,
            "reason": self.reason,
        }


def _as_utc(value: Optional[datetime]) -> Optional[datetime]:
    """SQLite returns naive datetimes; compare them as UTC."""

    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def suppression_is_effective(
    rule: SuppressionRule, now: Optional[datetime] = None
) -> bool:
    """An active suppression whose expiry has not passed."""

    if not rule.is_active:
        return False
    expires_at = _as_utc(rule.expires_at)
    if expires_at is None:
        return True
    return (now or datetime.now(timezone.utc)) < expires_at


async def load_active_suppressions(db, organization_id: str) -> List[SuppressionRule]:
    """Load the organisation's currently effective suppressions, once per batch."""

    rows = (
        await db.execute(
            select(SuppressionRule).where(
                SuppressionRule.organization_id == organization_id,
                SuppressionRule.is_active.is_(True),
            )
        )
    ).scalars().all()

    now = datetime.now(timezone.utc)
    return [row for row in rows if suppression_is_effective(row, now)]


def _scope_of(rule: SuppressionRule) -> str:
    return str(getattr(rule.rule_type, "value", rule.rule_type) or "").lower()


def _scope_matches(
    rule: SuppressionRule,
    scope: str,
    rule_id: str,
    rule_name: str,
    agent_id: str,
) -> bool:
    if scope == SuppressionType.GLOBAL.value:
        return True
    if scope == SuppressionType.RULE.value:
        target = rule.target_id
        return bool(target) and target in (rule_id, rule_name)
    if scope == SuppressionType.AGENT.value:
        return bool(rule.target_id) and rule.target_id == agent_id
    # ``alert``-scoped suppressions target an existing alert id. A new alert has
    # no id yet, so they cannot apply here; they are handled by alert triage.
    return False


def evaluate_suppressions(
    suppressions: Sequence[SuppressionRule],
    *,
    rule_id: str,
    rule_name: str,
    severity: str,
    agent_id: str,
    telemetry: Dict[str, Any],
) -> Optional[SuppressionMatch]:
    """Return the first suppression that applies to a candidate alert."""

    evaluator = ConditionEvaluator()

    for rule in suppressions:
        if not suppression_is_effective(rule):
            continue

        scope = _scope_of(rule)
        if not _scope_matches(rule, scope, rule_id, rule_name, agent_id):
            continue

        if rule.severity:
            if str(rule.severity).lower() != str(severity).lower():
                continue

        condition = (rule.condition or "").strip()
        if condition:
            try:
                if not evaluator.evaluate(condition, telemetry):
                    continue
            except ConditionEvaluationError as exc:
                logger.warning(
                    "suppression_condition_invalid suppression_id=%s error=%s",
                    rule.id,
                    exc,
                )
                continue

        reason = f"matched {scope} suppression rule '{rule.name}'"
        if rule.severity:
            reason += f" for severity {rule.severity}"
        if condition:
            reason += f" condition {condition!r}"
        return SuppressionMatch(
            suppression_id=rule.id,
            name=rule.name,
            scope=scope,
            reason=reason,
        )

    return None
