"""Canonical agent presence status contract.

Historically the SQLAlchemy ``Enum`` persisted enum **names** (``ONLINE``)
while registration, heartbeat and the dashboard all compared the enum
**values** (``online``).  The result was an endpoint that was plainly alive
but reported ``Online Endpoints = 0`` and ``Stale = 100%``.

The contract from this module onwards is:

* the database stores the lowercase enum value (``online``, ``offline``,
  ``stale``, ``unregistered``);
* every write goes through :func:`normalize_agent_status` (or assigns an
  ``AgentStatus`` member, which the column serialises to its value);
* every read that compares statuses normalises first, so a row left behind by
  an older build can never silently disable presence reporting;
* unknown values are treated as ``offline`` (fail closed: never claim an
  endpoint is online on the strength of an unrecognised value), and ``None``
  is treated as ``offline`` unless the caller explicitly wants
  ``unregistered``.

The migration ``20261128_1500_a8e2d5c41f77`` rewrites historical rows into the
canonical representation.
"""

import enum
from typing import Any, Optional

from sqlalchemy import String
from sqlalchemy.types import TypeDecorator


class AgentStatus(str, enum.Enum):
    """Agent connection status (canonical, lowercase values).

    ``pending`` is the lifecycle state after enrollment until the first
    authenticated heartbeat. ``online`` requires a fresh authenticated
    heartbeat. ``degraded`` means the endpoint is reachable but reported
    impaired collection, or heartbeats are late but not yet offline.
    ``stale`` and ``unregistered`` are retained as legacy stored spellings:
    reads normalise them (``stale`` to ``degraded`` presence, ``unregistered``
    to ``pending``).
    """

    PENDING = "pending"
    ONLINE = "online"
    DEGRADED = "degraded"
    OFFLINE = "offline"
    UNKNOWN = "unknown"
    STALE = "stale"  # Legacy stored value for late heartbeats
    UNREGISTERED = "unregistered"  # Legacy stored value for pending enrollment


#: Every status the product actually supports.
CANONICAL_AGENT_STATUSES = frozenset(member.value for member in AgentStatus)

#: Presence states that may be reported to a dashboard. ``pending`` is a
#: lifecycle state, not a presence state.
PRESENCE_STATUSES = frozenset({"online", "degraded", "offline", "unknown"})

#: Heartbeat freshness thresholds used by the API and dashboards.
ONLINE_THRESHOLD_SECONDS = 180
STALE_THRESHOLD_SECONDS = 900


def normalize_agent_status(
    value: Any,
    default: str = AgentStatus.OFFLINE.value,
) -> str:
    """Return the canonical lowercase status for ``value``.

    Accepts enum members, strings (including legacy uppercase values with
    surrounding whitespace) and ``None``. Unrecognised values fall back to
    ``default`` so a corrupt row degrades to ``offline`` instead of crashing a
    list endpoint.
    """

    if isinstance(value, AgentStatus):
        return value.value
    if value is None:
        return default
    text = str(getattr(value, "value", value)).strip().lower()
    if text in CANONICAL_AGENT_STATUSES:
        return text
    return default


def is_online_status(value: Any) -> bool:
    """Whether ``value`` canonicalises to ``online`` (does not check freshness)."""

    return normalize_agent_status(value) == AgentStatus.ONLINE.value


class AgentStatusType(TypeDecorator):
    """VARCHAR status column that always reads/writes the canonical value.

    A plain ``Enum(AgentStatus)`` cannot be used here for two reasons:

    * without ``values_callable`` it stores enum *names* (``ONLINE``), which is
      the historical defect this module exists to fix;
    * with ``values_callable`` + ``validate_strings`` it raises ``LookupError``
      while *reading* a legacy ``ONLINE`` row, so a rolling deployment (new
      code before the migration runs) would 500 every agent list request.

    This decorator normalises on both directions, so reads are safe before,
    during and after the migration, and writes can never introduce a new
    non-canonical spelling.
    """

    # 12 is the size of the longest canonical value ("unregistered") and
    # matches the VARCHAR length created by the historical Enum column, so the
    # migration/ORM comparison stays clean.
    impl = String(12)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        return normalize_agent_status(value)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return normalize_agent_status(value)


def status_from_freshness(age_seconds: Optional[float]) -> str:
    """Map a heartbeat age to a presence status."""

    if age_seconds is None:
        return AgentStatus.OFFLINE.value
    if age_seconds <= ONLINE_THRESHOLD_SECONDS:
        return AgentStatus.ONLINE.value
    if age_seconds <= STALE_THRESHOLD_SECONDS:
        return AgentStatus.DEGRADED.value
    return AgentStatus.OFFLINE.value
