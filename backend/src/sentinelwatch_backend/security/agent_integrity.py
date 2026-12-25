"""Agent integrity and heartbeat liveness checks.

Tamper *detection* only: these checks raise alerts when an agent reports a
binary or configuration mismatch, when its reported binary hash changes
between heartbeats, or when a previously active agent stops sending
heartbeats for longer than the configured threshold. They do not prevent an
administrator (or local attacker) from stopping the service.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select

from ..models.agent_status import STALE_THRESHOLD_SECONDS
from ..models.audit import AuditActorType, AuditResult

INTEGRITY_DEDUP_WINDOW_SECONDS = 3600
LIVENESS_ALERT_RULE_ID = "AGT-004"
LIVENESS_ALERT_INTERVAL_SECONDS = 86400
LIVENESS_LOOKBACK = timedelta(days=7)


def evaluate_integrity_report(
    previous_health: Optional[Dict[str, Any]],
    health: Optional[Dict[str, Any]],
) -> List[Dict[str, str]]:
    """Return tamper findings for one heartbeat payload.

    A finding is produced when the agent reports ``binary_modified`` or
    ``config_modified``, or when the reported executable SHA-256 differs from
    the hash in the previous heartbeat stored by the server. A server-side hash
    comparison is stronger than a local baseline because a local attacker
    cannot rewrite the server's copy.
    """
    findings: List[Dict[str, str]] = []
    if not isinstance(health, dict):
        return findings
    integrity = health.get("integrity")
    if not isinstance(integrity, dict):
        return findings

    if integrity.get("binary_modified") is True:
        findings.append({
            "rule_id": "AGT-001",
            "rule_name": "Agent Binary Integrity Mismatch",
            "severity": "high",
            "summary": "Agent reported that its executable hash differs from the recorded baseline",
        })
    if integrity.get("config_modified") is True:
        findings.append({
            "rule_id": "AGT-002",
            "rule_name": "Agent Configuration File Tampered",
            "severity": "high",
            "summary": "Agent reported an unauthorized local configuration file change",
        })

    previous_integrity = (
        previous_health.get("integrity") if isinstance(previous_health, dict) else None
    )
    if isinstance(previous_integrity, dict) and not any(
        finding["rule_id"] == "AGT-001" for finding in findings
    ):
        previous_hash = previous_integrity.get("binary_sha256")
        current_hash = integrity.get("binary_sha256")
        if (
            isinstance(previous_hash, str)
            and isinstance(current_hash, str)
            and previous_hash
            and current_hash
            and previous_hash != current_hash
        ):
            findings.append({
                "rule_id": "AGT-001",
                "rule_name": "Agent Binary Integrity Mismatch",
                "severity": "high",
                "summary": "Agent executable hash changed since the previous heartbeat",
            })
    return findings


async def raise_integrity_alerts(
    db,
    *,
    agent,
    findings: List[Dict[str, str]],
    now: Optional[datetime] = None,
) -> int:
    """Create one deduplicated alert per integrity finding; return count."""
    if not findings:
        return 0
    from ..models.alert import Alert
    from ..models.audit import AuditLog

    now = now or datetime.now(timezone.utc)
    created = 0
    for finding in findings:
        dedup_key = f"{finding['rule_id']}|{agent.id}"
        existing = (
            await db.execute(
                select(Alert.id).where(
                    Alert.agent_id == agent.id,
                    Alert.rule_id == finding["rule_id"],
                    Alert.dedup_key == dedup_key,
                    Alert.created_at >= now - timedelta(seconds=INTEGRITY_DEDUP_WINDOW_SECONDS),
                )
            )
        ).first()
        if existing is not None:
            continue
        db.add(
            Alert(
                agent_id=agent.id,
                rule_id=finding["rule_id"],
                rule_name=finding["rule_name"],
                severity=finding["severity"],
                status="new",
                summary=finding["summary"],
                description=finding["summary"],
                dedup_key=dedup_key,
                dedup_window_seconds=INTEGRITY_DEDUP_WINDOW_SECONDS,
                first_seen=now,
                last_seen=now,
                occurrence_count=1,
                mitre_techniques=["T1562"],
                mitre_tactics=["defense-evasion"],
                created_at=now,
                updated_at=now,
            )
        )
        audit_row = AuditLog.create(
            action="agent.tamper_detected",
            organization_id=agent.organization_id,
            actor_type=AuditActorType.AGENT,
            actor_id=agent.id,
            actor_name=agent.hostname,
            resource_type="agent",
            resource_id=agent.id,
            details={"rule_id": finding["rule_id"], "summary": finding["summary"]},
            result=AuditResult.SUCCESS,
        )
        audit_row.timestamp = now
        db.add(audit_row)
        created += 1
    return created


async def check_agent_liveness(
    db,
    *,
    now: Optional[datetime] = None,
    threshold_seconds: int = STALE_THRESHOLD_SECONDS,
    alert_interval_seconds: int = LIVENESS_ALERT_INTERVAL_SECONDS,
) -> List[str]:
    """Create missed-heartbeat alerts for previously active agents.

    Considers only agents that are not deleted, have sent at least one
    heartbeat in the last seven days, and whose last heartbeat is older than
    ``threshold_seconds``. One alert is created per agent per interval.
    Returns the list of agent IDs that received a new alert.
    """
    from ..models.agent import Agent
    from ..models.agent_status import AgentStatus, normalize_agent_status
    from ..models.alert import Alert
    from ..models.audit import AuditLog

    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(seconds=threshold_seconds)
    recent_floor = now - LIVENESS_LOOKBACK
    cutoff_naive = cutoff.replace(tzinfo=None) if now.tzinfo is None else cutoff
    rows = (
        await db.execute(
            select(Agent).where(
                Agent.deleted_at.is_(None),
                Agent.last_heartbeat.is_not(None),
                Agent.last_heartbeat < cutoff_naive,
                Agent.last_heartbeat >= recent_floor,
            )
        )
    ).scalars().all()

    alerted: List[str] = []
    changed = False
    for agent in rows:
        last_heartbeat = agent.last_heartbeat
        if last_heartbeat is not None and last_heartbeat.tzinfo is None:
            last_heartbeat = last_heartbeat.replace(tzinfo=timezone.utc)
        silent_seconds = int((now - last_heartbeat).total_seconds()) if last_heartbeat else 0
        # Persist the offline transition independently of alert throttling so a
        # stale stored "online" value never survives a backend restart.
        transitioned_offline = False
        if silent_seconds > threshold_seconds and normalize_agent_status(
            getattr(agent, "status", None)
        ) in (AgentStatus.ONLINE.value, AgentStatus.DEGRADED.value, AgentStatus.STALE.value):
            agent.status = AgentStatus.OFFLINE.value
            changed = True
            transitioned_offline = True
            from ..notifications.service import notify_endpoint_event
            await notify_endpoint_event(
                db,
                agent=agent,
                kind="endpoint_offline",
                severity="high",
                message=(
                    f"Endpoint {agent.hostname} has not sent an authenticated heartbeat for "
                    f"{silent_seconds} seconds (threshold {threshold_seconds} seconds)."
                ),
                event_key=(last_heartbeat.isoformat() if last_heartbeat else now.strftime("%Y-%m-%dT%H:%M")),
            )
        _ = transitioned_offline
        dedup_key = f"{LIVENESS_ALERT_RULE_ID}|{agent.id}"
        existing = (
            await db.execute(
                select(Alert.id).where(
                    Alert.agent_id == agent.id,
                    Alert.rule_id == LIVENESS_ALERT_RULE_ID,
                    Alert.created_at >= now - timedelta(seconds=alert_interval_seconds),
                )
            )
        ).first()
        if existing is not None:
            continue
        summary = f"Agent {agent.hostname} has not sent a heartbeat for {silent_seconds} seconds"
        db.add(
            Alert(
                agent_id=agent.id,
                rule_id=LIVENESS_ALERT_RULE_ID,
                rule_name="Agent Heartbeat Missed",
                severity="high",
                status="new",
                summary=summary,
                description=(
                    "The endpoint stopped reporting unexpectedly. Verify the agent service, "
                    "network connectivity and any local tampering with the service."
                ),
                dedup_key=dedup_key,
                dedup_window_seconds=alert_interval_seconds,
                first_seen=now,
                last_seen=now,
                occurrence_count=1,
                mitre_techniques=["T1562.001"],
                mitre_tactics=["defense-evasion"],
                created_at=now,
                updated_at=now,
            )
        )
        audit_row = AuditLog.create(
            action="agent.heartbeat_missed",
            organization_id=agent.organization_id,
            actor_type=AuditActorType.SYSTEM,
            actor_id="agent-liveness-check",
            actor_name="agent-liveness-check",
            resource_type="agent",
            resource_id=agent.id,
            details={"silent_seconds": silent_seconds, "threshold_seconds": threshold_seconds},
            result=AuditResult.SUCCESS,
        )
        audit_row.timestamp = now
        db.add(audit_row)
        alerted.append(agent.id)
    if alerted or changed:
        await db.commit()
    return alerted
