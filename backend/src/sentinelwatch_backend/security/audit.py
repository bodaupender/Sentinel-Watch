"""Persistence helpers for tenant-visible security audit events.

The ``audit_log`` model is append-only from the API's point of view: there is
no update or delete endpoint. These helpers build rows with request context
and redacted details so no credential can be persisted by accident.
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import Request

from .redaction import sanitize_details


def request_context(request: Optional[Request]) -> dict:
    """Return client IP, user agent and request ID for an audit row."""
    if request is None:
        return {"ip_address": None, "user_agent": None, "request_id": None}
    client_ip = request.client.host if request.client else None
    return {
        "ip_address": client_ip,
        "user_agent": (request.headers.get("user-agent") or "")[:512] or None,
        "request_id": getattr(request.state, "request_id", None),
    }


def record_audit_event(
    db,
    *,
    action: str,
    organization_id: str,
    actor_type: Any,
    actor_id: str,
    actor_name: Optional[str] = None,
    resource_type: Optional[str] = None,
    resource_id: Optional[str] = None,
    details: Optional[dict] = None,
    result: Any = None,
    error_message: Optional[str] = None,
    request: Optional[Request] = None,
):
    """Add (but do not commit) a redacted AuditLog row and return it."""
    from ..models.audit import AuditLog, AuditResult

    context = request_context(request)
    row = AuditLog.create(
        action=action,
        organization_id=organization_id,
        actor_type=actor_type,
        actor_id=str(actor_id) if actor_id is not None else "unknown",
        actor_name=actor_name,
        resource_type=resource_type,
        resource_id=resource_id,
        details=sanitize_details(details or {}),
        ip_address=context["ip_address"],
        user_agent=context["user_agent"],
        request_id=context["request_id"],
        result=result if result is not None else AuditResult.SUCCESS,
        error_message=error_message,
    )
    db.add(row)
    return row
