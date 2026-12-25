"""Safe HTML and plain-text notification templates.

Every dynamic value is HTML-escaped. Subjects strip control characters. The
templates never include API keys or provider secrets.
"""

from __future__ import annotations

import html
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import quote


@dataclass(frozen=True)
class RenderedEmail:
    subject: str
    html_body: str
    text_body: str
    title: str
    body: str


_SUBJECTS = {
    "verification_code": "Your SentinelWatch verification code",
    "password_reset": "Reset your SentinelWatch password",
    "password_changed": "Your SentinelWatch password was changed",
    "email_verification": "Verify your SentinelWatch email address",
    "email_changed": "Your SentinelWatch email address was changed",
    "suspicious_login": "New sign-in to your SentinelWatch account",
    "account_locked": "Your SentinelWatch account is locked",
    "role_changed": "Your SentinelWatch role or privileges changed",
    "invitation": "You are invited to join {organization} on SentinelWatch",
    "invitation_accepted": "Your SentinelWatch invitation was accepted",
    "membership_added": "You were added to {organization} on SentinelWatch",
    "membership_removed": "You were removed from {organization} on SentinelWatch",
    "critical_alert": "Critical security alert: {rule_name}",
    "high_alert": "High severity security alert: {rule_name}",
    "incident_assigned": "Alert assigned: {rule_name}",
    "incident_reassigned": "Alert reassigned: {rule_name}",
    "incident_escalated": "Alert escalated: {rule_name}",
    "incident_resolved": "Alert resolved: {rule_name}",
    "endpoint_offline": "Endpoint offline: {hostname}",
    "endpoint_recovered": "Endpoint recovered: {hostname}",
    "agent_health_degraded": "Agent health degraded: {hostname}",
    "collector_failure": "Telemetry collector failure: {hostname}",
    "digest_daily": "SentinelWatch daily security digest",
    "digest_weekly": "SentinelWatch weekly SOC report",
    "digest_monthly": "SentinelWatch monthly security report",
    "endpoint_health_summary": "SentinelWatch endpoint health summary",
    "incident_summary": "SentinelWatch incident summary",
    "admin_account_notice": "SentinelWatch account notice",
    "organization_notice": "SentinelWatch organization notice",
}


def _clean_subject(value: str) -> str:
    return " ".join(value.replace("\r", " ").replace("\n", " ").split())[:240]


class _SafeFormatMap(dict):
    def __missing__(self, key: str) -> str:
        return ""


def safe_url(base: str, path: str, params: Optional[dict[str, str]] = None) -> str:
    """Build an allowlisted http(s) URL without accepting a caller origin."""
    base = (base or "").strip().rstrip("/")
    if not base.startswith(("https://", "http://")):
        return ""
    if not path.startswith("/"):
        path = "/" + path
    url = base + path
    if params:
        query = "&".join(
            f"{quote(str(key), safe='')}={quote(str(value), safe='')}"
            for key, value in params.items()
        )
        if query:
            url += "?" + query
    return url


def render_notification(
    kind: str,
    context: dict[str, Any],
    frontend_url: str,
    action_path: Optional[str] = None,
) -> RenderedEmail:
    ctx = {key: ("" if value is None else str(value)) for key, value in (context or {}).items()}
    template_title = _SUBJECTS.get(kind, "SentinelWatch notification")
    subject_context = _SafeFormatMap(organization=ctx.get("organization_name", ""))
    subject_context.update(ctx)
    try:
        title = ctx.get("title") or template_title.format_map(subject_context)
    except (ValueError, KeyError):
        title = "SentinelWatch notification"
    title = _clean_subject(title)
    body = ctx.get("message") or ctx.get("body") or "You have a new SentinelWatch notification."
    lines = [line.strip() for line in body.splitlines() if line.strip()]
    details = []
    for label, key in (
        ("Account", "username"),
        ("Email", "email"),
        ("Organization", "organization_name"),
        ("Role", "role"),
        ("Endpoint", "hostname"),
        ("Rule", "rule_name"),
        ("Severity", "severity"),
        ("Time (UTC)", "occurred_at"),
    ):
        value = ctx.get(key)
        if value:
            details.append((label, value))

    cta_url = ctx.get("action_url") or ""
    cta_label = ctx.get("action_label") or "Open SentinelWatch"
    if not cta_url and action_path:
        cta_url = safe_url(frontend_url, action_path)
    if not cta_url.startswith(("https://", "http://")):
        cta_url = ""

    footer = "This is an automated SentinelWatch notification. Do not reply with passwords or codes."
    if ctx.get("security_notice"):
        footer += " " + ctx["security_notice"]

    html_parts = [
        "<!doctype html><html><body style=\"margin:0;padding:24px;background:#f4f6f9;color:#172033;font-family:Arial,Helvetica,sans-serif;\">",
        "<div style=\"max-width:600px;margin:0 auto;background:#ffffff;border:1px solid #dbe2ea;border-radius:8px;padding:28px;\">",
        f"<h1 style=\"font-size:20px;margin:0 0 16px;\">{html.escape(title)}</h1>",
    ]
    for line in lines:
        html_parts.append(
            f"<p style=\"font-size:14px;line-height:1.55;margin:0 0 12px;\">{html.escape(line)}</p>"
        )
    if details:
        html_parts.append("<table style=\"width:100%;border-collapse:collapse;margin:16px 0;font-size:13px;\">")
        for label, value in details:
            html_parts.append(
                "<tr>"
                f"<th style=\"text-align:left;padding:6px 8px;border:1px solid #e2e8f0;background:#f8fafc;width:34%;\">{html.escape(label)}</th>"
                f"<td style=\"padding:6px 8px;border:1px solid #e2e8f0;\">{html.escape(value)}</td>"
                "</tr>"
            )
        html_parts.append("</table>")
    if cta_url:
        html_parts.append(
            f"<p style=\"margin:20px 0;\"><a href=\"{html.escape(cta_url, quote=True)}\" "
            "style=\"display:inline-block;background:#1d4ed8;color:#ffffff;text-decoration:none;"
            f"padding:10px 18px;border-radius:6px;font-size:14px;\">{html.escape(cta_label)}</a></p>"
        )
        html_parts.append(
            f"<p style=\"font-size:12px;color:#64748b;word-break:break-all;\">{html.escape(cta_url)}</p>"
        )
    html_parts.append("<hr style=\"border:0;border-top:1px solid #e2e8f0;margin:24px 0 12px;\">")
    html_parts.append(f"<p style=\"font-size:12px;color:#64748b;margin:0;\">{html.escape(footer)}</p>")
    html_parts.append("</div></body></html>")

    text_lines = [title, ""]
    text_lines.extend(lines)
    if details:
        text_lines.append("")
        text_lines.extend(f"{label}: {value}" for label, value in details)
    if cta_url:
        text_lines.extend(["", f"{cta_label}: {cta_url}"])
    text_lines.extend(["", footer])
    return RenderedEmail(
        subject=title,
        html_body="".join(html_parts),
        text_body="\n".join(text_lines),
        title=title,
        body="\n".join(lines),
    )
