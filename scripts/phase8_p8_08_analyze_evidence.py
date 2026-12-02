"""Consolidate the P8-08 browser observations into a route/scenario matrix.

Reads every ``runs/*/browser/*.json`` record written by the verification harness
(``scripts/phase8_p8_08_frontend_verify.py`` via ``POST /__evidence``) and emits:

  docs/phase8/p8-08-frontend-evidence/route-matrix.json
  docs/phase8/p8-08-frontend-evidence/route-matrix.csv
  docs/phase8/p8-08-frontend-evidence/summary.json

Usage:  python scripts/phase8_p8_08_analyze_evidence.py
"""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "docs" / "phase8" / "p8-08-frontend-evidence"

SCENARIO_ORDER = ["A", "B", "C", "D", "E"]

# Manual verdicts from reviewing the captures (DOM text, screenshots, proxy log).
# The automatic classifier only sees a DOM snapshot and cannot judge whether an empty
# table was the correct empty state or a swallowed failure.
MANUAL: dict[tuple[str, str], tuple[str, str]] = {
    ("login", "A"): ("PASS", "Sign-in form renders; successful login redirects to the dashboard."),
    ("dashboard", "A"): ("PASS", "Real stats (1 endpoint, counts) rendered."),
    ("dashboard", "B"): ("PASS", "Explicit empty copy per widget, no error banner."),
    ("dashboard", "C"): ("PASS", "ApiErrorBanner 'Some dashboard data could not be loaded' with per-source reasons and Retry all; stats show 'Unavailable'."),
    ("dashboard", "C2"): ("FAIL", "Second load under identical http500 mode rendered zeros with no banner and no retry (error surfacing is inconsistent)."),
    ("agents", "A"): ("PASS", "Agent table rendered real data."),
    ("agents", "B"): ("PASS", "Intentional empty state."),
    ("agents", "C"): ("CRASH", "TypeError undefined.data at AgentsPage.tsx:555, root unmounted."),
    ("endpoints", "A"): ("PASS", "Enrolled agent row rendered."),
    ("endpoints", "B"): ("PASS", "Intentional empty table."),
    ("endpoints", "C"): ("FAIL", "HTTP 500 -> 'Enrolled Agents (0)' and '0 results', no error, no retry (EndpointsPage imports no error UI)."),
    ("endpoints", "D"): ("FAIL", "401/403 -> identical empty table; no 'Session expired'/'Access denied'."),
    ("processes", "A"): ("PASS", "Process table rendered real rows."),
    ("processes", "B"): ("PASS", "Intentional empty state."),
    ("processes", "C"): ("FAIL", "HTTP 500 -> 'No processes found', no error, no retry even after 6s."),
    ("process-explorer", "A"): ("PASS", "Process explorer grid rendered."),
    ("process-explorer", "B"): ("PASS", "Intentional empty state."),
    ("process-explorer", "C"): ("FAIL", "HTTP 500 -> 'No processes match the current filters', no error, no retry."),
    ("services", "A"): ("CRASH", "Rules-of-Hooks violation (useQuery after early returns) unmounts the app on real data."),
    ("services", "B"): ("CRASH", "Same hooks violation in the empty state."),
    ("services", "C"): ("CRASH", "Same hooks violation on the failure transition."),
    ("service-detail", "A"): ("CRASH", "TypeError reading 'map' of null on service.dependencies; root unmounted."),
    ("service-detail", "C"): ("PARTIAL", "HTTP 500 -> error card with Retry (good); Retry did not issue a request in the long-lived tab."),
    ("service-detail", "D"): ("PARTIAL", "401 and 403 -> generic 'Request failed'; shared classifier's 'Session expired'/'Access denied' is not used."),
    ("service-detail", "E"): ("FAIL", "Recovery click did not refetch; reloading in live mode crashes on null dependencies."),
    ("alerts", "A"): ("PASS", "Alert list rendered real data."),
    ("alerts", "B"): ("PASS", "Intentional empty state."),
    ("alerts", "C"): ("CRASH", "TypeError undefined.data at AlertsPage.tsx:548, root unmounted."),
    ("alerts", "D"): ("CRASH", "Same crash on 401, so no session-expiry message can appear."),
    ("ai-investigation", "A"): ("PASS", "Workspace renders; no alerts to investigate in the seed."),
    ("ai-investigation", "B"): ("PASS", "Intentional empty workspace."),
    ("ai-investigation", "C"): ("PARTIAL", "Alerts query failure renders as 'No alerts to investigate yet' (silent)."),
    ("alert-detail", "A"): ("PASS", "Full alert detail rendered (severity, MITRE, tabs)."),
    ("alert-detail", "C"): ("PASS", "Error card 'Unable to load this alert' with Retry."),
    ("alert-detail", "E"): ("PASS", "500 -> live, click Retry in a fresh tab: error cleared and real alert data rendered without reload."),
    ("windows-events", "A"): ("PASS", "Event rows rendered."),
    ("windows-events", "B"): ("PASS", "Intentional empty state."),
    ("windows-events", "C"): ("FAIL", "HTTP 500 -> 'Windows Events (0)', no error, no retry after 6s."),
    ("detection-rules", "A"): ("PASS", "Custom rules rendered."),
    ("detection-rules", "B"): ("PASS", "Intentional empty state."),
    ("detection-rules", "C"): ("FAIL", "HTTP 500 -> 'Custom Rules (0)', no error, no retry after 6s."),
    ("reports", "A"): ("PASS", "Report totals rendered from real data."),
    ("reports", "B"): ("PASS", "Intentional zero/empty charts."),
    ("reports", "C"): ("FAIL", "HTTP 500 -> all totals 0 and 'No alert data available', no error, no retry."),
    ("audit", "A"): ("PASS", "Audit table rendered."),
    ("audit", "B"): ("PASS", "Intentional empty state."),
    ("audit", "C"): ("CRASH", "TypeError undefined.data at AuditPage.tsx:568, root unmounted."),
    ("enrollment-tokens", "A"): ("PASS", "Token table rendered."),
    ("enrollment-tokens", "B"): ("PASS", "Intentional empty state."),
    ("enrollment-tokens", "C"): ("FAIL", "HTTP 500 -> 'Enrollment Tokens (0)', no error, no retry after 6s."),
    ("settings", "A"): ("PASS", "Profile loaded from /auth/me."),
    ("settings", "C"): ("PASS", "Profile still renders because auth endpoints stay live in this mode (data-failure case not applicable)."),
    ("endpoints", "D-AUTH"): ("PASS", "Dead session (all API 401) redirects to /login."),
    ("no-retry-loop", "D"): ("PASS", "Each failing page issued 3 requests then stopped; refresh retried twice, no loop."),
}


def scenario_of(record: dict) -> str:
    label = (record.get("scenario") or "").strip()
    if not label:
        return "?"
    head = label.split("-")[0].split("(")[0].strip().upper()
    if head == "D" and label.startswith("D-auth-expired"):
        return "D-AUTH"
    return head if head in SCENARIO_ORDER else "?"


def classify(record: dict) -> str:
    """Derive a one-word verdict from what the browser actually showed."""
    if record.get("rootChildren") == 0 or record.get("crashed"):
        return "CRASH"
    alerts = record.get("roleAlerts") or []
    retry = record.get("retryLabel") or record.get("retryButtons") or None
    text = (record.get("text") or "").lower()
    if alerts or retry:
        return "ERROR_UI"
    if "unavailable" in text or "could not be loaded" in text:
        return "ERROR_UI"
    if record.get("tableRows") == 0 or "no alerts" in text or "(0)" in text:
        return "EMPTY_UI"
    return "DATA_UI"


def main() -> int:
    records = []
    for path in sorted(EVIDENCE.glob("runs/*/browser/*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        run = path.parents[1].name
        for record in payload.get("records", []):
            record["_run"] = run
            record["_file"] = path.name
            record.setdefault("scenarioLabel", record.get("scenario") or "")
            records.append(record)

    # Latest observation wins per (route, scenario).
    latest: dict[tuple[str, str], dict] = {}
    for record in records:
        key = (record.get("routeId", "?"), scenario_of(record))
        prev = latest.get(key)
        if prev is None or (record.get("at") or "") >= (prev.get("at") or ""):
            latest[key] = record

    rows = []
    for (route_id, scenario), record in sorted(latest.items()):
        manual = MANUAL.get((route_id, scenario))
        rows.append({
            "route_id": route_id,
            "route": record.get("route"),
            "scenario": scenario,
            "scenario_label": record.get("scenarioLabel"),
            "verdict": manual[0] if manual else classify(record),
            "verdict_auto": classify(record),
            "review_note": manual[1] if manual else "",
            "heading": record.get("heading") or "",
            "error_visible": bool(record.get("roleAlerts")) or bool(
                record.get("retryLabel") or record.get("retryButtons")),
            "retry_control": record.get("retryLabel")
                or ", ".join(record.get("retryButtons") or []) or "",
            "table_rows": record.get("tableRows"),
            "root_children": record.get("rootChildren"),
            "run": record.get("_run"),
            "evidence_file": record.get("_file"),
            "captured_at": record.get("at"),
            "observed_text": " | ".join(
                line for line in (record.get("text") or "").splitlines() if line.strip())[:600],
        })

    # Observations that were reviewed from the proxy log / login flow rather than a
    # single DOM snapshot still belong in the matrix.
    covered = {(row["route_id"], row["scenario"]) for row in rows}
    for (route_id, scenario), (verdict, note) in MANUAL.items():
        if (route_id, scenario) in covered:
            continue
        rows.append({
            "route_id": route_id, "route": "(see note)", "scenario": scenario,
            "scenario_label": "reviewed", "verdict": verdict, "verdict_auto": "",
            "review_note": note, "error_visible": verdict in ("PASS", "PARTIAL"),
            "retry_control": "", "table_rows": None, "root_children": None,
            "run": "reviewed", "evidence_file": "proxy.log / runtime.json",
            "captured_at": "", "observed_text": note,
        })
    rows.sort(key=lambda r: (r["route_id"], r["scenario"]))

    (EVIDENCE / "route-matrix.json").write_text(
        json.dumps({"generated_from_records": len(records), "rows": rows}, indent=2),
        encoding="utf-8")

    with (EVIDENCE / "route-matrix.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()) if rows else [])
        writer.writeheader()
        writer.writerows(rows)

    per_route: dict[str, dict[str, str]] = defaultdict(dict)
    for row in rows:
        per_route[row["route_id"]][row["scenario"]] = row["verdict"]

    summary = {
        "generated_at": __import__("datetime").datetime.now(
            __import__("datetime").timezone.utc).isoformat(),
        "records_total": len(records),
        "records_used": len(rows),
        "verdict_counts": dict(Counter(row["verdict"] for row in rows)),
        "scenarios_seen": sorted({row["scenario"] for row in rows}),
        "manual_review_rows": sum(1 for row in rows if row["review_note"]),
        "routes": {route: dict(sorted(scenarios.items())) for route, scenarios in sorted(per_route.items())},
        "crashing_routes": sorted({row["route_id"] for row in rows if row["verdict"] == "CRASH"}),
        "failure_shown_as_empty_routes": sorted({
            row["route_id"] for row in rows
            if row["verdict"] == "FAIL" and row["scenario"] in ("C", "D")}),
    }
    (EVIDENCE / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
