# SentinelWatch Demonstration Guide

**Prepared:** 30 December 2026 (Phase 70A release candidate)

## Before the demo

- Follow the [Installation Guide](../deployment/INSTALLATION_GUIDE.md) and confirm the local backend:
  - `GET https://127.0.0.1:8001/health` → HTTP 200 (`"status":"healthy"`)
  - `GET https://127.0.0.1:8001/ready` → HTTP 200 with database, schema, migrations, configuration, disk and memory checks healthy
  - If using a private CA locally, keep certificate verification enabled and point curl/Python at the CA bundle. Never use `-k` / `verify=False` in the demo.
- Confirm host memory usage is below the fixed readiness threshold (`< 90%`). Close unused heavy applications; never edit thresholds to force `/ready` to 200.
- Sign in with an authorized admin or analyst account. Never show passwords, enrollment tokens, `.env` contents, agent identity files, or full command lines that may contain sensitive data.
- Confirm the endpoint inventory shows the enrolled Windows endpoint (`SentinelWatchAgent` service running), with a recent heartbeat and process/service/startup telemetry. For the Phase 70A local acceptance there is **one** enrolled laptop endpoint; do not claim multiple endpoints unless they are actually shown.
- Keep alert email, digest and notification workers disabled during the demo. Never delete alerts, reset endpoints, re-enroll the laptop, or run migrations during the demo.
- The hosted frontend was deployed from GitHub commit `32556a0` on 1 January 2027 and the local backend was restarted with the reviewed code. Public `/health` and authenticated `/api/v1/system/status` drive the header `API healthy` indicator; public `/ready` remains blocked at Cloudflare. If local `/ready` is 503, report the memory check honestly rather than changing thresholds.

## Suggested 5–7 minute flow

1. **Problem and architecture (45 s).** Show the README architecture diagram: Windows agent collecting endpoint telemetry, FastAPI backend with detection/correlation, PostgreSQL storage, and the React SOC dashboard.
2. **Enrolled endpoint (45 s).** Open **Endpoints**. Point out the online Windows laptop, service state, last heartbeat, and that the endpoint ID is preserved across restarts (no duplicate enrollment).
3. **Live telemetry (1 min).** Open **Process Explorer**, **Services**, **Startup** and **Windows Events**. Show a completed snapshot from the endpoint. Explain that slow scans receive one completion timestamp so the dashboard does not show partial snapshots as current.
4. **Detection and alert quality (1 min).** Open **Alerts** and a recent alert detail. Show severity, status, first/last seen, occurrence count, MITRE mapping and linked raw evidence. Explain the Phase 70A false-positive fixes (Windows service permission flags, account/path/argument normalization, Defender/startup handling) and that routine signed OS activity stays quiet.
5. **Alert correlation (45 s).** If available, show an alert with `occurrence_count > 1` and multiple linked evidence records. Explain that related findings in a telemetry batch update one correlated alert instead of flooding duplicates.
6. **Investigation and triage (1 min).** Show an alert workflow transition (new → investigating → resolved) and the audit trail. Mention that AI Investigation uses local Ollama when installed and otherwise reports an explicit unavailable/fallback state.
7. **Operational reliability and security (1 min).** Show backend liveness/readiness, agent health metrics (queue depth, accepted/failed counts, session vs lifetime counters), encrypted offline spool/queue behavior, integrity baseline/AGT alerts, and storage policy (72 h history, 900 s cleanup, 45 GB budget / 25 GB reserve, email disabled).
8. **Known limits and next steps (30 s).** State honestly: source release (no signed MSI), bearer tokens over TLS (mTLS lifecycle not automated), Windows 10/11 only, hosted deployment pending approval, and VMware enrollment not started until primary-laptop operational acceptance completes.

## Evidence and submission documents

- [README](../../README.md)
- [Installation Guide](../deployment/INSTALLATION_GUIDE.md)
- [Release Notes v1.0.3 (Release Candidate)](../deployment/RELEASE_NOTES_v1.0.3.md)
- [Final Submission Report](FINAL_SUBMISSION_REPORT.md)
- Private Phase 70A acceptance evidence is stored outside the public repository and referenced from the submission package; never copy raw telemetry, credentials, tokens, or unredacted logs into slides or public docs.
