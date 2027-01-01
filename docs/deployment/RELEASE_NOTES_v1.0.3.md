# SentinelWatch v1.0.3 - Release Candidate Notes

**Status:** Release candidate in the working tree. **Not committed, tagged, pushed, or deployed.**
**Prepared:** 30 December 2026
**Base release:** v1.0.2 (`217ad9b` / tag `v1.0.2`)
**Migration head:** `e65000000001`
**Scope:** Phase 70A stabilization (no new product features; deployment only after operational acceptance)

> Review the [Deployment Security Checklist](FINAL_DEPLOYMENT_CHECKLIST.md), [Installation Guide](INSTALLATION_GUIDE.md) and the Phase 70A acceptance evidence before tagging or publishing.

## Summary

v1.0.3 stabilizes the existing SentinelWatch platform for a demonstrable, submission-ready local Windows deployment and self-hosted installation. It focuses on detection accuracy, alert correlation, ingestion locking/performance, endpoint queue and baseline correctness, supervision/restart safety, storage policy, and documentation.

## Changes

### Agent

- **Startup baseline fix:** recoverable startup registry-key/task errors no longer mark the startup snapshot partial. `snapshot_size` remains the full collected record count and multipart slots are preserved, so the backend seeds the behavioral baseline from the complete startup inventory.
- **Service DACL audit:** service collection includes Windows DACL inspection without modifying service permissions.
- **Delivery reliability:** encrypted bounded offline spool, encrypted disk queue acknowledgement/deduplication, graceful shutdown spooling, startup spool restore, and overflow rewind for event-log checkpoints.
- **Counter accuracy:** session and lifetime counters are reported separately; failed/retried attempts are not miscounted as validation rejects.
- **Integrity:** runtime manifest and integrity baseline cover the updated package files while preserving endpoint configuration/credentials.

### Backend

- **Detection accuracy:** corrected Windows service permission checks (`os.stat` write-other false positives), account normalization, argument handling, startup path matching, Defender `MpCmdRun`/event handling, and `-NoProfile` argument parsing. Built-in rule regression matrix expanded.
- **Baseline seeding:** backend records full startup baseline size/entities when complete multipart snapshots arrive; tests cover partial-chunk regressions.
- **Alert correlation:** related findings in the same telemetry batch share an alert with occurrence counts and ordered evidence instead of spawning duplicate alerts.
- **Ingestion performance:** snapshot compaction and notification fan-out moved out of the ingestion transaction; agent row locks are no longer held across detection; indexed duplicate lookup and batch insert savepoint retained.
- **Readiness/health:** liveness and readiness remain separate; fixed memory threshold (`< 90%`) unchanged.
- **Supervision:** controlled backend stop/start tooling, desktop-session watcher, stop marker support, and manifest preflight checks.
- **Storage:** 72-hour history, 900-second cleanup interval, 45 GB budget, 25 GB reserve, retention enabled, dry-run and audit deletion disabled.

### Dashboard

- **Accuracy:** consistent rolling window semantics and alert/investigation totals; endpoint management query state fixes; session and lifetime health metrics shown correctly.
- **Reliability:** error/retry states and empty states; theme and responsive layout retained.

### Security & documentation

- Isolated security scans (Bandit, secret scanning, dependency audits) on candidate inputs.
- New [Installation Guide](INSTALLATION_GUIDE.md), refreshed README, release notes, submission package and acceptance evidence references.
- No credentials, telemetry dumps, endpoints, or secrets committed.

## Verification status

| Check | Result |
|---|---|
| Backend tests (candidate suites) | Isolated and targeted Phase 70A suites passed; full-suite default-config tests retain known environment configuration failures (live DB URL in `backend/config/backend.yaml`, `agent/config/agent.yaml` `http` vs test `https`) — see private regression report |
| Agent tests | Candidate suite passed (including service audit, startup snapshot and lifecycle regressions) |
| Frontend | Vitest, TypeScript, ESLint, production build passed on candidate |
| Disposable PostgreSQL | Fresh migration to `e65000000001`, paired ingestion benchmarks, retention and lock diagnostics completed on disposable clusters |
| Detection replay / rule matrix | Positive/negative/missing/malformed matrix passes; built-in replay reviewed |
| Security scans | No medium/high Bandit findings; candidate secret scan no findings |
| Live activation | Controlled restart with reviewed runtime files, preserved identity/config/queue; readiness/health verified after host memory recovery |
| Queue recovery | Remaining 100-record encrypted spool batch confirmed already present in `service_telemetry`; automatic dedup/ack verified after agent restart |
| 60-minute observation | See `LIVE_60_MINUTE_OBSERVATION.md` in the private Phase 70A evidence set; status recorded there honestly |
| Hosted deployment | **Not deployed**; Render/Vercel still serve the previous revision |

## Upgrade notes

- Back up the generated behavioral baseline artifact (`backend/logs/baseline.json`) before removing/regenerating it. It is a runtime behavioral baseline, **not** an administrator-approved security baseline.
- Preserve `C:\ProgramData\SentinelWatch\Agent` (identity, config, credentials, queue, logs). Do not re-enroll endpoints.
- Do not apply database migrations to an existing acceptance/production database without approval and a verified backup; migration `e65000000001` is the current head for new/self-hosted installs.
- Do not disable TLS verification or relax readiness thresholds.
- Keep alert email, digest, and notification workers disabled unless separately approved.

## Security notes

- End-to-end mutual TLS certificate lifecycle remains incomplete; bearer tokens are used over TLS.
- No signed standalone agent installer or MSI; the agent runs from a protected Python runtime directory.
- Report vulnerabilities privately per [SECURITY.md](../../SECURITY.md); do not include credentials or live telemetry in issues.

## Known limitations

See README "Known limitations". Host-level memory trimmers (e.g., `Compact RAM Cleaner`) can stall Python services and break readiness; keep them off on endpoints/backend hosts.
