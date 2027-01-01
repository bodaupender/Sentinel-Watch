# SentinelWatch Final Submission Report

**Prepared:** 26 December 2026
**Updated:** 30 December 2026 (Phase 70A release candidate)
**Scope:** Unified Mentor cybersecurity internship final submission
**Repository:** https://github.com/bodaupender/Sentinel-Watch
**Dashboard:** https://sentinelwatch.us.ci (previously deployed revision)
**Backend:** https://api.sentinelwatch.us.ci (previously deployed revision)

## 0. Phase 70A release candidate update (30 December 2026)

This section supersedes the earlier revision-specific status below where they differ. The working tree is a **release candidate**, not committed, tagged, pushed, or deployed.

- **Platform:** local Windows 11 primary laptop; FastAPI backend over direct HTTPS on `127.0.0.1:8001` with a private CA; PostgreSQL 18.7 at `127.0.0.1:5436/sentinelwatch` using least-privilege role `sentinelwatch_app`; migration head `e65000000001` (27 tables).
- **Endpoint:** one enrolled endpoint (`LAPTOP-IJMF8R19`, agent service `SentinelWatchAgent`, LocalSystem). Identity, credentials, configuration and encrypted queue were preserved across controlled restarts; no re-enrollment or duplicate endpoint.
- **Stabilization work:** detection false-positive corrections (Windows service DACL/stat handling, account normalization, argument parsing, startup/Defender paths, `-NoProfile`), alert correlation/deduplication, snapshot compaction and notification fan-out outside ingestion transactions, startup snapshot baseline fix, service DACL audit, graceful restart/supervision controls, and storage policy preservation (72 h history, 900 s cleanup, 45 GB budget, 25 GB reserve, retention enabled, dry-run disabled, audit deletion disabled).
- **Verification:** candidate backend/agent/frontend suites passed within their isolated/targeted scopes; disposable PostgreSQL clusters covered migrations and paired ingestion benchmarks; HTTPS `/health` and `/ready` verified independently; startup baseline verified against actual collected entities; encrypted spool dedup/acknowledgement verified after agent restart. Full-suite default-config failures remain environment-related (live DB URL in `backend/config/backend.yaml`, `agent/config/agent.yaml` HTTP vs HTTPS test expectations) and are documented in the private regression report.
- **Operational acceptance:** 60-minute live observation and remaining acceptance rows are tracked in the private Phase 70A evidence set; this report is updated only with completed results. Host-level `Compact RAM Cleaner` working-set trimming (`AutoCleanerValue=80`, `ClearCache=true`) was proven to stall the backend and was temporarily exited by owner approval; it must remain off/reconfigured before VMware enrollment. Splunk service `Splunkd` was temporarily stopped gracefully for memory recovery with startup type kept `Auto` and data/config preserved.
- **Hosted deployment:** still the previous revision; not updated from this working tree.
- **Publication state:** no commit, tag, push, staging, or hosted deploy was performed. Five existing Git stashes were preserved.

## 0A. 1 January 2027 API status stabilization and deployment

This section records the controlled deployment performed after the Phase 70A candidate. It supersedes earlier statements that the hosted frontend was still on the previous revision.

- **Root cause:** the header requested public `/ready`; Cloudflare returned 403, so the UI showed `API degraded` while `/health` returned 200. The header now uses public `/health` for API availability and authenticated `GET /api/v1/system/status` for coarse database readiness. The status endpoint requires authentication, returns only `status`, `database` and `timestamp`, uses `no-store`, has a 3-second timeout and exposes no infrastructure details.
- **Startup behavior:** the dashboard uses a configurable 120-second startup grace (`VITE_API_STARTUP_GRACE_MS`) with bounded retries. `API starting` is shown only before the first healthy response; a later network failure shows `API unavailable`. The login page uses a neutral not-reachable message.
- **Private operational paths:** backend defense-in-depth now blocks `/ready`, `/health/detailed` and `/metrics` variants for public hostnames, including encoded-slash and trailing-slash forms, returning 404 without diagnostics or internal redirects. Plain loopback monitoring is preserved. Both `api.sentinelwatch.us.ci` and `api-test.sentinelwatch.us.ci` were verified.
- **Cloudflare Free plan:** regex `matches` is not available on the Free plan, so that rule was not applied. A compatible expression using `lower`, `url_decode(..., "r")`, `eq` and `wildcard` is documented in `docs/deployment/CLOUDFLARE_FREE_PLAN_PRIVATE_PATHS.md`. Cloudflare configuration requires separate approval and is PENDING.
- **Publication and deployment:** commit `32556a0` was pushed to GitHub `main`; Vercel auto-deployed the frontend (new asset `assets/index-OY4msz-K.js`, replacing `assets/index-CueUudNn.js`). The local backend watcher was restarted with the reviewed code (new listener PID 24716 after stopping PID 18184). Rollback procedures and tunnel metadata are recorded in `docs/verification/2027-01-01-api-status-verification.md`.
- **Verification:** frontend focused tests 44 passed and production build passed; backend focused combined run 74 passed; wider auth/security/readiness regression 153 passed, 1 skipped; readiness/CORS subset 10 passed; secret scan clean. Live checks with a temporary account (deleted after use) verified login, refresh rotation/replay rejection, logout, dashboard loading, agent heartbeat, live telemetry and the `API healthy` indicator with zero `/ready` requests. The actual seven-file diff is stored with the verification report.
- **Genuine remaining degradation:** local `/ready` is 503 because host memory was 92–93% (above the 90% threshold) and the database readiness check timed out under load. Thresholds were not changed. Tunnel token rotation status is PENDING Cloudflare account access. The three-cycle cold-boot validation is PENDING separate laptop-restart approval.

## 1. Fixed defects

### P0 mandatory fixes

1. **Multi-endpoint snapshot SQL.** `backend/src/sentinelwatch_backend/api/v1/telemetry.py` now combines per-endpoint snapshot conditions with OR, keeps organization/agent isolation and explicit filters, applies a 15-second completed-snapshot tolerance, excludes terminated/inactive rows, ranks the active snapshot and emits `false()` when every snapshot is stale. The same helper is used by inventory and export queries.
2. **Windows Services dashboard showing zero current services.** Root cause was split snapshot timestamps from long scans combined with AND-combined multi-endpoint predicates and stale snapshot semantics. Collectors now stamp one completion `collected_at` per pass; the backend selects the latest completed snapshot per endpoint with OR conditions and stale-as-false behavior.
3. **Installer line 190.** `scripts/install-agent.ps1` line 190 now ends the isolated pip bootstrap invocation with `| Out-Host`. PowerShell syntax parsing passes.
4. **`dropped_total` UnboundLocalError.** `_on_collector_result` initializes `dropped_total = 0` before the batcher branch, so empty event-log scans commit checkpoints normally. Queue overflow still discards pending checkpoints so records replay, and backend idempotency removes duplicates.

### P1 reliability and correctness fixes

5. **Collector health statistics and empty agent ID.** One collection cycle now records one run with an aggregate error count; retry exhaustion no longer double-records a run; `_on_collector_result` refreshes the collector's own counters immediately; `HealthMonitor.collect()` uses the enrolled agent ID and the agent updates `agent_health.agent_id` after registration/credential restoration.
6. **Optional Windows service metadata.** Service collection safely falls back when description, display name, account, binary path, service type or PID fails, keeping the valid service record.
7. **Startup baseline and process alert quality.** Process/service/startup records receive real Windows Authenticode evidence in one cached batch per snapshot. Detection rules use parsed scheduled-task/registry paths, signer/issuer/trust evidence and stable entity identity instead of filename allowlists. Acceptance checks showed old noisy PR-004/ST-004 conditions firing where the new evidence-based rules did not generate the same false positives.
8. **Investigations global count.** New `GET /api/v1/investigations/stats` and paginated `GET /api/v1/investigations` endpoints replace the dashboard's 500-alert page count. Both are organization-scoped.
9. **Ingestion performance.** Replaced per-record savepoints with one batch savepoint and a per-record fallback for concurrent unique-constraint conflicts. Duplicate prefetch and alert dedup prefetch remain one query per batch. Measured locally with `scripts/measure_phase7_ingestion.py`: 500 process records went from 6.35 s to 1.32 s total; insert time went from 5.81 s to 0.094 s.

## 2. Changed files (release delta versus `origin/main`)

Agent:

- `agent/src/sentinelwatch_agent/collectors/base.py`
- `agent/src/sentinelwatch_agent/collectors/process.py`
- `agent/src/sentinelwatch_agent/collectors/service.py`
- `agent/src/sentinelwatch_agent/collectors/startup.py`
- `agent/src/sentinelwatch_agent/health.py`
- `agent/src/sentinelwatch_agent/main.py`
- `agent/src/sentinelwatch_agent/models/health.py`
- `agent/src/sentinelwatch_agent/models/startup.py`
- `agent/src/sentinelwatch_agent/signature.py` (new)
- `agent/src/sentinelwatch_agent/transport/batching.py`
- `agent/tests/test_completed_snapshot.py` (new)
- `agent/tests/test_release_reliability.py` (new)
- `agent/tests/test_signature.py` (new)

Backend:

- `backend/src/sentinelwatch_backend/api/v1/__init__.py`
- `backend/src/sentinelwatch_backend/api/v1/agent_communication.py`
- `backend/src/sentinelwatch_backend/api/v1/investigations.py` (new)
- `backend/src/sentinelwatch_backend/api/v1/telemetry.py`
- `backend/src/sentinelwatch_backend/detection_rules/process_detections.py`
- `backend/src/sentinelwatch_backend/detection_rules/rule_model.py`
- `backend/src/sentinelwatch_backend/detection_rules/windows_path.py`
- `backend/src/sentinelwatch_backend/main.py`
- `backend/tests/test_detection_quality.py` (new)
- `backend/tests/test_detection_rule_matrix.py`
- `backend/tests/test_investigations_api.py` (new)
- `backend/tests/test_phase7_ingestion.py`
- `backend/tests/test_telemetry_snapshot_windows.py` (new)

Frontend:

- `frontend/src/pages/InvestigationsPage.tsx`
- `frontend/src/pages/__tests__/investigations-page.test.tsx` (new)

Scripts and documentation:

- `scripts/install-agent.ps1`
- `README.md`
- `docs/api.md`
- `docs/architecture/SYSTEM_ARCHITECTURE.md`
- `docs/00-project-overview/architecture.md`
- `docs/00-project-overview/SYSTEM_ARCHITECTURE.md`
- `docs/00-project-overview/FINAL_SUBMISSION_REPORT.md` (new)
- `docs/00-project-overview/DEMO_GUIDE.md` (new)
- `docs/deployment/BACKEND_DEPLOYMENT.md`
- `docs/deployment/CONFIGURATION.md`
- `docs/deployment/FRONTEND_DEPLOYMENT.md`
- `docs/deployment/RENDER_VERCEL_DEPLOYMENT.md`
- `docs/deployment/WINDOWS_AGENT_GUIDE.md`
- `docs/operations/MONITORING.md`
- `docs/operations/TROUBLESHOOTING.md` (new)

No schema migration was added by the 26 December changes. The current working-tree Alembic head is `e65000000001` (detection rule/status lifecycle and earlier 27-28 December migrations); the previously deployed hosted revision remains at `b7e3c1d9a2f4`.

## 3. Test results

| Check | Result |
|---|---|
| Agent regression tests | Historical 26 Dec: 285 passed; Phase 70A candidate: 331 passed plus targeted lifecycle/snapshot regressions |
| Backend regression tests | Historical 26 Dec: 667 passed, 1 skipped; Phase 70A candidate: 777 passed within isolated/targeted scope |
| Frontend tests | Historical 26 Dec: 18 files, 200 passed; Phase 70A candidate: 204 passed, typecheck/lint/build passed |
| TypeScript typecheck | Passed |
| Frontend lint | Passed, zero warnings |
| Frontend production build | Passed |
| SQLite migration checks | Fresh and populated upgrade, downgrade/re-upgrade, metadata agreement, dedup indexes and UTC timestamps passed |
| PostgreSQL integration | **Completed in isolation during Phase 70A:** disposable PostgreSQL 18.7 clusters covered fresh migrations to `e65000000001`, paired ingestion benchmarks and retention. Live acceptance DB at `127.0.0.1:5436` is checked read-only. Hosted revision remains at `b7e3c1d9a2f4`. |
| PowerShell installer syntax | Parser returned no errors; line 190 contains `| Out-Host` |
| Dependency audit | `pip-audit` backend and agent: no known vulnerabilities (local packages skipped); `npm audit`: 0 vulnerabilities |
| Secret scan | `scripts/check_secrets.py`: no findings |
| Ingestion benchmark | 500 records: 6.35 s before, 1.32 s after; insert 5.81 s before, 0.094 s after |

The skipped backend test is the live PostgreSQL multi-endpoint snapshot test that requires `SENTINELWATCH_TEST_POSTGRES_URL`.

## 4. GitHub publication status

- Remote `main` and `origin/main` are at `1c6c9c3` (`Merge pull request #2 from bodaupender/release/stage2-candidate`).
- Local `main` is at `217ad9b` and is behind `origin/main` by six commits.
- The current staged tree equals `origin/main`; Stage 3B, the final fixes, documentation and new files are in the unstaged working tree and untracked files.
- The release has **not** been committed or pushed. Five existing stashes are untouched.
- Planned clean release flow after approval: fast-forward local `main` to `origin/main` while preserving the working tree, stage the release files only, make the reviewed commits, then push to `main`. Pushing may trigger hosted deployment and needs explicit approval.

## 5. Cloud deployment status

- Public checks on 26 December 2026:
  - `https://sentinelwatch.us.ci/` returned HTTP 200 from Vercel with the expected CSP allowing `https://api.sentinelwatch.us.ci`.
  - `https://api.sentinelwatch.us.ci/health` returned HTTP 200; `/ready` returned HTTP 200 with database connected, schema ready (27 tables), migrations up to date at `b7e3c1d9a2f4`, production configuration valid.
  - Unauthenticated `GET /api/v1/investigations` returned 404, which shows the hosted backend does not yet contain this release's new route.
- The release is **not deployed** to Render or Vercel from this workspace. No production migration or deployment was triggered. No authenticated production dashboard or endpoint telemetry check was available from this workspace.

## 6. Real Windows runtime verification

- Current local endpoint `LAPTOP-IJMF8R19`: `SentinelWatchAgent` service reports RUNNING with automatic startup; the live database has one organization, one user and one enrolled agent. Controlled restarts preserved the endpoint ID `fdd1a968-7ed0-4646-afc0-768a8b4413c8` without re-enrollment.
- Historical pre-Phase 70A acceptance also referenced a VM endpoint `TOM-CRUISE`; it is not currently enrolled in the local acceptance database. Phase 70A acceptance uses the single primary laptop endpoint only.
- Agent acceptance checks verified one completed timestamp per process/service/startup snapshot, real Authenticode verification and evidence-based rule evaluation (for example, signed Lenovo scheduled tasks and Microsoft binaries did not produce the old filename-based alerts).
- Restart identity logic restores stored credentials and does not re-enroll; backend dedup and machine-GUID conflict checks prevent duplicate endpoints. Authenticated cloud verification of both endpoints after the final deploy is still required because cloud login credentials were not available here.

## 7. Remaining non-blocking limitations

- Windows 10/11 only; Windows Server is untested; no signed standalone installer or MSI.
- End-to-end agent mTLS certificate provisioning, rotation, revocation and trusted-proxy deployment remain incomplete.
- Live PostgreSQL integration coverage was performed on isolated disposable PostgreSQL 18.7 databases in Phase 70A; the hosted revision remains at `b7e3c1d9a2f4`.
- The hosted backend/frontend are still on the older revision and need an approved deploy plus authenticated verification of both endpoints after deploy.
- Tamper detection does not prevent changes; the Render free audit file is ephemeral; free Render services sleep and free PostgreSQL expires after 30 days.
- Detection rules remain heuristic and need tuning against real baselines; no network/DNS/EDR collectors.
- AI Investigation requires a reachable local Ollama endpoint; fallback behavior is limited.
- Full lint/type style cleanup and hosted CI were not part of this focused release validation.

## 8. Submission readiness verdict

**Academic internship submission: READY, subject to publication approval.** All requested P0/P1 code defects are fixed, regression suites pass (agent 285, backend 667 with one PostgreSQL test skipped, frontend 200), frontend typecheck/lint/build pass, SQLite migrations pass, installer syntax passes, dependency and secret scans are clean, and the documentation is updated. The working tree still needs the approved commit and push for the public GitHub repository to match the submission evidence, and the hosted deployment still needs the approved release deploy and authenticated verification if live cloud behavior is part of the demonstration.

**Production readiness: NOT YET PRODUCTION-READY.** The system is suitable for an internship demonstration and controlled evaluation. Outstanding production work includes signed packaging, operational end-to-end mTLS, durable hosted audit/log storage, paid always-on hosting with backups, live PostgreSQL regression execution in CI, authenticated hosted end-to-end verification and broader operational hardening. This is an academic project, not a security certification or production deployment claim.
