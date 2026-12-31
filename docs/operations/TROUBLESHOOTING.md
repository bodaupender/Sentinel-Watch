# SentinelWatch Troubleshooting Guide

**Date:** 26 December 2026

Use this guide with the [Windows Agent Guide](../deployment/WINDOWS_AGENT_GUIDE.md) and the [Render/Vercel deployment guide](../deployment/RENDER_VERCEL_DEPLOYMENT.md). Never put tokens, passwords or private keys in commands, logs or issue reports.

## Final release symptoms and checks

| Symptom | Likely cause | Check and fix |
|---|---|---|
| Services dashboard shows zero current services | Backend combined per-endpoint snapshot conditions with AND; or split timestamps from one slow scan; or an optional service field raised during collection | Verify the backend revision includes OR-combined snapshot predicates with 15-second tolerance. Check the service collector heartbeat `last_run` is recent and the endpoint is online. The agent keeps a service when its description, display name, account or binary path is denied by Windows. |
| Only one endpoint's services or process snapshot is returned | Snapshot predicate used AND across endpoints or did not scope by organization | Run the multi-endpoint snapshot tests. Check `telemetry.py` combines per-endpoint predicates with OR, filters agent IDs by organization and emits `false()` when all snapshots are stale. |
| Installer stops without pip output or seems to hang at bootstrap | Old isolated pip bootstrap invocation lacked `Out-Host` | Use the release with `scripts/install-agent.ps1` line 190 ending in `| Out-Host`. Validate syntax with `[System.Management.Automation.Language.Parser]::ParseFile`. |
| Agent logs `dropped_total` / `UnboundLocalError` after an event-log scan | Empty event-log result skipped initialization of overflow accounting | Upgrade the agent. Empty scans now initialize `dropped_total = 0` and commit checkpoints. If overflow actually occurs, pending checkpoints are discarded and records replay; backend idempotency removes duplicates. |
| Collector health shows inflated run counts or failed runs | Each error in one collection result incremented run counters; retry exhaustion also recorded an error | Upgrade the agent. One collection cycle counts as one run; `total_errors` aggregates all errors from that run. |
| Heartbeat health metrics have empty `agent_id` | Health collected before enrollment identity was loaded | Upgrade the agent. The enrolled ID is copied to `agent_health.agent_id` after registration and used by `HealthMonitor.collect()`. |
| Many startup or legitimate process alerts | Detection relied on names or broad growth conditions | Upgrade backend and agent. Rules use parsed paths, Authenticode signer/trust evidence and stable entity identity. Review remaining alerts against endpoint baselines; do not add blanket filename allowlists. |
| Investigations page reports 500 as the total | Dashboard counted one 500-alert page as all investigations | Deploy backend `/api/v1/investigations/stats` and paginated `/api/v1/investigations` with the updated page. The stats endpoint counts all organization alerts, not only the loaded page. |
| Slow telemetry batches, upload timeouts or growing agent queue | Per-record database savepoints during insert | Deploy the batch-insert backend and inspect `telemetry_ingest_timing` logs. Local 500-record process ingest measured 1.32 s total (0.094 s insert) versus 6.35 s (5.81 s insert) before the fix. |
| `/ready` returns 503 | Database unreachable, migrations incomplete or schema missing | Read `startup.detail`; confirm `SW_BACKEND_DATABASE__URL`; run `python -m alembic upgrade head` on the server. Expected head: `b7e3c1d9a2f4`. |
| `/api/v1/investigations` returns 404 on the cloud backend | Hosted backend is still an older revision | Confirm the deployed Git revision and approve a release deploy. Public `/health` and `/ready` returning 200 only prove the service is up, not that it contains this release. |
| Unauthenticated API request returns 401/403 | Expected tenant authentication boundary | Do not weaken authentication. Use an authorized analyst account and organization scope; unauthenticated cloud checks must not show data. |
| Windows service stops or endpoint shows offline | Service stopped, config path/ACL issue, network loss or expired credentials | Check `Get-Service SentinelWatchAgent`, service logs under `C:\ProgramData\SentinelWatch\Agent\logs`, `install-agent.ps1 -Action Status`, and the dashboard endpoint state. Restoring network/service should restore online status without re-enrolling. |

## Local validation commands

Run from the project root with the backend virtual environment for backend checks and the agent virtual environment for agent checks.

```powershell
# Backend regression suite
backend\.venv\Scripts\python.exe -m pytest backend\tests -q

# Agent regression suite
agent\.venv\Scripts\python.exe -m pytest agent\tests -q -p no:cacheprovider

# SQLite migration verification
backend\.venv\Scripts\python.exe scripts\verify_phase8_migrations.py

# Repository secret scan
backend\.venv\Scripts\python.exe scripts\check_secrets.py

# Frontend checks
cd frontend
npm run typecheck
npm run test:run
npm run lint
npm run build
```

Optional isolated PostgreSQL check after pointing `SENTINELWATCH_TEST_POSTGRES_URL` at an empty disposable database:

```powershell
backend\.venv\Scripts\python.exe -m pytest backend\tests\test_telemetry_snapshot_windows.py -q
backend\.venv\Scripts\python.exe scripts\phase8_postgres_schema_check.py
```

Do not point either command at production data. No production migration is needed for the final submission release because the migration head is unchanged (`b7e3c1d9a2f4`).
