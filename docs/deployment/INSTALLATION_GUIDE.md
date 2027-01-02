# SentinelWatch Installation Guide

**Release candidate:** Phase 70A working tree (uncommitted)
**Applies to:** Windows 10/11 primary laptop or self-hosted server, plus separate Windows endpoints
**Companion guides:** [Windows Agent Guide](WINDOWS_AGENT_GUIDE.md) · [Configuration](CONFIGURATION.md) · [Final Deployment Checklist](FINAL_DEPLOYMENT_CHECKLIST.md) · [Troubleshooting](../operations/TROUBLESHOOTING.md)

This guide covers a clean, local Windows installation for demonstration and self-hosting:

1. Backend API (FastAPI) and database
2. SOC dashboard (React/Vite)
3. Windows endpoint agent (console for development or `SentinelWatchAgent` service for enrollment)
4. Verification and safe restart/upgrade

The repository is a source release. It does not ship a signed MSI, standalone agent binary, or bundled Python/Node runtimes.

---

## 1. Prerequisites

| Component | Requirement | Notes |
|---|---|---|
| Operating system | Windows 10/11 (64-bit) | Windows Server is not validated |
| Python | 3.12+ (64-bit) | Used for backend and agent |
| Node.js | 20+ (release CI uses 22) | Dashboard build and dev server |
| PowerShell | Windows PowerShell 5.1+ or PowerShell 7+ | Run service installation elevated |
| Database | SQLite (default dev) or PostgreSQL 18 (production-like) | Current acceptance database is PostgreSQL 18.7 on `127.0.0.1:5436`, migration head `e65000000001` |
| Browser | Current Chrome/Edge | Dashboard at `http://127.0.0.1:3000` for local dev |
| Optional | Ollama + `qwen3.5:4b` | Only for AI Investigation workspace |

Free disk and memory before starting:

- Keep automatic alert email, digests, and notification workers **disabled** during acceptance/demo.
- The backend readiness endpoint requires host memory usage to be **below 90%** (fixed threshold in `backend/src/sentinelwatch_backend/health.py`). Do not edit this threshold to force HTTP 200. Close unused memory-heavy applications instead.
- Do not run a second backend/agent instance against the same data directory or enrollment token.

---

## 2. Local Windows quick install

Extract the approved release ZIP (or use a trusted reviewed checkout) and open PowerShell in the project root.

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

On an already managed machine the launcher detects the `SentinelWatch-Backend-Local` task or `SentinelWatchAgent` service. The default install command then skips reinstallation and runs the dashboard in the foreground. This path requires an existing local HTTPS backend. A remote agent alone does not provide one. A stopped or unhealthy backend is reported without launching a replacement. The explicit `-SkipStart` option still performs dependency installation, so avoid it during normal operation.

For a managed backend, run the dashboard directly from the repository root.

```powershell
node .\scripts\SentinelWatch-Local.mjs
```

The launcher checks HTTPS on 127.0.0.1 port 8001 using the public root at `C:\ProgramData\Cloudflared\certs\sentinelwatch-root-ca.pem`. To use another approved public CA file, set `$env:SW_LOCAL_CA_FILE` to its full PEM path first. If dashboard dependencies are missing, use `npm ci` inside `frontend` and return to the root. No new agent or API process is created. The proxy uses the verified loopback backend even if a hosted API URL exists in the frontend environment. Open the printed login URL. Ctrl+C stops the foreground dashboard. The script reports only a possible cause from the previous launcher log, which may be stale.

For an installation without Windows registrations, use `scripts\start.ps1 -UseExistingHttps` to select the same path explicitly.

On a fresh standalone development PC, `install.ps1` performs the following steps.

- Creates `backend\.venv` and installs backend dependencies with the SQLite extra.
- Creates `agent\.venv` and installs Windows agent dependencies.
- Runs `npm ci` in `frontend\`.
- Copies `.env.example` to `.env` if absent and generates a local JWT signing key.
- Copies `backend\config\backend.yaml.example` to `backend\config\backend.yaml` if absent.
- Starts the backend and dashboard through `scripts\start.ps1` (unless `-SkipStart` is passed).

Default local URLs:

- Dashboard: `http://127.0.0.1:3000`
- Backend liveness: `http://127.0.0.1:8001/health`
- Backend readiness: `http://127.0.0.1:8001/ready`

Install without starting:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -SkipStart
```

Then start and stop with:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\start.ps1
powershell -ExecutionPolicy Bypass -File .\scripts\stop.ps1
```

> **Installer note** The standalone launcher uses `agent\.venv` first and also recognizes the older `agent\venv` path. Keep local credentials, certificates and databases outside Git.

### Database choices

- **SQLite (default local/demo):** set `SW_BACKEND_DATABASE__URL` or `backend/config/backend.yaml` to the SQLite URL in the template.
- **PostgreSQL (recommended for production-like and acceptance):** create a dedicated database and least-privilege role, for example:

```text
postgresql+asyncpg://sentinelwatch_app@127.0.0.1:5436/sentinelwatch
```

Supply the password only through your protected PostgreSQL password file or environment; never commit it. Apply migrations only to a new/approved database:

```powershell
Push-Location .\backend
try {
    .\.venv\Scripts\python.exe -m alembic upgrade head
} finally {
    Pop-Location
}
```

Do not run ad-hoc migrations, modify historical telemetry, or point the application at an old/unrelated database.

---

## 3. Create the first owner account

Registration through the browser requires explicit opt-in and a working email sender. For local bootstrap, run the server-side owner command in `backend`:

```powershell
Push-Location .\backend
try {
    .\.venv\Scripts\python.exe -m sentinelwatch_backend.cli create-owner
} finally {
    Pop-Location
}
```

The command prompts for the password without echoing it and refuses to run if a user already exists. Do not pass passwords as command arguments or store them in project files.

---

## 4. Enable HTTPS for non-loopback or acceptance deployments

Use a trusted certificate and keep TLS verification enabled end to end. Never disable certificate verification or trust an unverified certificate in the agent.

- Set `SW_BACKEND_TLS__ENABLED=true`, `SW_BACKEND_TLS__CERT_FILE`, and `SW_BACKEND_TLS__KEY_FILE` for direct TLS, or terminate TLS at a trusted reverse proxy with `SW_BACKEND_TLS__TERMINATED_BY_PROXY=true` and trusted proxy IPs configured.
- On endpoints, import the issuing CA into the Windows Trusted Root store (or configure a CA path supported by the agent) and use the HTTPS backend URL.
- Keep `SW_BACKEND_TLS__REQUIRE_CLIENT_CERT=false` unless a full mTLS deployment with trusted proxy configuration has been reviewed.
- Example certificate commands (run only with your own protected certificate paths):

```powershell
# Verify the backend certificate chain against your CA before enrolling agents
curl.exe --cacert C:\path\to\ca.crt https://127.0.0.1:8001/ready
```

The local acceptance deployment binds only to `127.0.0.1:8001` with direct TLS and a private CA. A non-200 `/ready` response is expected until the memory gate and all other checks pass.

---

## 5. Install the Windows agent as a service (enrolled endpoints)

For production-like operation, run the agent as the protected `SentinelWatchAgent` Windows service. Review the full [Windows Agent Guide](WINDOWS_AGENT_GUIDE.md) before running these commands.

### 5.1 Preflight (no service registration)

From an elevated PowerShell in the repository root:

```powershell
.\scripts\install-agent.ps1 -Action Preflight -PythonPath 'C:\Program Files\Python312\python.exe'
```

### 5.2 Install with enrollment

1. Obtain the organization enrollment token from the dashboard/administrator through an approved channel.
2. Write it to a temporary protected file readable only by the installing administrator.
3. Run:

```powershell
.\scripts\install-agent.ps1 -Action Install `
  -BackendUrl 'https://sentinelwatch.example.com' `
  -EnrollmentTokenFile 'C:\secure\token.txt' `
  -PythonPath 'C:\Program Files\Python312\python.exe'
```

What the installer creates:

- Application runtime under `C:\Program Files\SentinelWatch\Agent\runtime-<guid>`
- Configuration, identity, queue, bookmarks, and logs under `C:\ProgramData\SentinelWatch\Agent`
- Service `SentinelWatchAgent` running as `LocalSystem` with SCM recovery enabled
- Restrictive ACLs on the application and data trees

Preserve `C:\ProgramData\SentinelWatch\Agent` across upgrades and restarts. It contains the endpoint identity, encrypted offline queue, and configuration. Do not re-enroll or copy an identity between machines.

### 5.3 Verify the service

```powershell
Get-Service SentinelWatchAgent
Get-Content 'C:\ProgramData\SentinelWatch\Agent\logs\agent.log' -Tail 50
```

Then verify in read-only order:

1. `/health` returns HTTP 200.
2. `/ready` returns HTTP 200 with database, schema, migrations, configuration, disk, and memory checks healthy.
3. The endpoint appears online in the dashboard with one stable endpoint identity.
4. Process, service, startup, and event telemetry arrive; check `health_metrics.json` and agent logs for accepted batches and queue drain.
5. An agent restart preserves the endpoint ID and does not create a duplicate.

---

## 6. Local console agent (development and single-PC demo)

`scripts\start.ps1` can start a local console agent against the local backend and provision a local enrollment token in `.env`. This path is intended for a single-PC demo, not for managed endpoints.

- Console agent default data directory is `C:\ProgramData\SentinelWatch\Agent` on Windows; inspect `agent\config\agent.yaml` and the agent guide for separate console configuration.
- Keep enrollment tokens out of logs, screenshots, chat messages, and commits.
- Do not run console mode and the `SentinelWatchAgent` service against the same data directory at the same time.

---

## 7. Verification checklist

| Check | Expected result |
|---|---|
| Backend liveness | `GET /health` → HTTP 200, `"status":"healthy"` |
| Backend readiness | `GET /ready` → HTTP 200, all checks healthy, startup ready, migration revision matches app |
| Database connectivity | Read-only query succeeds; schema has all expected tables; no migration drift |
| Agent service | `SentinelWatchAgent` Running; automatic/delayed-auto startup |
| Endpoint identity | Single enrolled endpoint, stable ID across restart, heartbeat fresh |
| Telemetry | Process/service/startup/event batches accepted, no validation rejects |
| Queue | Encrypted queue drains on reconnect; failures are retried, not silently dropped |
| Detection | Baseline seeded from complete snapshots; no startup/baseline false-positive burst |
| Storage policy | Retention enabled, 72-hour history, 900-second cleanup interval, 45 GB budget / 25 GB reserve |
| Notifications | Email, digest, and worker disabled during acceptance; simulated delivery tests only |
| Security | Repository secret scan clean; no `.env`, certs, tokens, or telemetry dumps committed |

For strict HTTPS checks on a private CA, use your CA bundle and keep hostname/IP verification enabled:

```powershell
curl.exe --cacert C:\path\to\ca.crt https://127.0.0.1:8001/health
curl.exe --cacert C:\path\to\ca.crt https://127.0.0.1:8001/ready
```

---

## 8. Safe restart and upgrade

1. Capture pre-change evidence: service states, process IDs, `/health`, `/ready`, memory, manifest/hash state, queue and counter snapshot.
2. Stop the agent gracefully so pending batches are spooled/checkpointed; never delete queue, identity, credentials, telemetry, alerts, or logs.
3. Stop the backend gracefully; back up any runtime state you may need to regenerate.
4. Update code/virtual environment without overwriting `C:\ProgramData\SentinelWatch\Agent` or `.env`.
5. Start the backend and confirm `/health` and `/ready`.
6. Start/restart the agent service and confirm the same endpoint identity, telemetry flow, queue drain, and detection behavior.
7. Restore any temporary host changes (for example a temporarily stopped third-party service) to their original state.

Storage policy defaults for the local acceptance deployment: 72-hour history, 900-second cleanup interval, 45 GB budget, 25 GB reserve, retention enabled, dry-run disabled, audit deletion disabled.

---

## 9. Security and operational limits

- Do not disable TLS verification, change firewall rules, delete historical evidence, or relax readiness thresholds to pass acceptance.
- Automatic alert email/digest workers should stay disabled unless delivery has been separately approved and verified with simulated tests first.
- AI Investigation requires local Ollama; when unavailable it returns an explicit error/fallback without blocking alert triage.
- The agent requires Windows 10/11; Windows Server is untested.
- There is no signed standalone installer/MSI/prebuilt agent binary. mTLS certificate lifecycle is not fully automated.
- Detection rules are heuristic and should be tuned against an approved baseline; dedicated network/DNS/EDR collectors are not implemented.

---

## 10. Troubleshooting quick reference

| Symptom | First checks |
|---|---|
| `/ready` returns 503 with memory unhealthy | Check host memory usage; close unused applications or pause approved background services; verify `system_percent < 90.0` without editing thresholds |
| `/ready` fails database/schema/migrations | Verify database URL/user/port, PostgreSQL listening, migration revision, and read-only connectivity |
| Agent service running but endpoint offline | Check `agent.log`, config backend URL, CA trust, clock, enrollment token expiry/revocation, firewall without changing it |
| Telemetry not arriving | Check accepted/failed batch counters, queue directory growth, backend logs, and request timeouts; do not delete queue files |
| Baseline looks small or startup alerts spike | Confirm agent sent complete startup snapshot and backend seeded from the complete batch; regenerate a contaminated runtime baseline only after verifying it is a generated artifact |
| Dashboard empty/stale | Check browser API base URL, authentication state, backend `/health`, and SSE/polling; see [Troubleshooting](../operations/TROUBLESHOOTING.md) |

See also: [Configuration](CONFIGURATION.md) · [Monitoring](../operations/MONITORING.md) · [Storage & Retention](../operations/STORAGE_RETENTION.md) · [Security Controls](../security/ENTERPRISE_SECURITY_CONTROLS.md).
