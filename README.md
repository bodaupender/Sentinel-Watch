# SentinelWatch

**Professional Windows Endpoint Process and Service Monitoring Platform with Enterprise-Style SOC Dashboard**

[![Python](https://img.shields.io/badge/Python-3.12+-blue.svg)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-green.svg)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18+-blue.svg)](https://react.dev)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.5+-blue.svg)](https://typescriptlang.org)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Overview

SentinelWatch is a comprehensive Windows endpoint monitoring platform designed for security operations centers (SOCs). It consists of three main components:

1. **Windows Agent** - Lightweight monitoring agent that collects process, service, startup, and event log telemetry
2. **Backend API** - FastAPI-based REST API with detection engine, alert management, and agent orchestration
3. **SOC Dashboard** - React/TypeScript frontend for alert triage, investigation, and threat hunting

## Architecture

```
┌─────────────┐  HTTPS + token ┌──────────────┐    HTTPS/SSE       ┌─────────────────┐
│   AGENT     │ ◄────────────► │   BACKEND    │ ◄────────────────► │   FRONTEND      │
│  (Endpoint) │                │   (API/DB)   │                    │   (SOC Dash)    │
└─────────────┘                └──────────────┘                    └─────────────────┘
```

## Features

### Agent Capabilities
- **Process Telemetry** - PID, PPID, command line, executable path, hashes, user context, network connections
- **Service Monitoring** - Service name, display name, state, start type, process ID when available, binary path and service account
- **Startup Inventory** - Registry Run keys, scheduled tasks, startup folders, WMI subscriptions
- **Event Log Collection** - Configured Windows event log channels are polled for selected security-relevant events
- **Agent Authentication** - Unique short-lived access tokens and rotating refresh credentials per endpoint; use HTTPS for remote deployments
- **Configurable Collection** - Adjustable intervals and batching
- **Completed Snapshots** - Each collection pass stamps one completion timestamp so the backend never cuts a slow scan in half; the Services dashboard uses the latest completed snapshot per endpoint
- **Authenticode Evidence** - Process, service and startup records include signature state, signer, issuer and trust evidence collected once per snapshot
- **Reliable Delivery** - Encrypted bounded offline spool, acknowledged event-log checkpoints and rewind on queue overflow; empty event-log scans commit checkpoints without errors
- **Complete Startup Baseline** - Startup snapshots retain their full record count and multipart slots even when recoverable registry-key or task-read errors occur, so the backend seeds from the complete inventory rather than a partial first chunk
- **Service Permission Audit** - Service collection records Windows DACL findings without changing service permissions
- **Secret Redaction** - Automatic redaction of secrets from command lines
- **Health Monitoring** - Self-reporting CPU, memory, disk, queue, session and lifetime counters plus accurate per-collector run/error statistics and the enrolled agent ID

### Backend Capabilities
- **RESTful API** - OpenAPI/Swagger documentation
- **Detection Engine** - CEL-like rule evaluation with MITRE ATT&CK mapping
- **Alert Management** - Triage workflow (new → investigating → resolved)
- **Evidence Storage** - Raw telemetry snapshots linked to alerts
- **Agent Management** - Registration, heartbeat, configuration distribution
- **Authentication** - JWT with refresh tokens, Argon2id password hashing, MFA (TOTP); the backend signs agent configuration with Ed25519 when a signing key is configured, and agents verify it when `config_integrity.signing_public_key` is set. Set `require_signature: true` to reject unsigned configuration.
- **Alert Deduplication & Correlation** - Entity-aware stable keys prevent cross-process suppression; correlated findings from the same telemetry batch share one alert with occurrence counts and ordered evidence
- **Detection Accuracy** - Environment-aware Windows path, argument, allowlist and baseline checks remove routine startup/service/process false positives while preserving the reviewed rule matrix
- **Evidence Traceability** - Every alert stores raw telemetry JSONB linked by FK for full investigation chain
- **Audit Logging** - Administrative action history
- **Live Dashboard Refresh** - Tenant-scoped SSE invalidation notices with reconnect and REST polling fallback
- **Investigations API** - Organization-scoped `GET /api/v1/investigations` pagination and `GET /api/v1/investigations/stats` aggregates over all alerts
- **Measured Ingestion Throughput** - One indexed duplicate lookup and one batch insert savepoint per request, with per-record fallback for concurrent conflicts; snapshot compaction outside ingestion row locks and notification fan-out moved out of the ingestion transaction. See the Phase 70A ingestion report for paired benchmark measurements
- **Supervision & Recovery** - Controlled backend/agent restart procedures, desktop-session watcher, and bounded service recovery preserve endpoint identity, queue, and configuration
- **Storage Policy** - 72-hour history retention, 900-second cleanup interval, 45 GB budget with 25 GB reserve, bounded telemetry tables and audited deletion controls
- **Prometheus Metrics** - Observability endpoints

### Dashboard Capabilities
- **Agent Inventory** - Live view of registered endpoints with health status
- **Process Explorer** - Searchable, filterable process table across all agents
- **Service Monitor** - Cross-agent service state monitoring
- **Alert Console** - Triage interface with severity, timeline, evidence
- **Investigations Workspace** - Server-paginated alert-backed investigations with accurate global totals and status counts
- **Detection Rules Manager** - View, test, enable/disable rules with MITRE mapping
- **Audit Log Viewer** - Searchable administrative audit trail
- **Settings** - User management, agent config, theme, notifications
- **Dark/Light Mode** - Full theme support
- **Responsive Design** - Desktop and tablet optimized

## Quick Start

### One-command Windows setup

Prerequisites: Windows 10/11, Python 3.12, and Node.js 20 or newer (the CI and release workflows use Node.js 22). Extract the SentinelWatch release ZIP, open PowerShell in the extracted folder, and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

The installer creates isolated Python environments for the backend and Windows agent, installs the dashboard dependencies, creates a strong local JWT signing key in the ignored `.env` file, and starts the backend and dashboard on `127.0.0.1`. The launcher also starts the endpoint agent on this PC and provisions a random enrollment token in `.env`; collected telemetry is sent only to this PC's local backend. The dashboard opens at http://127.0.0.1:3000; backend liveness is http://127.0.0.1:8001/health and readiness is http://127.0.0.1:8001/ready. For a new installation, use the first-owner command below. For hosted or local email verification, see the [email setup and rollout guide](docs/deployment/EMAIL_VERIFICATION.md).

For the complete step-by-step setup (PostgreSQL option, HTTPS/trusted CA, enrolled Windows agent service, verification and safe restart), see the [Installation Guide](docs/deployment/INSTALLATION_GUIDE.md). For agent service internals and troubleshooting, see the [Windows Agent Guide](docs/deployment/WINDOWS_AGENT_GUIDE.md).

> **Readiness note:** `/ready` enforces fixed health checks, including host memory usage below 90%. Do not relax readiness thresholds to obtain HTTP 200; free memory instead. Keep alert email, digest, and worker settings disabled during acceptance and demonstration.

### Create the first owner locally or on a private server

After installing the backend and applying database migrations, create the initial owner from the server's local console. This command prompts for the password without echoing it, refuses to run once any user exists, and attaches the owner to the existing active organization when one is already present:

```powershell
Push-Location .\backend
try {
    .\.venv\Scripts\python.exe -m alembic upgrade head
    .\.venv\Scripts\python.exe -m sentinelwatch_backend.cli create-owner
} finally {
    Pop-Location
}
```

Browser registration requires explicit opt-in and a working email sender, including in debug mode. Run the bootstrap command on the server with access to its configured database; do not share the password or put it in a command argument.

Stop the local agent, backend, and dashboard with:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\stop.ps1
```

For additional endpoints, install the agent separately on each endpoint and configure its backend URL and enrollment credentials before it sends telemetry.

The dashboard's **Enrolled Endpoints** count includes endpoints with a current, non-revoked agent credential generation. Metadata-only inventory entries are tracked separately as unregistered; they do not report process or service telemetry until the Windows agent completes enrollment.

### AI alert investigation (local Ollama)

The **AI Investigation** workspace is available from the dashboard navigation and from each alert's investigation page. It correlates alert evidence with process, service, and Windows event telemetry collected from the same endpoint within 30 minutes of the alert. Reports are advisory and read-only; analysts decide whether to take any recommended action.

Install and start Ollama separately, then download the default model:

```powershell
ollama pull qwen3.5:4b
```

The backend uses `http://127.0.0.1:11434` and `qwen3.5:4b` by default. Override these in the ignored `.env` file with `SW_BACKEND_AI__OLLAMA_URL` and `SW_BACKEND_AI__MODEL`. Use `SW_BACKEND_AI__PROVIDER=ollama`; the current build supports local Ollama only. If Ollama or the model is unavailable, the dashboard shows an explicit error and the rest of the alert workflow remains available.

### Manual development setup

From the project root, install dependencies and generate the local signing key with:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -SkipStart
```

Then start the services with `scripts\start.ps1` and stop them with `scripts\stop.ps1`.
### GitHub releases

Pushing a version tag such as `v1.0.2` runs the Windows release workflow. It checks the backend tests and frontend build, then attaches a clean `SentinelWatch-v1.0.2-windows.zip` source bundle to the GitHub Release. Download and extract that bundle before running the installer above. The bundle does not contain `.env` secrets, local databases, virtual environments, or installed dependencies.

## Project Structure

```
SentinelWatch/
├── agent/                 # Windows monitoring agent
│   ├── src/sentinelwatch_agent/
│   ├── config/
│   └── tests/
├── backend/               # FastAPI backend
│   ├── src/sentinelwatch_backend/
│   │   └── detection_rules/   # Detection engine and built-in rules
│   ├── alembic/           # Database migrations
│   ├── config/
│   └── tests/
├── frontend/              # React/TypeScript dashboard
│   └── src/
├── config/                # Shared configuration examples
├── docs/                  # Documentation
│   ├── 00-project-overview/   # Architecture and project overview
│   ├── 01-baseline-audit/     # Baseline audit, threat model, security design
│   └── deployment/            # Deployment guides
└── scripts/               # Development scripts
```

## Security

SentinelWatch follows defensive security principles:

- **Least Privilege** - Agent uses read-only collection; run it with only the permissions needed for enabled collectors
- **Agent authentication** uses per-device credentials over TLS. Optional certificate checks require trusted proxy configuration. End-to-end mTLS provisioning remains incomplete.
- **Input Validation** - Strict Pydantic validation on all telemetry
- **Secret Redaction** - Automatic redaction of credentials from command lines
- **Audit Trail** - Administrative action log with a local hash-chained audit file, no update or delete endpoints, and configured retention. Database audit rows are not hash-chained.
- **RBAC** - Role-based access control (admin, analyst, viewer)
- **MFA** - TOTP support for administrative accounts

See [docs/01-baseline-audit/security-design.md](docs/01-baseline-audit/security-design.md) and [docs/01-baseline-audit/threat-model.md](docs/01-baseline-audit/threat-model.md) for details. Process command lines and usernames can contain sensitive data; review the collection and redaction settings before deployment.

## Documentation

- [Architecture](docs/00-project-overview/architecture.md) - System architecture and component design
- [Threat Model](docs/01-baseline-audit/threat-model.md) - Threat modeling and risk assessment
- [Security Design](docs/01-baseline-audit/security-design.md) - Security implementation details
- [Data Flow](docs/01-baseline-audit/data-flow.md) - Detailed data flow diagrams
- [Development Plan](docs/01-baseline-audit/development-plan.md) - Phase-by-phase implementation plan
- [Acceptance Matrix](docs/01-baseline-audit/acceptance-matrix.md) - Implementation and verification status as reviewed on 2026-11-17
- [API Reference](docs/api.md) - Dashboard and agent endpoint guide; interactive API documentation is served at `/docs` while the backend runs in debug mode
- [Installation Guide](docs/deployment/INSTALLATION_GUIDE.md) - End-to-end local Windows setup, PostgreSQL option, HTTPS, enrolled agent service, verification and safe restart
- [Release Notes v1.0.3 (Release Candidate)](docs/deployment/RELEASE_NOTES_v1.0.3.md) - Phase 70A stabilization changes and verification status
- [Deployment Security Checklist](docs/deployment/FINAL_DEPLOYMENT_CHECKLIST.md) - Production configuration checks for signing, TLS, MFA, limits and database
- [Render and Vercel Deployment](docs/deployment/RENDER_VERCEL_DEPLOYMENT.md) - Render backend, PostgreSQL, Vercel frontend, environment variables and troubleshooting
- [Windows Agent Guide](docs/deployment/WINDOWS_AGENT_GUIDE.md) - Windows service installation, configuration, event-log checkpoints and troubleshooting
- [Final Submission Report](docs/00-project-overview/FINAL_SUBMISSION_REPORT.md) - Final defects fixed, validation evidence, publication state and submission readiness
- [Demo Guide](docs/00-project-overview/DEMO_GUIDE.md) - Step-by-step internship demonstration flow
- [Troubleshooting Guide](docs/operations/TROUBLESHOOTING.md) - Final release symptoms, causes and checks

## Development Phases

Status distinguishes implementation from verification: a component may be implemented while tests or hardening remain outstanding.

| Phase | Status | Description |
|-------|--------|-------------|
| **Phase 1** | ✅ Complete | Architecture, security design, and project foundation |
| Phase 2 | ✅ Complete | Windows monitoring agent: process, service, startup, and event-log collectors |
| Phase 3 | ✅ Implemented | Backend API and detection engine with a real condition evaluator |
| Phase 4 | ✅ Implemented | SOC dashboard with 19 pages and component and workflow tests |
| Phase 5 | ✅ Implemented | Detection rules and tests; rule-matrix and tenant-isolation suites |
| Phase 6 | ✅ Implemented | Installer, release workflow, and security hardening (JWT, refresh rotation, headers, rate limiting) |
| Phase 7 | ✅ Implemented | Idempotent ingestion, telemetry schema contract, runtime reliability |
| Phase 8 | ✅ Implemented | Reliability and security: buffering, backpressure, stress verification, multi-tenant isolation |

## Release candidate status (Phase 70A)

The working tree contains the Phase 70A stabilization candidate. It is **not committed, tagged, pushed, or deployed** to the hosted Render/Vercel services. Current schema migration head is `e65000000001` (27 tables).

| Check | Current status |
|---|---|
| Local backend | FastAPI over direct HTTPS on `127.0.0.1:8001` with a private CA; `/health` and `/ready` are verified independently |
| Database | PostgreSQL 18.7 at `127.0.0.1:5436/sentinelwatch`, least-privilege role `sentinelwatch_app`, migration `e65000000001`; read-only diagnostics |
| Enrolled endpoint | One Windows laptop endpoint (`LAPTOP-IJMF8R19`) with preserved identity and encrypted queue; no duplicate enrollment |
| Detection | Built-in rule replay and regression tests pass after Phase 70A false-positive corrections; startup baseline verified against collected entities |
| Ingestion | Isolated paired benchmark and live telemetry delivery verified; see Phase 70A ingestion report for before/after metrics |
| Storage | 72-hour history, 900-second cleanup, 45 GB budget, 25 GB reserve, retention enabled, dry-run disabled, audit deletion disabled |
| Notifications | Alert email, digests and worker disabled; simulated delivery tests only |
| Security | Isolated security scans and secret scans run on candidate inputs; no secrets or telemetry dumps in the repository |
| 60-minute observation | See `LIVE_60_MINUTE_OBSERVATION.md` in the private Phase 70A evidence set; not marked passed until the full period completes |
| Hosted deployment | Not deployed from this candidate; hosted Render/Vercel checks from 26 December belong to the previous revision |

The Phase 70A corrections include:

- Windows path/ACL and argument handling that remove SV-002/SV-003, SV-005, SV-001, ST-005 and PR-008 false positives while keeping reviewed detections intact.
- Alert correlation and deduplication so related findings in one telemetry batch share an alert and occurrence count with linked evidence.
- Detection snapshot compaction and notification fan-out moved outside the ingestion transaction; ingestion lock scope reduced.
- Agent startup baseline fix: recoverable startup collection errors no longer mark the snapshot partial, preserving full multipart snapshot seeding.
- Agent service DACL audit, bounded encrypted queue with deduplication/acknowledgement, and stable counter semantics.
- Backup/rollback and graceful restart procedures for the backend and Windows agent service.

### Historical release notes (23-26 December 2026)

Earlier verification on the previous revision recorded 667 backend tests (1 skipped live PostgreSQL test), 285 agent tests, 200 dashboard tests, SQLite fresh/populated migration checks, PowerShell installer parsing, dependency audits, and the initial false-positive/ingestion fixes. Those results remain historical evidence and are superseded by Phase 70A where behavior changed. The 25-26 December hosted checks (`https://api.sentinelwatch.us.ci` with migration `b7e3c1d9a2f4`) refer to the previously deployed revision; the backend and frontend in this working tree are **not yet deployed** there. Authenticated dashboard and endpoint verification on the hosted deployment must be repeated only after an approved release deploy.

See the [final submission report](docs/00-project-overview/FINAL_SUBMISSION_REPORT.md), [demo guide](docs/00-project-overview/DEMO_GUIDE.md), [release notes v1.0.3](docs/deployment/RELEASE_NOTES_v1.0.3.md) and [troubleshooting guide](docs/operations/TROUBLESHOOTING.md).

### Known limitations

- The agent requires Windows 10/11; Windows Server is untested. There is no signed standalone installer, MSI or prebuilt agent binary.
- End-to-end agent mTLS certificate issuance, rotation, revocation and trusted-proxy deployment remain incomplete; agent authentication uses bearer tokens over TLS.
- Tamper detection does not prevent changes. The local hash-chained audit file is on local disk; ship logs to durable storage for production.
- The hosted Render/Vercel services have not been redeployed from this release candidate. Their schema remains at the previously deployed revision; the candidate migration head is `e65000000001` and applies to local/self-hosted installs only after approval.
- Host-level memory pressure or external working-set trimmers (for example `Compact RAM Cleaner`) can break readiness and stall Python services. Keep such tools disabled during acceptance and production operation; do not change the readiness threshold.
- When Ollama is unavailable, the AI Investigation workspace can show a deterministic fallback report; the rest of the alert workflow remains available.
- Detection tuning reduces false positives using evidence and signature trust, but rules remain heuristic and need review against local baselines. Dedicated network/DNS/EDR collectors are not implemented.

See the [project roadmap](docs/00-project-overview/PROJECT_COMPLETION_ROADMAP.md).


## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Run tests and linting
5. Submit a pull request

## License

MIT License - see [LICENSE](LICENSE) for details.

## Support

For issues and questions, please use the GitHub issue tracker.

## Windows endpoints

Cloud users install only the Windows agent. Use [the service guide](docs/deployment/WINDOWS_AGENT_GUIDE.md) with https://api.sentinelwatch.us.ci and a separate organization enrollment token per machine. For self-hosting, use your own trusted HTTPS backend. Keep automatic security alert email disabled during acceptance.
