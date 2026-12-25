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
- **Secret Redaction** - Automatic redaction of secrets from command lines
- **Health Monitoring** - Self-reporting CPU, memory, disk, queue metrics

### Backend Capabilities
- **RESTful API** - OpenAPI/Swagger documentation
- **Detection Engine** - CEL-like rule evaluation with MITRE ATT&CK mapping
- **Alert Management** - Triage workflow (new → investigating → resolved)
- **Evidence Storage** - Raw telemetry snapshots linked to alerts
- **Agent Management** - Registration, heartbeat, configuration distribution
- **Authentication** - JWT with refresh tokens, Argon2id password hashing, MFA (TOTP); the backend signs agent configuration with Ed25519 when a signing key is configured, and agents verify it when `config_integrity.signing_public_key` is set. Set `require_signature: true` to reject unsigned configuration.
- **Alert Deduplication** - Entity-aware stable keys prevent cross-process suppression; correlation IDs link related alerts to the same telemetry batch
- **Evidence Traceability** - Every alert stores raw telemetry JSONB linked by FK for full investigation chain
- **Audit Logging** - Administrative action history
- **Live Dashboard Refresh** - Tenant-scoped SSE invalidation notices with reconnect and REST polling fallback
- **Prometheus Metrics** - Observability endpoints

### Dashboard Capabilities
- **Agent Inventory** - Live view of registered endpoints with health status
- **Process Explorer** - Searchable, filterable process table across all agents
- **Service Monitor** - Cross-agent service state monitoring
- **Alert Console** - Triage interface with severity, timeline, evidence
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

The installer creates isolated Python environments for the backend and Windows agent, installs the dashboard dependencies, creates a strong local JWT signing key in the ignored `.env` file, and starts the backend and dashboard on `127.0.0.1`. The launcher also starts the endpoint agent on this PC and provisions a random enrollment token in `.env`; collected telemetry is sent only to this PC's local backend. The dashboard opens at http://127.0.0.1:3000; the backend health check is at http://127.0.0.1:8001/health. For a new installation, use the first-owner command below. For hosted or local email verification, see the [email setup and rollout guide](docs/deployment/EMAIL_VERIFICATION.md).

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
- [Deployment Security Checklist](docs/deployment/FINAL_DEPLOYMENT_CHECKLIST.md) - Production configuration checks for signing, TLS, MFA, limits and database
- [Render and Vercel Deployment](docs/deployment/RENDER_VERCEL_DEPLOYMENT.md) - Render backend, PostgreSQL, Vercel frontend, environment variables and troubleshooting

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

### Email verification update, 25 December 2026

The hosted dashboard uses Vercel, the API runs on Render, and PostgreSQL stores cloud data. For local setup, follow the first-owner instructions above. See the [email verification guide](docs/deployment/EMAIL_VERIFICATION.md) for sender configuration, throttling and rollout checks.

| Test environment | Results |
| --- | --- |
| Isolated build | 617 backend and 198 frontend tests passed. PostgreSQL migration and rollback were tested on a disposable database. |
| Windows checkout | 103 selected backend tests and all 198 frontend tests passed. Type checking, lint and production build succeeded. The repository secret scanner reported no findings. |

The Windows results overlap with the isolated tests. Email tests used simulated delivery. Live inbox delivery and the hosted rollout of this update still need verification. The Windows agent last recorded 228 passing tests on 23 December and was not retested in this update.

**Limitations** — The agent requires Windows. Tamper detection does not prevent changes. End-to-end agent mTLS and proxy provisioning remain incomplete. Windows service behavior and hosted CI remain unverified. When Ollama is unavailable, the dashboard can show a deterministic fallback report. See the [project roadmap](docs/00-project-overview/PROJECT_COMPLETION_ROADMAP.md).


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
