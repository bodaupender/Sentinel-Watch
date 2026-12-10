# Phase 4B — Agent Enrollment and Organization Visibility Guide

**Repository:** SentinelWatch  
**Investigation mode:** read-only source, Git-state, and local database inspection  
**Date:** 2026-12-04  
**Scope:** enrollment workflow, tenant visibility, endpoint telemetry verification

## Executive finding

The existing endpoint is registered in the repository-local database and has stored process, service, startup, event, and heartbeat data. Its database status is `online`. Its organization has **zero memberships**. The signed-in administrator account `admin888` has a membership in a different organization. The dashboard correctly scopes endpoint inventory to the authenticated administrator's selected organization, so the endpoint is not visible to that administrator.

This is an organization-membership/ownership recovery issue, not evidence that the endpoint failed to enroll. The inspected application does not provide a supported cross-organization transfer or owner-bootstrap workflow for an organization with no members. Do not apply a new organization token to the existing endpoint: registration rejects a machine identity already enrolled under a different organization, and configuring a different enrollment token can rotate locally stored agent credentials. No membership, database record, identity file, or running process was changed during this investigation.

## Verified repository protection state

- Git root: `C:/Users/lenovo/Downloads/CYBER SECURITY PROJECTS/Project by Unified Mentor 3/SentinelWatch`
- Branch: `integrate-main-into-phase8`
- HEAD: `434347728a27a91cb4eae8114f1fda7ba05c6358`
- Active merge target (`MERGE_HEAD`): `cc4b222aab3c4bcbe6927233d413ea2fd85b9e7b`
- Five stashes remain present.
- No Git operation was performed. The report is the only intended new file from this task and will be untracked.

## Existing agent registration and telemetry

Read-only inspection of `backend/data/sentinelwatch.db` and the local agent identity file found:

- One active registered agent, with status `online` in the local database.
- A stored agent credential row and three identity registration records.
- Stored telemetry: process `58,190` rows, service `36,426` rows, startup inventory `1,001` rows, and event log `39` rows.
- No process or service telemetry rows were orphaned from an agent in the database joins.
- The agent organization has no memberships. `admin888` is attached to a different organization.

Identifiers and credential values are intentionally omitted. These are database facts from the local repository copy; they do not prove the currently running backend is serving that database. Live HTTP checks to the local backend and frontend timed out, and the process/listener inspection was unavailable in this environment. Current runtime health and live delivery are therefore **not verified**.

## Why the endpoint is not visible

1. Dashboard `GET /api/v1/agents` filters agents by the current organization's ID.
2. Backend organization context is derived from the authenticated user and selected organization (`X-Organization-ID`).
3. The frontend API client sends the selected authorized organization in that header.
4. The endpoint belongs to an organization that has no members, so `admin888` cannot select it in the organization switcher.
5. The organization-membership endpoint requires an administrator of the target organization and verifies that the target is the caller's current organization. With zero memberships, no organization administrator can use the normal app workflow to bootstrap access.
6. Ownership-transfer requests are not supported by the current application implementation.

There is no supported dashboard/API procedure to transfer this existing agent into the administrator's current organization. An authorized platform owner or project maintainer must first provide and approve a supported organization-access recovery path. Follow that path with an auditable, backed-up administrative operation; do not edit SQLite records manually. Until that is available, the endpoint remains invisible to `admin888` by design.

## Enrollment UI for a new endpoint

Use this only for a **different Windows computer or a fresh Windows VM** with a unique machine identity and a new, separate agent data directory.

1. Sign in as an administrator who is already a member of the organization that should own the new endpoint.
2. Open **Settings → Organization** and select the intended organization from the organizations available to that account. If it is not listed, stop; do not create another organization or user to work around this.
3. Open **Enrollment Tokens** from the sidebar, or use **Settings → Organization → Open enrollment tokens**.
4. Select **Create token**. Enter a descriptive name and optional description. Choose the shortest practical expiration (the UI allows 1–30 days; default is 7) and use count (default is 1).
5. Create the token. The full token is shown only once. Copy it directly into the secure PowerShell prompt in the steps below. Do not paste it into chat, a ticket, source control, a command literal, or a saved config file. Revoke it in the UI if it is exposed or no longer needed.

The backend creates an organization-scoped token from the administrator's selected organization. It stores a token hash and prefix; the plaintext is returned once. Registration consumes the enrollment token and assigns the new agent to the token's organization.

## New Windows endpoint — PowerShell procedure

Run these commands on the **new test endpoint**, not on the computer holding the existing identity. Replace only the repository path and backend URL placeholders. The backend URL must be the real reachable HTTPS address for your deployment; `127.0.0.1` on the new endpoint means that endpoint itself, not your server computer.

```powershell
# 1. Go to a clean SentinelWatch checkout on the new endpoint.
Set-Location 'C:\Path\To\SentinelWatch\agent'

# Create a local config from the checked-in example only when one is absent.
# This will not overwrite an existing local config.
if (-not (Test-Path -LiteralPath 'config/agent.yaml')) {
    Copy-Item -LiteralPath 'config/agent.yaml.example' -Destination 'config/agent.yaml'
}

# 2. Install the agent in the active Python environment (Python 3.12+).
python --version
python -m pip install -e .

# 3. Point at the reachable backend and enter the one-time token without
#    putting its value in shell history or a command argument.
$env:SW_AGENT_BACKEND__URL = 'https://YOUR-REACHABLE-SENTINELWATCH-BACKEND'
$env:SW_AGENT_BACKEND__API_PREFIX = '/agent/v1'
$secureToken = Read-Host 'Paste the one-time enrollment token' -AsSecureString
$tokenPtr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
try {
    $env:SW_AGENT_AGENT__ENROLLMENT_TOKEN = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($tokenPtr)
    # Use a separate data directory for this new endpoint. This preserves
    # any existing identity and prevents accidental reuse on this machine.
    $env:SW_AGENT_DATA_DIR = Join-Path $env:LOCALAPPDATA 'SentinelWatch\agent-data'
    sentinelwatch-agent --config config/agent.yaml
}
finally {
    Remove-Item Env:SW_AGENT_AGENT__ENROLLMENT_TOKEN -ErrorAction SilentlyContinue
    Remove-Item Env:SW_AGENT_BACKEND__URL -ErrorAction SilentlyContinue
    Remove-Item Env:SW_AGENT_BACKEND__API_PREFIX -ErrorAction SilentlyContinue
    Remove-Item Env:SW_AGENT_DATA_DIR -ErrorAction SilentlyContinue
    if ($tokenPtr -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($tokenPtr)
    }
    $secureToken = $null
    $tokenPtr = [IntPtr]::Zero
}
```

The agent's documented console entry point accepts `--config`; it does not install or control a Windows service. Keep the console open while verifying enrollment. Stop it with **Ctrl+C** only when you intend to stop that newly started test agent. Service `install`, `start`, `stop`, and `uninstall` commands change Windows service state and require administrator approval; they are not needed for this test.

The agent identity is stored as `agent_identity.json` under the configured data directory. Keep this file and directory private and persistent between restarts. Do not copy it to another endpoint or delete it to troubleshoot. A new physical endpoint has its own unique machine GUID and its own identity. Re-running an already enrolled identity with its stored credentials restores that same endpoint; a fresh token is only for a fresh identity. The existing endpoint must continue using its current stored credentials and data directory.

### Network prerequisite

The example backend config binds to `127.0.0.1:8001`, which accepts loopback connections only. A second computer cannot reach that address on the server. An authorized server administrator must configure an appropriately protected, reachable interface and HTTPS/TLS endpoint, firewall/network access, and allowed frontend origin before remote enrollment. Do not expose the backend directly to the public internet or change server binding/firewall settings without administrator approval. The current backend/frontend runtime did not answer the local health checks during this investigation.

## Verification checklist

### 1. Backend reachability

From the new endpoint, once the server administrator has provided its real URL:

```powershell
Invoke-RestMethod -Uri 'https://YOUR-REACHABLE-SENTINELWATCH-BACKEND/health' -Method Get
Invoke-RestMethod -Uri 'https://YOUR-REACHABLE-SENTINELWATCH-BACKEND/ready' -Method Get
```

Proceed only if the health and readiness responses indicate the server is available. These endpoints are unauthenticated liveness/readiness checks; do not include credentials in these requests.

### 2. Successful enrollment

The agent console should complete registration, obtain its agent credential, and then log heartbeat/telemetry activity without repeating registration on every restart. Do not copy raw console output into a public issue if it may include host or organization identifiers. If registration returns:

- `401`: token is invalid, expired, exhausted, or not accepted by this backend.
- `409`: this machine identity is already registered under another organization; stop and preserve the identity. Do not retry with new tokens.
- `404` on re-enrollment: the requested identity or organization does not match the token's organization.
- Connection/TLS errors: backend address, listener, firewall, certificate, or network path must be fixed by the server administrator.

The backend registration route is `POST /agent/v1/register`; the enrollment token is not a dashboard API key. Subsequent heartbeat and telemetry routes are `POST /agent/v1/heartbeat` and `POST /agent/v1/telemetry`, authenticated by the agent credential.

### 3. Dashboard visibility

In the browser, sign in as an administrator who is a member of the organization selected when creating the token. Ensure that same organization is selected in **Settings → Organization**, then open **Endpoints** (`/endpoints`). The API inventory is `GET /api/v1/agents` and is organization-scoped. The frontend sends the access token and selected `X-Organization-ID`; do not manually edit browser storage or forge this header.

A newly enrolled agent should appear in that organization. The existing orphaned-organization agent will not appear to `admin888` until an authorized, supported access-recovery procedure restores membership or ownership.

### 4. Telemetry reception

Keep the agent console running and wait through at least one configured collection/flush interval. In the dashboard, verify that the endpoint's last-seen/heartbeat time advances and inspect:

- **Processes** (`/processes`) for process inventory.
- **Services** (`/services`) for service inventory.
- The endpoint detail view (`/endpoints/<endpoint>`) for health/status and endpoint information.
- **Windows Events** (`/windows-events`) for event-log telemetry if collection is enabled and permitted.

The backend telemetry routes include `GET /api/v1/telemetry/processes`, `/services`, `/startup`, and `/events`. The agent submits heartbeat and telemetry to the `/agent/v1` routes. Use the dashboard to check the data; never put an agent bearer token in a URL or share it in screenshots/logs.

There is a known health-metric limitation: the inspected health collection loop calls the health monitor without the agent ID, whose default is empty. Agent health metric records may therefore lack an agent association even when registration, heartbeats, and other telemetry work. This should be corrected and covered by a test before treating per-agent health metrics as verified.

## Administrator actions and approval boundaries

- **Required before new endpoint enrollment:** an organization administrator must authorize creation and use of a one-time enrollment token. A server administrator must approve network/TLS exposure if the backend is not already reachable securely.
- **Required before changing existing organization access:** an authorized platform owner/project maintainer must approve and provide a supported recovery procedure for the organization with no members. No such transfer/owner-bootstrap path was found in the inspected UI/API. Do not manually edit the database.
- **Required before service operation:** local Windows administrator approval for installing or controlling a Windows service.
- No existing process was restarted or terminated, and no token was generated or used as part of this investigation.

## Remaining verification limits

- Live `/health`, `/ready`, and frontend checks timed out in this environment; runtime connectivity is unverified.
- The inspection did not perform enrollment, heartbeat submission, or UI login. The new-endpoint steps above are source-derived procedures, not a claimed successful test.
- No database membership changes, identity changes, source fixes, tests, commits, or pushes were made.
- Existing endpoint dashboard visibility requires an owner-approved tenant access recovery mechanism that the current application does not implement.

