# SentinelWatch Windows Agent Installation Guide

**Version:** 1.1
**Date:** 2026-12-25

---

## Overview

The SentinelWatch Windows Agent is a defensive monitoring agent that collects telemetry from Windows endpoints and sends it to the SentinelWatch backend for security analysis. Collection is read-only with respect to monitored process and service state; the agent does write local identity, queue, bookmark and log files, and service installation changes Windows Service Control Manager configuration. It does not provide remote response actions.

---

## Supported Windows Versions

Windows 10 and Windows 11 are the implementation targets. Historical acceptance on 26 December 2026 referenced two enrolled Windows endpoints (`LAPTOP-IJMF8R19` and VM endpoint `TOM-CRUISE`). Phase 70A local acceptance on 30 December 2026 uses the single enrolled primary laptop endpoint `LAPTOP-IJMF8R19`: the agent runs as the `SentinelWatchAgent` Windows service with automatic startup, restores online status after a restart, reports offline while stopped, and uploads real process, service, startup and event telemetry. `TOM-CRUISE` is not currently enrolled in the local acceptance database. The installer ran on Windows during acceptance, and its isolated pip bootstrap now includes `| Out-Host` so output reaches the installer transcript. Windows Server compatibility is **not tested**; do not treat earlier claims of full Server support as acceptance evidence.

The agent requires Python 3.12 or later for the source installation path. The current repository does not provide a signed standalone installer or prebuilt agent binary.

## Installing from a GitHub archive

Use a fresh, administrator-controlled staging folder such as `C:\Program Files\SW`. Download the ZIP for the exact approved commit and verify every file against an independently supplied SHA-256 manifest. Run the commands below from the extracted project root in elevated PowerShell. A standard user needs an administrator for installation. Stop if Windows blocks execution and request an approved signed package or administrator assistance. Do not bypass execution policy. Do not run directly from Downloads, a shared folder, or a network drive.

Keep the default short installation and data paths. Setup uses a protected temporary directory under the installation root to avoid long pywin32 paths. If Windows reports error 206, use a shorter protected extraction path without changing Windows policy. The source ZIP does not include Python or offline dependencies.

## Runtime and permissions

Use an elevated PowerShell session in a trusted, reviewed release directory. The installer and package build metadata execute with administrator privileges. Protect the release source from modification during setup. Use the standard all-users installation of 64-bit Python 3.12 with venv and ensurepip. The tested interpreter was Python 3.12.10. Provisioning requires HTTPS access to PyPI and files.pythonhosted.org for compatible Windows wheels. New runtimes skip bundled pip and bootstrap pip 26.3.1 from a SHA-256 pinned wheel. Review the pinned URL and digest together before upgrading. A download or checksum error stops installation before service activation. Versions follow agent/pyproject.toml and are not locked.

The protected installer currently accepts only SentinelWatchAgent running as LocalSystem, with its broad Windows privileges, in the standard paths below. It refuses custom layouts, other accounts and unrecognized legacy registrations. Review legacy migrations separately. Never change the DPAPI account or copy a console identity to a different account.

- Each candidate lives under `C:\Program Files\SentinelWatch\Agent\runtime-<guid>`. Its virtual environment contains a non-editable wheel and its dependencies. The installer checks owners, ACLs and reparse points. New protected directories grant full control to Administrators and SYSTEM.
- SCM launches the quoted system python.exe directly with `-I -S "<runtime>\service-host.py" serve SentinelWatchAgent`. This avoids relying on a virtual environment launcher forwarding SCM startup, global site initialization, editable .pth files, user packages or PythonService.exe lookup. The host sets its working directory to the candidate and loads its private packages and pywin32 DLLs. It dispatches through servicemanager.
- Configuration is `C:\ProgramData\SentinelWatch\Agent\config\agent.yaml`. Keep the data root, logs, checkpoints, encrypted queue and identity under this protected ProgramData tree. Preserve it across upgrades. The service ignores SW_AGENT_ overrides. The console has separate configuration discovery and environment settings.

## Install and run the agent service

### Preflight without registration

From the repository root in elevated PowerShell, run

```powershell
.\scripts\install-agent.ps1 -Action Preflight -PythonPath 'C:\Program Files\Python312\python.exe'
```

This creates a candidate in Program Files and checks package consistency, isolated imports and DLL locations. Expect “Runtime probe passed” and “Candidate verified”. It does not register, start or stop services or use an enrollment token. If blocked, inspect the named path, owner, ACL or missing module. Check PyPI connectivity and Windows wheel support. Avoid user installs and editable installs. Candidates are retained for review. Install and upgrade build fresh candidates and repeat the checks.

### Installation after separate approval

Use a fresh authorized endpoint and an enrollment token for the intended organization. For a previously enrolled machine, confirm the original account, organization and protected data are correct before proceeding. A new token cannot transfer an existing endpoint between organizations.

```powershell
$backend = Read-Host 'Approved HTTPS backend base URL'
.\scripts\install-agent.ps1 -Action Install -PythonPath 'C:\Program Files\Python312\python.exe' -BackendUrl $backend
.\scripts\install-agent.ps1 -Action Status
```

Use the secure token prompt. A pre-existing configuration takes precedence. The agent scrubs the token after successful credential persistence. Check SCM image, state, dashboard organization, advancing heartbeat and telemetry. Running alone does not prove enrollment. Delayed automatic startup is the default. Disabled services stay stopped.

### Maintenance

Run only the desired operation during an approved maintenance window.

```powershell
.\scripts\install-agent.ps1 -Action Upgrade
.\scripts\install-agent.ps1 -Action Repair
.\scripts\install-agent.ps1 -Action Status
```

Upgrade and Repair stage new code and switch the existing service image after checks. They retain the account, prior start mode, recovery policy and configuration. A running service is restarted and a stopped one remains stopped. Repair replaces the runtime. It does not reconstruct missing configuration or repair an unrecognized SCM entry. If activation fails, the installer attempts to remove its own new registration or restore the previous image and running state. Check SCM and rollback errors before retrying. Do not delete previous runtime directories or data while investigating.

### Verification boundary

Phase 62A verified package creation, pip check, isolated imports, native DLL origins, synthetic configuration preservation and mocked SCM operations. Final acceptance on 26 December 2026 exercised real installation, SCM registration and automatic startup, enrollment of two independent endpoints, VM shutdown to offline and restart to online, and real process/service/event uploads. A signed standalone installer, Windows Server, and every uninstall/upgrade layout still need verification on an authorized test endpoint before production rollout. PowerShell syntax validation of `scripts/install-agent.ps1` passes and line 190 contains the required `| Out-Host`.



## Configuration

Use `agent/config/agent.yaml.example` as the template. It is JSON-formatted YAML and uses nested keys. For console use, the agent loads the explicitly supplied `--config` path; without it, it checks `config/agent.yaml`, `../config/agent.yaml`, then `/etc/sentinelwatch/agent.yaml` relative to its working directory.

Set these fields before first run:

```yaml
backend:
  url: "https://your-sentinelwatch-server.example"
  api_prefix: "/agent/v1"
agent:
  enrollment_token: "<token generated for the intended organization>"
  tags: "optional,comma,separated,tags"
data_dir: 'C:\ProgramData\SentinelWatch\Agent'
collection:
  process: 30
  service: 30
  heartbeat: 30
batching:
  persistent_queue_enabled: true
  queue_directory: "queue"
  max_queue_bytes: 268435456
service_install:
  start_type: "delayed_auto"
  failure_restart_delays_ms: [10000, 30000, 120000]
  failure_reset_seconds: 86400
```

The checked-in example contains additional sections and safe sample defaults. Do not commit the populated config or expose its enrollment token. Console environment overrides use the `SW_AGENT_` prefix and `__` between nested names, for example `SW_AGENT_BACKEND__URL` and `SW_AGENT_AGENT__ENROLLMENT_TOKEN`.

## Signed configuration

The backend signs delivered collection configuration with Ed25519 when `config_signing.ed25519_private_key` (or its file) is configured. Put only the matching public key on the agent and enforce verification in production:

```yaml
config_integrity:
  signing_public_key: "<base64url, hex or PEM Ed25519 public key>"
  key_id: "default"
  require_signature: true
```

With `require_signature: true`, the agent rejects unsigned or invalidly signed server configuration and refuses to start if `signing_public_key` is empty. Configuration rollback to a lower version is always rejected. Keep private signing keys on the backend only.

## Backend connection and enrollment

The agent registers at `POST /agent/v1/register` using the organization enrollment token, machine GUID, hostname, OS version, agent version and a CSR. The backend returns an agent ID, a 15-minute signed access token, and a rotating 90-day refresh token. The agent keeps both tokens protected with Windows DPAPI and rotates them automatically after an access-token expiry. Refresh-token hashes are stored by the backend; revoking or re-enrolling an agent invalidates its previous credentials. Existing agent identities created before refresh-token support must re-enroll once with a valid enrollment token. The organization enrollment token is needed for first enrollment (or re-enrollment) only, not every service restart.

The current enrollment flow does **not** issue or require client certificates and is **not mTLS**. Client-certificate verification helpers and optional backend fingerprint binding (`tls.require_client_cert`) exist, but certificate issuance, enrollment into `Agent.cert_fingerprint`, rotation, revocation and trusted-proxy deployment are not automated. The agent verifies TLS certificates for HTTPS by default; `tls.ca_file` can provide an additional CA bundle. Use HTTPS for any network deployment. The sample hostname is not a usable server address; replace it with the reachable server URL.

Registration and telemetry routes are currently:

- `POST /agent/v1/register`
- `POST /agent/v1/heartbeat`
- `POST /agent/v1/telemetry`
- `POST /agent/v1/config/poll`

## Collection and privacy

The example defaults to process collection every 30 seconds, service collection every 30 seconds, heartbeat every 30 seconds, event log every 10 seconds and startup inventory every hour. Values are configurable and bounded by the agent schema. The process collector sends command lines by default (`process.collect_cmdline: true`); turn this off where command-line data is not appropriate. The collector applies configured redaction patterns to collected command lines. Process/service hash collection is disabled in the example because it adds file I/O.

Failed telemetry uploads are returned to a bounded in-memory queue (`batching.max_pending_records`, default 10,000; `max_pending_bytes`, default 32 MiB) **and** spooled atomically to `queue_directory` so batches survive a service restart, crash or long backend outage. The disk spool is bounded by `max_queue_bytes` (default 256 MiB); when full, the oldest spooled batches are removed first, every dropped record is counted in health, and the overflow is logged. Spool files are removed only after the backend acknowledges the batch; replay is idempotent. A corrupt spool file is quarantined (renamed) and reported, not loaded.

### Event log checkpoints and channels

The event-log collector reads forward per channel using persistent per-channel record-number bookmarks stored in `eventlog.bookmark_file` (default `state/eventlog_bookmarks.json`). Checkpoints advance in memory while a poll runs and are written atomically only after the polled records were handed to the agent queue. A crash before that commit re-reads the records; backend idempotency removes duplicates using channel + Windows record ID + event ID + original event timestamp.

On first start with no bookmark, the collector reads at most `eventlog.initial_backfill_hours` (default 1 hour) and marks those events with `extracted.backfill = true`; set it to `0` to start at the newest event. Log clearing or rotation (committed bookmark newer than the channel's newest record, or older than the oldest retained record) is detected, logged and reported in heartbeat `eventlog_channels` status. Corrupt bookmark files are quarantined and collection restarts with a fresh backfill window.

Required channels are `Security`, `System`, `Application`. Optional channels — `Microsoft-Windows-PowerShell/Operational`, `Microsoft-Windows-Sysmon/Operational`, `Microsoft-Windows-Windows Defender/Operational`, `Microsoft-Windows-TaskScheduler/Operational` — are collected when installed and enabled. A missing optional channel is recorded as `available: false, reason: channel_not_found` in heartbeat health rather than as a collector failure. Event IDs are filtered by `eventlog.event_ids` (default includes 1102, 4103, 4104, 4624, 4625, 4648, 4672, 4688, 4689, 4697–4702, 4720, 4728, 4732, 4740, 7045, 7036). Sysmon event types depend entirely on the installed Sysmon configuration; the agent neither installs Sysmon nor changes its configuration. Audit policy must enable the relevant events (for example process creation 4688 and PowerShell script-block logging 4104) for them to appear.

Service inventory is enumerated with `psutil`'s Windows service interface. Fields not exposed by that interface, including some service configuration details, are left unavailable rather than fabricated. If Windows denies an optional field such as the description, display name, account or binary path, the agent keeps the service row with a safe fallback instead of discarding it.

Each collection pass stamps one completion `collected_at` on every record of that pass. The backend uses the latest completed snapshot for each endpoint, so a slow scan is not mixed with a later one and the Services dashboard shows the current inventory. Process, service and startup records also carry Authenticode evidence (signed state, signer, issuer, trust and verification state) collected once per pass. Detection rules use path and signature evidence rather than filename allowlists. Process and service telemetry is uploaded in batches; the Windows service, automatic startup and restart recovery were exercised on the two acceptance endpoints.

The agent identity file is stored beneath `data_dir` and protects credentials with Windows DPAPI for the account that runs the agent. DPAPI data is account-specific. Choose the service account and data directory before first enrollment. Do not run interactively under one account and then switch the same identity directory to LocalSystem or another account. If a prior identity cannot be decrypted, the agent refuses to replace it; preserve it and investigate instead of deleting it.

Normal restarts, upgrades and configuration reloads restore the stored agent ID and credentials without re-enrolling. Hostname or OS-build changes refresh the descriptive fingerprint while keeping the credential. A changed Windows MachineGuid (cloned VM or restored disk) is treated as an identity conflict: the agent keeps the original fingerprint file, refuses automatic re-enrollment, and logs `identity_machine_guid_conflict`. Resolve it by generating a new enrollment token for the intended organization and re-enrolling explicitly; do not copy identity directories between machines. A failed re-enrollment attempt restores the previous working identity. Organization boundaries are enforced by the backend (HTTP 409 for an existing machine GUID enrolled in another organization); endpoints are never moved silently.

## Troubleshooting

| Symptom | Checks |
|---|---|
| Service does not start | Check `Get-Service SentinelWatchAgent`, Windows Application/System event logs, service account and config path. The service was validated on the two acceptance endpoints; check SCM error codes and file ACLs first. |
| Registration fails | Confirm the enrollment token is valid, unexpired and belongs to the intended organization; verify `backend.url` is reachable and uses HTTPS with a trusted certificate. |
| Dashboard says offline or has no telemetry | Confirm the service is running, the endpoint is enrolled in the expected organization, the backend URL is correct, and the agent log has no authentication or upload errors. Wait for the first heartbeat and telemetry batch. |
| TLS verification fails | Check the server certificate chain and hostname; add the required CA certificate via `tls.ca_file` rather than disabling verification. |
| Process/service fields are missing | Access-denied and unsupported fields may be omitted. Run under an account with the required read permissions and inspect collector health/logs. |
| High CPU or disk activity | Leave hash collection disabled unless needed; reduce the collection frequency only within the supported bounds. |
| Services dashboard shows zero services | Confirm the service collector's heartbeat `last_run` is recent and the agent is online. The backend now combines per-endpoint snapshot predicates with OR and applies a 15-second snapshot tolerance; check `/ready` reports the current backend revision. An access-denied optional service field no longer drops the row. |
| Event-log checkpoint error after an empty scan | Upgrade to the release that initializes overflow accounting in `_on_collector_result`. Empty scans now commit checkpoints normally; if a queue-overflow warning appears, pending checkpoints are discarded so records replay and backend idempotency removes duplicates. |
| Telemetry uploads are slow or the agent queue grows | Check backend `/ready` and `telemetry_ingest_timing` logs. The backend inserts each accepted batch in one savepoint (with per-record fallback for concurrent conflicts); measured 500-record ingest is about 1.3 s instead of 6.35 s locally. |
| Heartbeat health shows an empty agent_id | Upgrade to the release that copies the enrolled identity into health metrics before the first heartbeat. If it persists, confirm enrollment completed and the identity file is readable by the service account. |

The installer places logs under ProgramData. Adjust `logging.file` and `logging.level` in the configuration as needed. To check the service state:

```powershell
Get-Service SentinelWatchAgent
Get-Content 'C:\ProgramData\SentinelWatch\Agent\logs\agent.log' -Tail 100
```

## Stop, remove, and preserve endpoint data

After approval, use the installer to stop and unregister the service. Keep the default data retention. The optional -PurgeData switch destroys endpoint data and requires a separate decision.

~~~powershell
.\scripts\install-agent.ps1 -Action Uninstall
~~~

Removing the service registration does not revoke the server-side agent credential and does not erase local identity, queue, bookmark or log files. Revoke the endpoint from the SentinelWatch server when it should no longer report. Preserve `data_dir` unless you have separately decided to dispose of its contents; it contains the endpoint identity and may contain queued telemetry.

## Security and deployment limits

- The configured service account defaults to LocalSystem, which has broad privileges. LocalService and NetworkService are accepted options, but their access requirements have not been validated across Windows versions.
- The project uses bearer-token authentication over TLS plus optional Ed25519 signed-configuration enforcement. End-to-end mTLS certificate issuance, rotation, revocation and proxy deployment are not operational. It does not provide a signed standalone installer, Windows package deployment, or enforced certificate pinning (`tls.pin_sha256` is not enforced by the HTTP client).
- Do not expose the backend over plain HTTP outside an isolated development setup. The current application does not enforce HTTPS at every server entry point.
- The offline telemetry spool is encrypted at rest with AES-GCM. Its random key is protected with machine-scope Windows DPAPI (`.spool.key` in the queue directory); the service-account ACL restricts access. Existing plaintext spool records are migrated to encrypted form on startup. If the key file is lost, the affected spool records cannot be decrypted and are quarantined; the endpoint identity is separate and is not lost. Local log files are not encrypted; protect the host and log directory with filesystem ACLs.
- Persistent endpoint credentials are protected with machine-scope Windows DPAPI so a LocalSystem, LocalService or NetworkService service-account migration keeps the identity readable. Backward compatibility for user-scope DPAPI identities from earlier releases is retained. After confirmed enrollment the one-time `agent.enrollment_token` is scrubbed from `config/agent.yaml`; do not reuse it. If identity files are lost, issue a new enrollment token and configure it explicitly on the endpoint.
- The queue, identity and config directories must be restricted to the service account, SYSTEM and Administrators. The installer applies restrictive ACLs; verify them after manual changes.
- Windows 10/11, service startup/recovery, and install/remove flows require validation on supported Windows test machines before production use. Windows Server support is not tested.
- The agent is distributed as Python source installed into a private runtime under Program Files; there is no signed MSI, EXE or MSIX. Code signing and enterprise application-control approval are external prerequisites. No executable or installer signature is claimed.
- Endpoint telemetry coverage is partial: process, service, startup and selected event-log channels are implemented; Sysmon, PowerShell, Defender and TaskScheduler coverage depends on installed channels and policy. Dedicated network-connection, DNS, Defender-posture, firewall, BitLocker and Windows Update collectors are not implemented; no EDR-style packet capture or historical network visibility exists.

This guide documents the checked-in implementation, not a security or compliance certification.

### Endpoint state and deployment changes

Use a reviewed release from a short, administrator-controlled directory and system-wide x64 Python 3.12. Preflight creates a candidate runtime. It does not enroll an endpoint. Install prompts for a one-time organization token. Verify the organization and HTTPS certificate before entering it. Loopback HTTP is for testing on the same machine only.

```powershell
$installer = '.\scripts\install-agent.ps1'
& $installer -Action Preflight
# Only on an approved fresh endpoint
& $installer -Action Install -BackendUrl 'https://api.sentinelwatch.us.ci' -StartType delayed_auto
& $installer -Action Status
Get-Service -Name SentinelWatchAgent
```

A service can be running before enrollment succeeds. Verify a new authenticated heartbeat and both complete inventories. A VM needs a reachable HTTPS endpoint with a trusted certificate. Its loopback address points to the VM itself.

**Existing installation on the same backend.** Back up the protected state with restricted access, including the DPAPI context. Upgrade and Repair preserve the existing configuration. For a legacy identity without a deployment binding, independently confirm the original backend, tenant and endpoint registration first. Only then set `backend.confirmed_legacy_url` in the protected configuration to the exact original `backend.url` for the default `/agent/v1` path. Preserve all other configuration. Remove this one-time setting after successful binding. A URL alone cannot identify a replaced database. If the database was replaced, use the fresh-state procedure instead.

**Different deployment, rebuilt database or cloned machine.** Do not authorize legacy binding. Never clone enrolled state. Use a generalized Windows image and confirm unique MachineGuid values privately. Revoke obsolete credentials at the original controller where possible. Obtain explicit administrator approval for the service outage, archive, and fresh enrollment. Run from an elevated console after verifying the installation paths and preserving a protected backup. The following commands are for the standard managed layout only. Uninstall keeps data by default. Never supply the purge switch here.

```powershell
$ErrorActionPreference = 'Stop'
$installer = '.\scripts\install-agent.ps1'
& $installer -Action Status
if ((Read-Host 'Type ARCHIVE to remove the service and retain its state') -cne 'ARCHIVE') { throw 'Cancelled' }
& $installer -Action Uninstall
if (Get-Service SentinelWatchAgent -ErrorAction SilentlyContinue) { throw 'Wait for SCM removal' }
$root = 'C:\ProgramData\SentinelWatch\Agent'
if ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected state path' }
$archive = 'Agent-archive-' + [guid]::NewGuid().ToString('N')
Rename-Item -LiteralPath $root -NewName $archive
# Stop here and verify the archive remains restricted to its authorized administrators and SYSTEM.
```

Verify no foreground agent is running and use the fresh installation commands with the approved new URL. Never import the archived identity, queue or bookmarks into the new deployment. Investigate ACL failures before continuing. For rollback preserve new state separately and restore the complete previous directory only with its original installation, authorized backend and Windows account. Credential revocation may require a fresh enrollment instead.

**Diagnostics.** The heartbeat system block includes reported active adapters, limited addresses, security status and incomplete inventories. The update service indicates service state only. BitLocker reports system-volume protection only. Missing measurements have availability flags. The host block separates previous successful transmission and heartbeat times. Backend-observed source IP can be a proxy address. No endpoint identity depends on that address.

**Delivery.** Process and service snapshots require the storage migration and compatible backend before upgrading agents. Partial snapshots do not replace a verified snapshot. Zero-row collections do not clear inventory. A bad event acknowledgement holds the cursor for retry. Investigate repeated rejections before the Windows channel rotates. The disk spool defaults to 256 MiB. The default `batching.inventory_max_age_hours` of 72 applies to spooled bulk process and service batches by spool creation time. Event-log and termination batches are exempt from that expiry but still compete for finite capacity. These limits are independent of server retention.
