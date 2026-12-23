# SentinelWatch Final Deployment Security Checklist

**Date:** 2026-12-23  
**Status:** Configuration review for deployment. This is not a production
deployment certification. Live infrastructure, a real certificate authority and
a production PostgreSQL server were not tested.

Use this checklist with `backend/config/backend.yaml.example`,
`agent/config/agent.yaml.example` and
`docs/security/ENTERPRISE_SECURITY_CONTROLS.md`. Do not put secrets in tracked
files or command arguments.

## 1. Required backend settings

| Setting | Required value or action | Reason |
|---|---|---|
| `server.debug` | `false` | Debug mode exposes schema and detailed errors. |
| `auth.jwt_secret` | At least 32 random characters; load from environment or a secret store | The placeholder is rejected outside debug mode. |
| `database.url` | PostgreSQL DSN for a central deployment, with a least-privilege database account | SQLite is the verified local default; PostgreSQL was verified only on a disposable server. |
| `server.max_body_size` | Keep a bounded value; default 10 MB | The request-body middleware returns 413 above the limit. |
| `cors.allowed_origins` | Exact dashboard origin; keep `allow_all: false` | Prevents arbitrary browser origins. |
| `auth.mfa_enabled` | `true` | Enables TOTP setup and verification. MFA is not forced for every admin by policy. |

## 2. Signed agent configuration

The backend signs delivered configuration with Ed25519 when
`config_signing.ed25519_private_key` or
`config_signing.ed25519_private_key_file` is configured. The private key stays
on the backend. Configure the matching public key on every agent.

```yaml
# Backend
config_signing:
  ed25519_private_key_file: "/secure/path/config-signing-private.pem"
  key_id: "default"
```

```yaml
# Agent
config_integrity:
  signing_public_key: "<base64url, hex or PEM Ed25519 public key>"
  key_id: "default"
  require_signature: true
```

Checks:

- [ ] The backend private key file is readable only by the backend service.
- [ ] The agent has the matching public key and the same `key_id`.
- [ ] `require_signature: true` is set on production agents.
- [ ] The agent starts with the key and rejects an unsigned or invalidly signed
  configuration.
- [ ] A lower configuration version is rejected (rollback protection).
- [ ] Key rotation is planned. The current implementation supports one trusted
  key per agent and does not provide automatic rotation.

Without a key and with `require_signature: false`, the agent uses the legacy
TLS-only path and logs a warning. Do not call that deployment "signed
configuration enforced."

## 3. TLS and optional client certificates

```yaml
tls:
  enabled: true
  cert_file: "/etc/sentinelwatch/certs/server.crt"
  key_file: "/etc/sentinelwatch/certs/server.key"
  ca_file: "/etc/sentinelwatch/certs/ca.crt"
  require_client_cert: false   # enable only after enrollment is provisioned
  client_certificate_header: "" # set only behind a trusted proxy
  trusted_proxy_ips: []         # list the proxy peer IP or CIDR
```

Checks:

- [ ] The backend uses a valid server certificate and the agent trusts its CA.
- [ ] The agent uses `https://` and does not disable certificate verification.
- [ ] `tls.require_client_cert` remains `false` until every agent has a
  certificate fingerprint enrolled in `Agent.cert_fingerprint`.
- [ ] If a reverse proxy supplies a certificate fingerprint header, the proxy
  verifies the client chain, strips client-supplied copies, and its address is
  listed in `tls.trusted_proxy_ips`.
- [ ] The proxy and backend test the ASGI TLS extension or proxy-header path.
- [ ] Certificate issuance, rotation, revocation and CRL/OCSP are still
  deployment work. End-to-end mTLS is not operational in this repository.

Agent TLS settings:

```yaml
tls:
  ca_file: "C:\\ProgramData\\SentinelWatch\\ca.pem"
  pin_sha256: ""
```

`pin_sha256` is parsed but not enforced by the current HTTP client. Do not rely
on it.

## 4. Administrative MFA and recovery

- [ ] Enable TOTP for every owner and administrator account from Settings or
  the MFA API.
- [ ] Protect recovery codes and define an administrator-assisted recovery
  process. There is no self-service password reset.
- [ ] Review roles: owner, admin, analyst and viewer. Grant the smallest role
  needed.
- [ ] Test that a disabled account and a user without organization membership
  cannot access tenant data.
- [ ] Note the limitation: MFA is available but not mandatory by policy.
  Lockout and rate limits are per backend process.

## 5. Telemetry and resource limits

| Control | Default | Deployment action |
|---|---|---|
| Request body limit | 10 MB | Keep bounded; return 413 on excess. |
| Agent queue | 10,000 records / 32 MiB per telemetry type | Size for expected outages; queue is in memory and is lost on restart. |
| Agent batch size | 100 records | Keep within backend limits. |
| Agent event-log batch | 1,000 events per poll | Tune channel polling for host load. |
| Rate limits | Default 1,000/min; auth 10/min; agent 100/min; registration 5/min | Set shared proxy limits for multi-worker deployments. In-process limits do not coordinate across workers. |
| Request timeout | 30 s | Also set proxy and ASGI server timeouts. |

- [ ] Confirm oversized and malformed telemetry is rejected.
- [ ] Confirm the agent uses bounded queues and logs drops.
- [ ] Confirm collection intervals and command-line collection follow the data
  policy. Set `process.collect_cmdline: false` where command lines are not
  permitted.
- [ ] Keep process/service hash collection disabled unless the file I/O cost is
  acceptable.

## 6. Audit logging

- [ ] Set a writable audit file path on a protected local disk.
- [ ] Restrict audit-file write access to the backend service account.
- [ ] Ship audit entries to append-only or central storage. The local file is
  hash-chained but can be rewritten by an attacker with both record and chain
  write access.
- [ ] Verify that login, MFA, role, agent, token, rule, evidence-access and
  authorization-denial events are recorded.
- [ ] Note that database `audit_log` rows are not hash-chained and are separate
  from the audit file.

## 7. Secret management

- [ ] Keep `.env` untracked and readable only by the service account.
- [ ] Load `auth.jwt_secret`, database credentials, config-signing private key
  and any SMTP credentials from a secret store.
- [ ] Never put an enrollment token or JWT in a command argument or log.
- [ ] Rotate the JWT secret and enrollment credentials on suspected exposure.
- [ ] Run the secret scan before each release:
  `python scripts/check_secrets.py --root .`
- [ ] Run `pip-audit` and `npm audit --audit-level=high` again at deployment
  time. Advisory data changes.

## 8. PostgreSQL

- [ ] Back up the database before migration.
- [ ] Use a dedicated database and least-privilege account.
- [ ] Run `python -m alembic upgrade head` and confirm the head is
  `f6a7b8c9d012`.
- [ ] Confirm `evidence.sha256` is nullable `varchar(64)`.
- [ ] Verify a legacy evidence row returns `legacy_unverified`; verify a valid
  digest returns `verified`; verify a changed record returns `mismatch`.
- [ ] Confirm a foreign-tenant evidence request returns 404.
- [ ] Confirm the heartbeat tamper alert and stale-agent liveness alert work.
- [ ] Plan for PostgreSQL RLS if database-level tenant isolation is required.
  Current isolation is application-level.
- [ ] Do not downgrade `f6a7b8c9d012` without a backup: the downgrade drops all
  stored evidence hashes.

## 9. Windows agent service

Install and control commands:

```powershell
cd agent
.\.venv\Scripts\sentinelwatch-agent.exe --config .\config\agent.yaml install
.\.venv\Scripts\sentinelwatch-agent.exe --config .\config\agent.yaml start
Get-Service SentinelWatchAgent
.\.venv\Scripts\sentinelwatch-agent.exe --config .\config\agent.yaml stop
.\.venv\Scripts\sentinelwatch-agent.exe --config .\config\agent.yaml remove
```

- [ ] Restrict the agent data directory and config file to Administrators and
  the service account. The config contains the enrollment token.
- [ ] Choose the service account before first enrollment. DPAPI identity is
  tied to that account.
- [ ] The default service account is `LocalSystem`. It has broad access.
  `LocalService` and `NetworkService` are accepted but were not validated.
- [ ] Test service install, start, stop, restart and recovery actions on a
  non-production Windows VM.
- [ ] Confirm Security-channel Event Log access under the chosen account.
  This was not verified in the local source run.
- [ ] Preserve `data_dir` when removing the service. Removing the service does
  not revoke the server credential or delete local identity and queue files.
- [ ] Revoke an endpoint in the dashboard when it must stop reporting.

## 10. Verification commands

From the repository root, with fresh temporary folders:

```powershell
backend\.venv\Scripts\python.exe -m pytest backend\tests -q -p no:cacheprovider
agent\.venv\Scripts\python.exe -m pytest agent\tests -q -p no:cacheprovider
cd frontend; npm run test:run; npm run typecheck; npm run lint; npm run build; npm audit --audit-level=high
cd ..
backend\.venv\Scripts\python.exe scripts\check_secrets.py --root .
git diff --check
```

Expected verified counts on 2026-12-23: backend 561, agent 228, frontend 187;
0 failures; 0 known dependency vulnerabilities; secret scan 0 findings.

## 11. Do not claim

- Production readiness or a compliance certification.
- Operational end-to-end mTLS.
- Enforced configuration signing unless the key and `require_signature: true`
  are configured and tested.
- Windows service or elevated Event Log validation.
- Hosted CI success for a tree that has not been pushed.
- Production PostgreSQL or HA validation.
