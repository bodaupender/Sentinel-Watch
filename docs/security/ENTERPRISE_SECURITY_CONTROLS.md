# SentinelWatch Enterprise Security Controls

**Date:** 2026-12-23  
**Scope:** Backend (`backend/`), Windows agent (`agent/`), dashboard (`frontend/`), CI (`.github/workflows/`)  
**Status:** Implemented and verified locally where tests exist; deployment-dependent controls are marked partial. On 2026-12-23 the evidence migration and runtime paths were also checked locally on a disposable PostgreSQL server and with a live Windows source-install agent against a disposable backend. Hosted CI, Windows Service Control Manager, Event Log under the service account, and end-to-end mTLS remain unverified.

This document describes the controls implemented in the local repository. It does not claim a compliance certification or complete enterprise readiness. Each limitation is listed explicitly. Test evidence is in `backend/tests/` and `agent/tests/`.

---

## 1. Security Architecture Overview

SentinelWatch has three trust zones:

1. **Windows endpoint agent** — collects process, service, startup and event-log telemetry; holds agent credentials and an optional Ed25519 config-signing public key; never holds backend private keys.
2. **FastAPI backend** — authenticates dashboard users (JWT access token plus rotating refresh token in an HttpOnly cookie) and endpoint agents (agent access/refresh tokens bound to `credential_version`); enforces organization scoping on every query; signs delivered agent configuration with Ed25519 when configured.
3. **SOC dashboard** — React/TypeScript SPA; keeps tokens in memory only; calls the backend API over HTTPS; never contains signing keys, TLS private keys or backend secrets.

Enforced trust boundaries:

| Boundary | Enforcement | Location |
|---|---|---|
| Browser/user → backend | JWT type/issuer/exp/jti validation, Argon2 password check, MFA, role dependencies, organization membership | `backend/src/sentinelwatch_backend/auth/`, `api/deps.py`, `api/v1/auth.py` |
| Agent → backend | Agent JWT type, `credential_version` match, deleted/revoked agent rejection, optional client-certificate fingerprint binding | `api/v1/agent_communication.py`, `security/mtls.py` |
| Telemetry ingestion | Strict Pydantic/record validation, batch and field limits, body-size cap, rate limits, duplicate suppression | `telemetry_validation.py`, `security/body_limit.py`, `security/rate_limit.py` |
| Backend → agent configuration | Ed25519 signature over canonical `{v, c}` and rollback rejection when a public key is configured | `security/config_signing.py`, `agent/src/sentinelwatch_agent/config_integrity.py`, `main.py` |
| Secret handling | Structured log redaction, audit detail sanitization, secret scanner | `backend/.../security/redaction.py`, `agent/.../redaction.py`, `scripts/check_secrets.py` |
| Evidence | SHA-256 content digest written at ingestion, verified on read/export, failure audited | `security/evidence_integrity.py`, `api/v1/alert_lifecycle.py`, `api/v1/reports.py` |

---

## 2. Implemented Controls (by capability)

### 2.1 P0.1 Authentication and Authorization

**Existing and preserved**

- Typed JWT (`type` claim), issuer, `exp`, `iat`, `jti`; access tokens rejected for refresh and refresh tokens rejected as bearer credentials.
- Argon2 password hashing through `argon2-cffi`.
- Refresh-token rotation with revocation list; logout and password change revoke refresh tokens; `password_changed_at` invalidates older access tokens.
- Role and tenant dependencies (`get_current_admin`, `get_current_organization`, `get_current_organization_admin`); non-admin access to admin endpoints rejected; self-registration cannot pick an admin role.
- Tokens stay in memory in the dashboard; refresh token is delivered only as `HttpOnly`, `SameSite=strict` cookie.
- No self-service password-recovery endpoint exists in this codebase. Account recovery is performed by an administrator. If a recovery flow is added later, it must follow the same token/audit rules.

**Fixed in this change**

- **Lockout ordering defect:** login previously reset `failed_login_attempts` after a correct password but before MFA verification. Invalid or missing MFA codes did not count toward lockout. Now failed attempts are reset only after every factor succeeds; invalid MFA codes increment the counter and lock the account for 15 minutes at 5 failures. An expired lockout starts a fresh attempt count.
- `last_login_ip` now uses the request client IP instead of the hard-coded `127.0.0.1` (behind a reverse proxy, configure trusted forwarded headers at the proxy/Uvicorn layer).
- Authentication audit events are emitted for success, failure (unknown user, inactive, locked, bad password, bad MFA), account lockout, logout, password change, MFA enable/disable.
- Admin user create/update/delete and organization role changes write database `AuditLog` rows with actor, tenant, resource and redacted details.
- Authorization denials (disabled account, missing organization membership, analyst/admin role denial in `api/deps.py`) write hash-chained file audit entries `authorization.denied` with actor, organization id and reason.

**Tests**

- `backend/tests/test_auth_security.py` (existing suite: valid/invalid login, expired/manipulated/revoked tokens, role escalation, tenant header override, refresh rotation, logout, password change).
- `backend/tests/test_security_integration.py::test_mfa_failures_count_toward_lockout_and_are_audited`
- `backend/tests/test_security_integration.py::test_successful_mfa_login_resets_attempts_and_records_audit`
- `backend/tests/test_security_integration.py::test_admin_user_role_change_is_audited_in_database`, `test_authorization_denial_is_audited`

**Limitations**

- MFA is available but not enforced by default for administrator accounts. Deployments should enable it for admins; a "require MFA for admins" policy flag is not implemented.
- Lockout is per-account and in-process; distributed brute-force or password-spray detection is limited to per-account counters. The rate limiter is process-local.
- No email/password-reset flow exists, so recovery-abuse tests apply only to the implemented change-password path.

### 2.2 P0.2 Tenant Isolation and IDOR Protection

**Preserved and verified**

- Organization scope is derived from authenticated membership, never from a client-supplied tenant header override.
- Agents, alerts, evidence, rules, reports, audit logs and exports are filtered by organization in backend queries. Cross-tenant matrix tests are in `test_wp06_cross_tenant_matrix.py`, `test_phase8_tenant_isolation.py`, `test_sw215_reports_async.py`.
- Bulk alert operations enforce the organization agent scope before modifying rows.

**Fixed in this change**

- `GET /api/v1/reports/investigation/{alert_id}` no longer returns `AuditLog` notes from another organization for a shared alert identifier (query now includes `AuditLog.organization_id == organization.id`).

**Tests**

- Existing: `test_wp06_cross_tenant_matrix.py`, `test_phase8_tenant_isolation.py`, `test_sw215_reports_async.py`.
- Added: `test_security_integration.py::test_evidence_access_verifies_hash_flags_tampering_and_audits` (foreign-tenant evidence returns 404 and creates no audit row), `test_investigation_export_verifies_evidence_and_scopes_audit_notes`.

**Limitations**

- Isolation is enforced in application queries. PostgreSQL row-level security (RLS) is not implemented. SQLite is the default and fully tested database; a disposable PostgreSQL run verified the migration and application evidence/tenant paths on 2026-12-23, but production PostgreSQL is unverified. Multi-worker deployments must also enforce tenant identity at the shared reverse proxy/rate limiter layer.
- Background retention jobs are global maintenance jobs and do not return tenant data to callers; tenant-scoped background processing other than the new liveness check does not exist.

### 2.3 P0.3 Agent Identity and Token Security

**Preserved and verified**

- Enrollment tokens are generated with `secrets`, stored only as SHA-256 hashes, shown once, single-use by default (`max_uses`), expire after 7 days by default (maximum 30), and can be revoked/deleted.
- Agent registration is limited to a valid, non-expired, unused token; re-enrollment requires the agent ID, hostname consistency and a valid token; machine GUID cannot be enrolled into another organization.
- Access tokens are short-lived and bound to `credential_version`; renewal increments the credential version; refresh tokens are stored hashed with a bounded grace window; deleting an agent bumps the credential version and rejects outstanding tokens.
- Agent private keys persist through the agent identity manager; the local file store sets restrictive permissions where supported.

**Fixed in this change**

- Enrollment, re-enrollment, failed enrollment attempts and agent revocation (delete) now write audit records (`agent.enrolled`, `agent.re_enrolled`, `agent.tamper_detected`, `agent.heartbeat_missed`, `agent.revoked`, plus file audit entries). Token values are never logged.

**Tests**

- Existing agent identity/enrollment tests in the backend suite and `agent/tests/test_identity.py`.
- Added: audit paths exercised by the full backend suite; enrollment rejection still covered by existing tests.

**Limitations**

- The Windows credential store path depends on optional `wincertstore` availability; file-based fallback is used when it is unavailable. This could not be verified on a Windows service installation in this environment.
- Enrollment tokens are bearer secrets; anyone who obtains an unused token before the agent can enroll. Use short expiry and single use.

### 2.4 P0.4 Secure Telemetry Validation and Resource Limits

**Existing and preserved**

- Strict telemetry type allowlist and record validation; batch record cap; field length limits; compressed batch rejection; duplicate detection via dedup keys; invalid timestamps dropped/rejected; malformed JSON rejected by FastAPI; internal errors return a generic JSON body with a request ID (no stack trace); per-route rate limits.

**Added**

- `BodySizeLimitMiddleware` enforces `server.max_body_size` (default 10 MiB) before route parsing. It rejects invalid or oversized `Content-Length` and counts streamed bytes for chunked requests, returning HTTP 413 JSON. Registered innermost in `create_app`, so 413 responses still receive correlation IDs, security headers and CORS headers.
- Tests: `test_security_controls.py::test_body_limit_middleware_rejects_declared_and_chunked_oversized_bodies`, `test_app_enforces_configured_max_body_size_before_routing`.

**Limitations**

- `server.timeout` is a config value but the built-in Uvicorn runner does not currently apply it as a per-request deadline; enforce request timeouts at the reverse proxy/ASGI server.
- Rate and concurrency limits are process-local. Shared limits require a gateway/reverse proxy.
- Telemetry duplicate suppression is bounded by the dedup window and database uniqueness; not a general anti-replay signature scheme.

### 2.5 P0.5 Secrets Protection and Log Redaction

**Added**

- Backend `security/redaction.py`: masks sensitive keys (`authorization`, `cookie`, `password`, `token`, `secret`, `api_key`, `jwt_secret`, `enrollment_token`, `private_key`, etc.) and text shapes (`Bearer`/`Basic` credentials, three-part JWTs, `password=...` pairs, credentials in URLs).
- Backend logging: structlog processor runs after tracebacks are materialized; stdlib `RedactionFilter` masks console/file/audit records; `audit_log()` sanitizes `details`.
- Agent `redaction.py`, structlog processor and stdlib `RedactionFilter` in `agent/src/sentinelwatch_agent/logging.py`.
- Secret scanner `scripts/check_secrets.py`: scans git-tracked and untracked non-ignored text files for high-confidence patterns (private key blocks, AWS/GitHub/Slack/Google keys, literal bearer JWTs, hardcoded secret assignments), prints only file/line/rule and never the value, allows documented synthetic fixture strings only. Returns exit 1 on findings.

**Tests**

- `backend/tests/test_security_controls.py::test_redact_text_masks_bearer_jwt_and_password_pairs`, `test_redact_event_and_details_mask_sensitive_keys_recursively`, `test_audit_log_redacts_details_and_hash_chain_detects_tampering`.
- `agent/tests/test_security_hardening.py::test_agent_redaction_masks_tokens_and_nested_keys`, `test_agent_stdlib_filter_masks_message`.

**Limitations**

- Redaction is pattern/key based; an unusual custom secret format that does not use a sensitive key name may not be masked. Do not log raw request bodies.
- The scanner uses regexes, not entropy scoring; it is a guardrail, not a complete secret-detection product.
- Dashboard bundle was not found to contain secrets; frontend stores tokens in memory only. CI does not run a dedicated frontend secret scan beyond the repository scanner.

### 2.6 P1.1 Signed Configuration and Request Replay Protection

**Added**

- Backend `config_signing` config (`ed25519_private_key`, `ed25519_private_key_file`, `key_id`). When configured, `config_signature` is `ed25519:<key_id>:<base64url>` over canonical JSON `{"v": version, "c": config}`. Without a key, the legacy HMAC-SHA256 hex signature is kept for backward compatibility. Private key loading fails closed if malformed.
- Agents can configure `config_integrity.signing_public_key` (base64url, hex or PEM), optional `key_id`, and `require_signature` (default false). When a public key is set, `_apply_server_config` verifies the signature over the offered payload before applying any field; missing, malformed, wrong-key-id, untrusted-key or content-changed signatures are rejected and logged. When `require_signature` is true, configuration validation fails unless a public key is present and unsigned server configuration is always rejected (fail closed).
- Rollback protection: any offered configuration version lower than the current version is rejected, with or without a signing key configured.
- Both registration/re-enrollment and config-poll responses pass `config_signature` to the verification path.
- Replay controls already present and retained: single-use/max-use enrollment tokens, JWT expiration/`jti`, refresh rotation with bounded grace, agent `credential_version` binding, telemetry sequence/dedup, idempotent config poll by version.

**Tests**

- Backend: `test_security_controls.py::test_ed25519_config_signature_verifies_and_rejects_changes`, `test_sign_config_for_agent_uses_configured_ed25519_key`; existing `test_config_signing.py`.
- Agent: `test_security_hardening.py::test_agent_verifies_ed25519_config_signatures_and_rejects_attacks`, `test_apply_server_config_requires_valid_signature_and_rejects_rollback`, `test_apply_server_config_without_public_key_keeps_legacy_behaviour`, `test_require_signature_fails_closed_when_key_missing_or_unsigned`.

**Limitations**

- If `config_integrity.signing_public_key` is empty and `require_signature` is false, the agent cannot verify signatures and relies on TLS; it logs a warning once. Production deployments should configure the Ed25519 public key and set `require_signature: true`.
- Signing key rotation requires updating the public key (`key_id`) in agent configuration; multiple simultaneous trusted public keys are not supported.
- Configuration poll is a read-only pull indexed by version; it has no per-request nonce because it does not mutate server state. Enrollment and token refresh carry their own single-use/rotation controls.
- HMAC fallback uses the backend JWT secret; this is symmetric and not suitable for strict separation of signing and verification keys. Use Ed25519 for production.

### 2.7 P1.2 Comprehensive Security Audit Logging

**Existing and extended**

- Database `AuditLog` rows (tenant-scoped, immutable by API) now cover:
  - authentication: successful login, failed login, lockout, logout, password change, MFA enable/disable (file audit; login events also include IP/user-agent and no secrets);
  - user administration: user created/updated/deleted, organization member added, role changed, member removed;
  - agents: enrolled, re-enrolled, config changed, revoked, tamper detected, heartbeat missed;
  - enrollment tokens: created, updated, revoked, deleted;
  - detection rules: created, updated, promoted, demoted, deleted;
  - authorization: denied role, membership and disabled-account checks (`authorization.denied` in the hash-chained file audit log, with actor, organization id and reason);
  - evidence access and report exports (investigation export, alerts CSV, audit CSV), including integrity status.
- File audit logger (`sentinelwatch.audit`) is redacted and now hash-chained: each JSONL entry has `prev_hash` and `entry_hash` (SHA-256 over canonical entry excluding `entry_hash`). Chain state resumes from the last valid entry after restart. `verify_audit_log_file(path)` detects modified, reordered, missing or malformed lines.
- Audit failures in `audit_log()` do not raise into security actions; a write failure is reported on stderr. Database audit writes commit with the action they describe (or fail the action if the transaction fails).

**Tests**

- `test_security_controls.py::test_audit_log_redacts_details_and_hash_chain_detects_tampering`
- `test_security_integration.py::test_mfa_failures_count_toward_lockout_and_are_audited`, `test_admin_user_role_change_is_audited_in_database`, `test_authorization_denial_is_audited`, `test_evidence_access_verifies_hash_flags_tampering_and_audits`, `test_investigation_export_verifies_evidence_and_scopes_audit_notes`.
- Rule/config/enrollment audit paths are exercised by their existing endpoint suites in the full backend run.

**Limitations**

- The file hash chain is tamper-evident, not tamper-proof: an attacker with write access to the file could recompute a new chain. Anchor the latest hash in an external append-only/WORM system for strong guarantees.
- Database `AuditLog` rows are append-only through the API but do not carry a hash chain. Restrict direct database access and use database backups/auditing.
- Retention is controlled by the existing retention scheduler (`retention.audit_logs_days`); the file audit log rotates by size and is not automatically pruned by the DB scheduler.
- Audit read endpoints are available to analysts/viewers per the existing role model; review roles before production use.

### 2.8 P1.3 Dependency and Vulnerability Scanning

**Added to CI**

- `.github/workflows/ci.yml` new `security-scan` job:
  - `ruff check backend/src backend/tests --select F,E9,B --ignore B008`
  - `ruff check agent/src agent/tests --select F,E9,B`
  - `bandit -r backend/src -q -ll` and `bandit -r agent/src -q -ll` (fails on medium/high)
  - `python scripts/check_secrets.py --root .`
  - `python -m pip_audit` after installing backend + agent with dev dependencies
- Existing `frontend` CI job already runs `npm audit --audit-level=high`, tests, typecheck, lint and build.
- `.github/workflows/release.yml` now also runs Windows agent tests, frontend audit, tests, typecheck and lint before packaging (previously backend tests + frontend build only).

**Local results (2026-12-23)**

- Ruff `F,E9,B` (backend with `B008` ignored; agent without ignore): 0 findings.
- Bandit backend: 9 Low, 0 Medium, 0 High (same Low baseline; no `# nosec`). Agent: 17 Low, 0 Medium, 0 High.
- Secret scan: 0 findings.
- `npm audit --audit-level=high`: 0 vulnerabilities.
- `pip-audit`: see final report for executed result.

**Limitations**

- GitHub Actions are referenced by major version tags, not commit SHAs. Pin to SHAs if your supply-chain policy requires it.
- CodeQL / container scanning are not configured because the repository has no container image build and GitHub CodeQL requires repository-level enablement.
- Hosted CI was not executed locally; workflow syntax was reviewed but not run on GitHub.

### 2.9 P1.4 Windows Agent Tamper Detection

**Added**

- Agent `integrity.py`: records a local baseline (`integrity_baseline.json`, mode `0600` where supported) with SHA-256 of the executable (frozen build) or of all agent package `.py` files (source install), and of the loaded `--config` YAML file (or default `agent.yaml` if no file was loaded). Every collect compares current hashes with the baseline and returns `binary_modified` / `config_modified` plus hashes. The first run records the baseline and reports `baseline_present: false` without raising a false tamper alert.
- Heartbeat payload includes `health.integrity`.
- Backend `security/agent_integrity.py`:
  - `evaluate_integrity_report(previous_health, health)` flags `binary_modified`, `config_modified`, and executable-hash changes between consecutive heartbeats (server-side comparison that a local attacker cannot rewrite).
  - `raise_integrity_alerts` creates deduplicated high-severity alerts `AGT-001` (binary mismatch/hash change) and `AGT-002` (config tamper) with one-hour dedup, sets `agent.health_alerts`, and writes `agent.tamper_detected` audit rows.
  - `check_agent_liveness` alerts `AGT-004` for previously active agents (heartbeat within 7 days) silent longer than the threshold (default 900 s) with one alert per agent per day and an audit row.
  - Lifespan starts `_agent_liveness_loop` every 60 s when `agent_monitoring.liveness_check_enabled` is true (first check after one interval); cancelled cleanly on shutdown.
- Heartbeat route evaluates integrity before overwriting `agent.health_data`; repeated findings inside the dedup window do not duplicate alerts.

**Tests**

- `backend/tests/test_security_controls.py::test_integrity_report_evaluation_flags_binary_config_and_hash_changes`
- `backend/tests/test_security_integration.py::test_heartbeat_tamper_report_creates_alert_and_audit`, `test_heartbeat_hash_change_between_beats_is_detected`, `test_clean_heartbeat_raises_no_integrity_alert`, `test_liveness_check_alerts_once_for_stale_agent`
- `agent/tests/test_security_hardening.py::test_integrity_monitor_records_baseline_and_detects_binary_and_config_changes`, `test_integrity_monitor_handles_missing_config_and_source_digest`, `test_heartbeat_payload_includes_integrity_block`, `test_integrity_monitor_uses_explicitly_loaded_config_file`

**Limitations**

- **Detection, not prevention.** Stopping the service or deleting the agent is reported only indirectly through missed heartbeats; service-stop events are not directly intercepted. No kernel driver, self-protection or persistence hiding is used.
- A local administrator can modify the baseline file or the agent; server-side hash comparison catches binary hash changes on the next successful heartbeat, but an attacker who blocks all traffic prevents delivery until connectivity returns.
- Authorized agent upgrades change the binary hash. Operators must delete `data/integrity_baseline.json` during a planned upgrade (or accept/dismiss the resulting alert).
- Windows Service Control Manager and Event Log behavior could not be exercised on this non-service test run; this control is verified at the agent/backend code and API level only. It has not been verified on a deployed Windows service.

### 2.10 P2.1 Mutual TLS Improvements

**Implemented primitives**

- `agent/transport/mtls.py`: certificate chain verification now uses the client-certificate verifier (`build_client_verifier`) instead of the server verifier, fixing rejection of agent certificates. Added `normalize_fingerprint` and `verify_client_certificate` combining validity window, optional SHA-256 fingerprint pin, and CA chain verification. Docstring corrected: no revocation check is performed here.
- Agent `http_client.py` already loads `ca_file`, `cert_file`, `key_file` into an SSL context with `CERT_REQUIRED` and hostname checking; certificate verification is not disabled by configuration.
- Backend `security/mtls.py`: `normalize_fingerprint`, `fingerprint_from_der`, `get_client_cert_fingerprint` (ASGI TLS extension `client_cert_chain` first, then one explicitly configured proxy header) and `enforce_agent_certificate`. A proxy header is accepted only when the direct network peer matches `tls.trusted_proxy_ips` (IP address or CIDR); a matching header from any other peer is ignored. When `tls.require_client_cert` is true, heartbeat, telemetry, config poll and agent health endpoints require a client certificate fingerprint matching the enrolled `agent.cert_fingerprint`; missing, untrusted, malformed or mismatched values return 401 (fail closed).

**Tests**

- `agent/tests/test_security_hardening.py`: valid client certificate accepted; expired rejected; untrusted CA rejected; fingerprint-pin mismatch rejected; server-only EKU rejected.
- `backend/tests/test_security_controls.py`: fingerprint normalization/source extraction; `enforce_agent_certificate` no-op when disabled, pass on match from a trusted proxy, 401 for missing/mismatch/malformed and for a matching header from an untrusted peer; ASGI TLS extension accepted regardless of proxy list.
- `backend/tests/test_security_integration.py::test_agent_endpoint_requires_matching_client_certificate_when_enabled` (health endpoint over HTTP with `trusted_proxy_ips` configured: 401 missing/wrong, 200 matching).

**Limitations (partial — requires deployment to complete)**

- **End-to-end mTLS is not claimed operational.** Certificate issuance, enrollment of `agent.cert_fingerprint`, rotation and revocation (CRL/OCSP) provisioning procedures are not automated. Registration still returns `client_certificate: null`.
- The backend only sees client-certificate fingerprints when TLS terminates in a component that exposes the ASGI TLS extension or a trusted reverse proxy listed in `tls.trusted_proxy_ips` that sets `tls.client_certificate_header` after verifying the chain and strips client-supplied values. This proxy configuration is a deployment prerequisite and was not verified here.
- Agent `tls.pin_sha256` is parsed but not enforced by the HTTP client; use CA validation and backend fingerprint binding instead.
- Certificate generation in tests requires compliant certificates (AKI/SKI, SAN and clientAuth EKU), as required by `cryptography` verification policies.

### 2.11 P2.2 Expanded Behavioral Threat Detection

**Telemetry used (existing agent collection)**

- Process records: `process_name`, `process_exe`, `process_cmdline` (when `process.collect_cmdline: true`, default), `process_pid`, `parent_pid`, `parent_process_name`, `process_username`, `process_integrity_level`, `signature` (when available).
- Service and startup records for existing SV/ST rules.
- No kernel driver telemetry, no memory scanning, no ETW-based network flow collection; `network_flows` feature flag is not implemented. Rules must not claim data the agent cannot observe.

**New rules** (`backend/src/sentinelwatch_backend/detection_rules/process_detections.py`)

| Rule | Name | Severity / Confidence | MITRE ATT&CK | Detection basis | False-positive notes |
|---|---|---|---|---|---|
| PR-011 | System Process Spawning Script Interpreter or Shell | high / 70 | T1059.001, T1059.003, T1218 | `parent_process_name` in system/service list and `process_name` in shell/script list | Service wrappers or maintenance scripts |
| PR-012 | Credential Dumping Tool or LSASS Access | critical / 90 | T1003, T1003.001, T1003.002, T1003.003 | `process_cmdline` regex for mimikatz/pypykatz/lazagne/secretsdump/procdump-lsass/comsvcs minidump/ntdsutil/reg save SAM-SECURITY-SYSTEM | Authorized security or backup tooling |
| PR-013 | Inhibit System Recovery or Destroy Backups | critical / 85 | T1490 | `process_cmdline` regex for vssadmin/wmic shadowcopy deletion, wbadmin delete, bcdedit recoveryenabled no, cipher /w, backup task deletion | Authorized backup administration |
| PR-014 | Event Log or Firewall Tampering | high / 80 | T1070.001, T1562.001, T1562.004 | `process_cmdline` regex for wevtutil cl/clear-log, auditpol /clear, netsh firewall disable/delete, stopping windefend/mpssvc, disabling Defender registry values | Approved troubleshooting |
| PR-015 | Lateral Movement Tool or Remote Execution | high / 75 | T1021.002, T1047, T1053.005, T1059.001 | `process_cmdline` regex for psexec/paexec, wmic /node:, winrs -r:, schtasks /s, Invoke-Command -ComputerName, Enter-PSSession | IT remote administration |
| PR-016 | Administrative and Domain Reconnaissance | medium / 65 | T1087.002, T1069.002, T1482 | `process_cmdline` regex for whoami /all, domain/enterprise admin group queries, nltest trust/discovery, dsquery, adfind, SAM registry query, gpresult /z | Domain admin audits, onboarding scripts |

All new rules are active `condition` rules with evidence requirements drawn from the existing field contract. The matrix test confirms each rule has positive, benign negative, missing-data and malformed-input cases. `PR-011..PR-016` are included in `ALL_RULES` and exported from `detection_rules`.

**Tests**

- Matrix: `backend/tests/test_detection_rule_matrix.py` (182 passed after adding 6 rules × 4 cases = 24 new cases; contract, severity/risk, evidence, parser suites unchanged and passing).
- Rule definitions map to real telemetry fields; no invented fields were added to the contract.

**Limitations / genuine telemetry gaps**

- New rules rely on process command line and parent-process name. If an operator sets `process.collect_cmdline: false`, the command-line rules (PR-012..PR-016) cannot match and will stay silent; this is documented, not silently substituted.
- Fileless/PowerShell script-block content, LSASS handle access (without command-line evidence), unsigned driver loads, Windows event ID–specific rules, network beaconing/destination reputation and memory-based ransomware encryption are not covered. Adding them needs new collectors/rules (event-log rules using `eventlog_event_id`/message or network flow telemetry) and is outside this change.
- Suspicious service modifications and persistence are covered by existing SV/ST rules at the configuration/inventory level, not by real-time registry/SCM event interception.
- Rules are deterministic command-line/list conditions; confidence and false-positive estimates are documented heuristics, not measured field statistics.

### 2.12 P2.3 Tamper-Evident Evidence Storage

**Added**

- `Evidence.sha256` nullable `String(64)` column plus additive migration `backend/alembic/versions/20261223_1200_f6a7b8c9d012_evidence_sha256.py` (`down_revision = "e5f6b7c8d901"`). Existing rows remain NULL and are reported as legacy/unverified; no destructive migration.
- `security/evidence_integrity.py`: canonical JSON (`sort_keys`, compact separators, UTF-8, `default=str`) SHA-256 `compute_evidence_hash` and `verify_evidence_integrity` returning `(True, "verified")`, `(False, "mismatch")`, `(None, "legacy_unverified")`, or `(False, "invalid_stored_hash")`.
- Evidence created during telemetry ingestion stores the digest.
- `GET /api/v1/alerts/{alert_id}/evidence` recomputes the digest, returns `sha256`, `integrity_verified` and `integrity_status` in the existing response schema (additive fields with defaults), logs a warning on mismatch, writes an `evidence.accessed` AuditLog row with `FAILURE` on mismatch / `SUCCESS` otherwise, and keeps tenant scoping.
- `GET /api/v1/reports/investigation/{alert_id}` verifies evidence, logs mismatch, writes `report.investigation.export` audit with integrity status and result. Existing JSON response shape is preserved by carrying integrity details in response headers `X-Evidence-Integrity`, `X-Evidence-Integrity-Verified` and `X-Evidence-SHA256`.
- CSV exports (`report.alerts.export`, `report.audit.export`) write audit rows.
- Dashboard: `AlertInvestigationPage` now displays the evidence integrity status (verified, legacy unverified, or a red integrity-failure warning) using `frontend/src/lib/alerts.ts::getEvidenceIntegrityNotice`; the alert evidence type includes the additive `sha256`, `integrity_verified` and `integrity_status` fields.

**Tests**

- `backend/tests/test_security_controls.py::test_evidence_hash_detects_modification_and_marks_legacy_rows`
- `backend/tests/test_security_integration.py::test_evidence_access_verifies_hash_flags_tampering_and_audits`, `test_investigation_export_verifies_evidence_and_scopes_audit_notes`
- `backend/tests/test_database_reliability.py` verifies the migration chain still applies (full backend run).
- `frontend/src/lib/alerts.test.ts` (`getEvidenceIntegrityNotice`) and `frontend/src/pages/__tests__/soc-workflows.test.tsx` (mismatch warning shown in the Evidence tab).
- Local PostgreSQL runtime check (2026-12-23, disposable server from `pgserver 0.1.4`): upgraded `e5f6b7c8d901 -> f6a7b8c9d012`, confirmed `varchar(64) NULL`, kept a pre-upgrade evidence row as NULL, returned `verified` / `mismatch` / `legacy_unverified`, 404 cross-tenant, tenant-scoped export notes, `AGT-001` heartbeat alert, liveness alert, and downgrade `-1` + upgrade `head` (downgrade drops stored digests, as documented).

**Limitations**

- The digest proves stored-content integrity from ingest time; it does not prove authenticity of the original endpoint telemetry (that relies on agent credential/TLS and is only as strong as endpoint trust). Optional evidence signing is not implemented.
- Legacy evidence rows created before this migration have no digest and cannot be retroactively verified; they are flagged `legacy_unverified`.
- Evidence tampering that also rewrites the stored `sha256` column is not detected by this hash alone. Restrict database write access; an external append-only ledger/WORM store would strengthen tamper evidence.
- No legal chain-of-custody certification is claimed.

---

## 3. Configuration Reference

Environment variables use `SW_BACKEND_` / `SW_AGENT_` prefixes with `__` nesting. Examples are tracked in `backend/config/backend.yaml.example`, `config/agent.yaml.example` and `agent/config/agent.yaml.example`.

| Setting | Default | Effect |
|---|---|---|
| `server.max_body_size` | 10485760 | Maximum request body bytes; exceeded → HTTP 413 |
| `tls.require_client_cert` | false | Require matching client certificate fingerprint on agent endpoints |
| `tls.client_certificate_header` | `""` | Trusted reverse-proxy header carrying verified client-cert SHA-256 fingerprint |
| `tls.trusted_proxy_ips` | `[]` | Peer IPs/CIDRs allowed to supply `client_certificate_header`; empty rejects header identity (fail closed) |
| `config_signing.ed25519_private_key` / `_file` | `""` | Backend Ed25519 config-signing private key (fail closed if malformed) |
| `config_signing.key_id` | `default` | Key identifier embedded in `ed25519:<key_id>:...` signature |
| `agent_monitoring.liveness_check_enabled` | true | Start missed-heartbeat background check |
| `agent_monitoring.liveness_check_interval_seconds` | 60 | Check cadence (10–3600) |
| `agent_monitoring.offline_alert_after_seconds` | 900 | Silence threshold for `AGT-004` (180–86400) |
| `audit.enabled` / `audit.file` | existing | JSONL audit file with `prev_hash`/`entry_hash` chain |
| agent `config_integrity.signing_public_key` | `""` | Ed25519 public key used to verify server config; empty keeps legacy TLS-only behavior with a warning unless `require_signature` is true |
| agent `config_integrity.key_id` | `""` | Optional required key id |
| agent `config_integrity.require_signature` | false | Fail closed: require `signing_public_key` at config load and reject unsigned server config |
| agent `tls.cert_file`, `key_file`, `ca_file` | `""` | Client certificate and CA files loaded into the TLS context |

Ed25519 key example (operator runs locally; keep private key out of git):

```python
from sentinelwatch_backend.security.config_signing import derive_ed25519_public_key_b64, sign_config_ed25519
```

Generate a raw Ed25519 key pair with `cryptography` (`Ed25519PrivateKey.generate()`), store the base64url private key in `SW_BACKEND_CONFIG_SIGNING__ED25519_PRIVATE_KEY` (or a file outside the repo), and set the matching base64url public key in agent `config_integrity.signing_public_key` and `key_id`.

---

## 4. Deployment Requirements and Prerequisites

1. **TLS termination:** serve the backend over HTTPS; never set server certificate verification off. For mTLS, terminate TLS at a proxy/server that verifies the client chain against the organization CA, exposes the verified leaf certificate SHA-256 via the ASGI TLS extension, or sets `tls.client_certificate_header` (stripping client copies) from a peer listed in `tls.trusted_proxy_ips`, to match `Agent.cert_fingerprint` values enrolled out of band.
2. **Signed configuration:** generate an Ed25519 key pair; configure backend private key/key id; distribute only the public key to agents and set `config_integrity.require_signature: true` in production; rotate by updating key id/public key on agents and backend.
3. **Audit integrity:** place the audit file on append-only/central logging storage; periodically call `verify_audit_log_file` on the collected file and store the last hash externally.
4. **Database:** apply Alembic migration `f6a7b8c9d012` (adds nullable `evidence.sha256`). Back up the SQLite/PostgreSQL database first. The full chain and `f6a7b8c9d012` upgrade/downgrade were verified locally on a disposable PostgreSQL server on 2026-12-23; this does not replace a backup and staging run on your PostgreSQL version and configuration.
5. **Agent upgrade procedure:** for planned upgrades, delete `data/integrity_baseline.json` after replacing the binary/config so the new state becomes the baseline; otherwise an `AGT-001`/`AGT-002` alert is expected.
6. **Reverse proxy:** enforce request timeouts, connection/concurrency limits and shared rate limits; the backend middleware limits are per process.

---

## 5. Framework Mapping (implementation-to-requirement)

| Reference | Requirement | Implementation evidence |
|---|---|---|
| OWASP API Security Top 10 (2023) API1 BOLA | Object-level authorization | Organization-scoped queries, cross-tenant matrix/evidence tests |
| API2 Broken Authentication | Strong auth, token validation, lockout | Typed JWTs, Argon2, MFA, lockout fix, audit tests (`test_auth_security.py`, `test_security_integration.py`) |
| API3 Broken Object Property Level Authorization | Safe responses, no secrets | Redaction, response schemas, no refresh token in body |
| API4 Unrestricted Resource Consumption | Body/batch/rate limits | `BodySizeLimitMiddleware` tests, telemetry batch limits, rate limiter |
| API5 BFLA | Admin/role enforcement | `deps.py` role dependencies, role-change tests and audit |
| API6 Unrestricted Access to Sensitive Business Flows | Export/evidence control | Tenant-scoped exports, audit rows, evidence integrity headers |
| API8 Security Misconfiguration | Secure defaults, headers | Existing security headers, production debug guard, config validation |
| API10 Unsafe Consumption of APIs | Agent delivery trust | Ed25519 config signing + agent verification tests, rollback rejection |
| OWASP ASVS 4.0.3 V2/V3/V4/V6/V7/V8/V9/V11/V14 | Auth, sessions, access control, crypto, logging, data protection, config | Controls above; gaps listed per section (RLS, mTLS operations, revocation) |
| NIST SP 800-207 Zero Trust | Verify explicitly, least privilege, assume breach | Typed/credited agent identity, tenant scoping, signed config, tamper detection, audit/evidence integrity; continuous verification partial (no device posture engine) |
| MITRE ATT&CK | Detection mapping | PR-011 through PR-016 mapped techniques; existing rules unchanged |
| CISA Secure by Design | Secure defaults, logging, minimizing attack surface | Fail-closed body/cert/config checks, redaction, no `# nosec`, dependency scans in CI |

---

## 6. Security Testing Commands

Run from the repository root (use a fresh pytest temp folder on this Windows host if the default pytest temp folder has permission problems):

```bash
# Backend
backend/.venv/Scripts/python -m pytest backend/tests -q -p no:cacheprovider
# Agent
agent/.venv/Scripts/python -m pytest agent/tests -q -p no:cacheprovider
# Frontend
npm --prefix frontend run test:run
npm --prefix frontend run typecheck
npm --prefix frontend run lint
npm --prefix frontend run build
npm --prefix frontend audit --audit-level=high
# Scanners
backend/.venv/Scripts/python -m ruff check backend/src backend/tests --select F,E9,B --ignore B008
agent/.venv/Scripts/python -m ruff check agent/src agent/tests --select F,E9,B
backend/.venv/Scripts/python -m bandit -r backend/src -q -ll
agent/.venv/Scripts/python -m bandit -r agent/src -q -ll
python scripts/check_secrets.py --root .
```

Final executed results are recorded in `deliverables/ENTERPRISE_SECURITY_IMPLEMENTATION_REPORT_2026-12-23.md` and `deliverables/FINAL_INTEGRATION_VERIFICATION_REPORT_2026-12-23.md`.

---

## 7. Known Limitations Summary

- mTLS end-to-end operation requires deployment infrastructure and certificate lifecycle procedures; local code provides primitives and binding checks only.
- The evidence migration and application checks ran on a disposable local PostgreSQL server, and the agent ran live from source against a disposable backend. PostgreSQL deployment/HA behavior, Windows Service Control Manager lifecycle, Event Log access under the configured service account, and hosted GitHub Actions CI were not executed.
- MFA enforcement for admins is optional, not mandatory.
- No self-service password recovery flow exists.
- Database audit rows are not hash-chained; file audit chain is local tamper-evident only.
- Rate limiting/lockout counters are per process; shared enforcement needs a gateway.
- Behavioral detection gaps: event-log-specific rules (e.g., 7045), PowerShell script-block/memory-based detections, network beaconing; command-line rules require `collect_cmdline: true`.
- Evidence hash proves integrity of stored records, not original endpoint authenticity; no evidence signing or WORM ledger.
- No compliance certification (ASVS, SOC 2, ISO 27001, etc.) is claimed; an independent assessment is required.
