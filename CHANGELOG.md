# Changelog

All notable changes to SentinelWatch are recorded in this file. Dates use ISO
8601 format. This project follows semantic versioning for release tags.

## [1.0.3] - Unreleased (Release Candidate)

Phase 70A stabilization candidate. Not committed, tagged, pushed, or deployed.

### Fixed

- Startup snapshots with recoverable Windows registry/task read errors are no longer marked partial, preserving full record count and multipart slots so backend behavioral baseline seeding uses the complete inventory.
- Detection false positives and normalization: Windows service DACL checks, account normalization, argument-space handling, startup path matching, Defender path handling, and `-NoProfile` argument parsing.
- Alert correlation groups related findings from the same telemetry batch into one alert with ordered evidence and occurrence counts.
- Snapshot compaction and notification fan-out no longer execute inside the ingestion transaction; agent row locks are not held across detection.
- Agent delivery accounting distinguishes session vs lifetime counters and failed/retried attempts from validation rejects; encrypted disk queue spooling/acknowledgement covers graceful shutdown and restart recovery.
- Dashboard query state and rolling-window totals accuracy; endpoint management and health-metric display corrections.
- Controlled backend/agent restart, stop marker, supervision watcher and manifest preflight checks preserve endpoint identity, config, credentials and queue.

### Added

- Service collection Windows DACL audit (read-only).
- Release-candidate documentation: `docs/deployment/INSTALLATION_GUIDE.md`, `docs/deployment/RELEASE_NOTES_v1.0.3.md`, submission package index and Phase 70A acceptance evidence summaries.

### Changed

- README status, limitations and documentation links updated for the local Windows/self-hosted release candidate.
- Schema migration head for new installs is `e65000000001` (27 tables); existing deployed Render/Vercel revision is not updated by this candidate.

### Security notes

- No production deployment, tag, push, commit, migration on live acceptance DB, or email delivery was performed for this candidate.
- Readiness memory threshold (`< 90%`) is unchanged; host memory must be managed by the operator.

## [1.0.2] - Unreleased

### Added

- Twelve enterprise security controls: authentication/authorization hardening,
  tenant isolation checks, agent identity and token security, telemetry limits,
  secret redaction, signed configuration, audit logging, security scanning,
  Windows tamper detection, mTLS primitives, expanded behavioral detection and
  evidence integrity.
- Ed25519 agent configuration signing with rollback rejection and opt-in
  fail-closed enforcement through `config_integrity.require_signature`.
- Evidence SHA-256 storage, migration `f6a7b8c9d012`, read/export verification,
  and dashboard integrity warnings for verified, legacy and failed evidence.
- Agent integrity baseline, `AGT-001`/`AGT-002` alerts and daily `AGT-004`
  missed-heartbeat alerts.
- Detection rules PR-011 to PR-016 with a positive/negative/missing/malformed
  test matrix.
- Four-job GitHub Actions CI (backend, frontend, security scans, Windows agent)
  and release-workflow tests for backend, agent and dashboard.
- Final integration verification, deployment security checklist and submission
  checklist deliverables.

### Changed

- Agent configuration is signed with Ed25519 when configured; legacy HMAC is
  retained only as a fallback.
- Authorization denials are written to the hash-chained audit file as
  `authorization.denied`.
- The secret scanner includes tracked files and untracked non-ignored files.
- Local agent integrity monitoring hashes the explicitly loaded `--config` file.

### Fixed

- Proxy client-certificate headers are ignored unless the direct peer is listed
  in `tls.trusted_proxy_ips`.
- MFA failure accounting, account lockout behavior and role-change auditing.
- Tenant-scoped report export notes and cross-tenant evidence access.
- Request body limits (HTTP 413), compressed-batch rejection and telemetry
  validation.
- Config signature placeholders on admin agent-config endpoints.
- Weak-hash Bandit findings and invalid Ruff configuration.
- Dead health monitor, duplicate detection framework, unreachable CLI and
  unused or undefined names.
- Two timing races in agent recovery tests.
- Dashboard `jsdom` development dependency; `npm audit` reports 0 known
  vulnerabilities.

### Security notes

- End-to-end mutual TLS is not operational. Certificate issuance, enrollment,
  rotation, revocation and proxy deployment remain deployment work.
- Linux/Windows service runtime, hosted CI and production PostgreSQL are not
  verified by the local final pass.
- Tamper detection is not prevention. A local administrator can alter the
  baseline or block heartbeat traffic.

## [1.0.1] - 2026-12-15

- Published Windows source release bundle.
- Reliability fixes for SQLite locks, stale telemetry and ingestion pacing.
- Refresh-token grace handling and agent recovery improvements.

## [1.0.0] - 2026-12-12

- Initial public release: Windows agent, FastAPI backend, SOC dashboard,
  detection rules, evidence-linked alerts and local installer.
