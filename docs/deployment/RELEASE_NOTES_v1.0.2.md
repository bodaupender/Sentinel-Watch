# SentinelWatch v1.0.2 - Draft Release Notes

**Status:** Draft. Not tagged and not published.
**Prepared:** 21 December 2026
**Updated:** 23 December 2026 (final integration verification pass)
**Base release:** v1.0.1 (`5865fee`)
**Commits to include:** `889cc8c`, `9b024d1`, plus the remediation changes in the working tree

> Before tagging, review the changes and run the [deployment checklist](FINAL_DEPLOYMENT_CHECKLIST.md).

## Summary

v1.0.2 fixes the open audit findings from the 21 December 2026 review and adds
the 12 enterprise security controls recorded in
[Enterprise Security Controls](../security/ENTERPRISE_SECURITY_CONTROLS.md). It
closes all High Bandit findings in the Windows agent, repairs both Ruff
configurations, removes dead and duplicate backend code, replaces placeholder
agent-config signatures with real signatures, and updates the documentation to
match the code.

## Final integration verification pass (23 December 2026)

- **Security controls included:** corrected MFA/account lockout accounting and
  broad audit events; tenant-scoped export notes; body-size enforcement (HTTP 413);
  backend/agent secret redaction; Ed25519 signed configuration with agent
  verification, rollback rejection and an opt-in fail-closed `require_signature`
  mode; hash-chained audit file; agent integrity baselines with `AGT-001`,
  `AGT-002` and missed-heartbeat `AGT-004` alerts; mTLS client-verifier fix,
  fingerprint binding, and a `tls.trusted_proxy_ips` allow-list for proxy-carried
  certificate headers; rules PR-011 to PR-016 with matrix tests; evidence SHA-256
  with migration `f6a7b8c9d012`, read/export verification and dashboard warnings;
  and Ruff, Bandit, secret-scan and dependency-audit CI jobs.
- **Defects fixed in this pass:** proxy certificate headers from unlisted peers
  are now ignored (fail closed); mandatory config signing can be enforced with
  `require_signature`; the secret scanner also checks untracked non-ignored files;
  authorization denials write `authorization.denied` audit entries; the alert
  evidence tab shows verified, legacy and failed integrity states; the integrity
  baseline now hashes an explicitly loaded `--config` file; and two timing races
  in the agent recovery tests now wait for buffer/accounting state.
- **Distinction:** end-to-end mTLS is **not operational** (no automated
  certificate issuance, enrollment into `Agent.cert_fingerprint`, rotation or
  revocation). Tamper detection is not prevention. Hosted CI, Windows Service
  Control Manager, and service-account Event Log behavior remain unverified.

## Fixed

### Final remediation pass (23 December 2026)

- **Agent test imports.** Removed six shadowed imports in
  `agent/tests/test_collectors.py` (F811) and unused test imports. The tests
  keep the same assertions and patching behavior.
- **Correctness and lint cleanup.** Removed a loop-variable overwrite in alert
  dedup timestamp handling, replaced ambiguous `and`/`or` expressions with
  explicit conditionals, replaced list concatenation with unpacking, replaced
  an `assert` invariant in the agent metrics store with an explicit guard, and
  removed unused variables and stale `noqa` comments.
- **Subprocess calls.** Made `check=False` explicit in migration and test
  subprocess calls. The fixed argument list and shell-free call stay unchanged.
- **Ruff configuration.** Added a documented narrow `B008` ignore in
  `backend/pyproject.toml` because FastAPI endpoints use `Depends()` and
  `Query()` as default arguments by design.
- **Test precision.** The broken-condition test now expects
  `ConditionEvaluationError` instead of any `Exception`.
- **Frontend dev dependency.** Upgraded `jsdom` from `^24.0.0` to `^31.3.0`
  (test environment only) and refreshed the lock file. `npm audit` now reports
  0 vulnerabilities (was 2 High and 1 Moderate).

### Windows agent

- **Weak-hash Bandit findings (B324, 5 High).** MD5 and SHA-1 file-inventory
  fingerprints in the process, service and startup collectors now pass
  `usedforsecurity=False`. The values are compatibility fingerprints, not
  security controls; SHA-256 remains the integrity hash. The digest values do
  not change. New regression tests compare all three digests against
  `hashlib` reference values.
- **Stale configuration test.** `agent/tests/test_config.py` expected a
  5-second process interval. The default is 30 seconds. The test now matches
  the code.
- **Duplicate method.** The second `get_collection_interval` definition in the
  Event Log collector was removed.
- **Placeholder WMI loop.** A no-op WMI attribute call that could fail the whole
  startup collection was removed.
- **Unused imports and variables** reported by Ruff were removed. The list
  constants re-exported from `models/__init__.py` are now declared in
  `__all__`.

### Backend

- **Ruff configuration.** Both `pyproject.toml` files now parse with Ruff
  0.17.6. Formatter options are under `[tool.ruff.format]`; `indent-width` was
  removed because Ruff does not support it. Backend and agent application
  source now pass Ruff `F`, `E9` and `B` checks, except the FastAPI `Depends`
  false positive (`B008`).
- **`models/health.py`.** Removed an unused copy of the agent runtime health
  monitor. It referenced an undefined `logger`, imported a non-existent
  `models.config`, and passed an undeclared `uptime_seconds` field to a model
  with `extra="forbid"`. A regression test covers the remaining schema.
- **`__init__.py`.** Removed an unreachable duplicate CLI and lifespan that
  referenced undefined names. The package still exports the canonical
  `create_app` factory.
- **Agent config signatures.** The admin config endpoints
  (`GET`/`PUT /api/v1/agents/{id}/config`) returned the literal strings
  `placeholder` and `placeholder_signature`. They now use the same
  HMAC-SHA256 helper as agent registration and config polling. A test verifies
  the signature against the payload and version.
- **Telemetry ingestion input.** Removed the unreachable zstd decompression
  branch. The request schema only accepts a JSON array, so compressed batches
  now return HTTP 400 instead of attempting an unbounded in-memory expansion.
  A test covers this path, malformed shapes and oversized batches.
- **Duplicate definitions and unused names** in detection rules, dependencies,
  reports and provider APIs were removed. Missing exception chaining (`raise
  ... from None`) was added on validation-error paths.

### Documentation

- Windows Agent Guide: process interval corrected from 5 to 30 seconds.
- README: test counts, verification date and release example updated.
- System Architecture: marked as an internship design document, not
  production-ready; mTLS and production claims now have an implementation note.
- Added the release notes in this file.

## Verification at preparation time (final integration pass)

- Backend: 561 tests pass; coverage 67%.
- Windows agent: 228 tests pass; coverage 62%.
- Frontend: 187 tests pass; type check, lint, production build and
  `npm audit` pass (0 vulnerabilities).
- Ruff: application source and tests pass `F`, `E9` and `B` checks with the
  documented FastAPI `B008` exception. Full style counts are backend 2,243 and
  agent 1,083; remaining findings are style only, plus 14 `F401` in historical
  migrations left unchanged on purpose.
- Bandit: agent 0 High, 0 Medium, 17 Low; backend 0 High, 0 Medium, 9 Low. The
  Low findings are reviewed in the remediation reports.
- Secret scan: 0 findings. `pip-audit`: no known vulnerabilities in either
  environment (local packages are skipped as not on PyPI).
- PostgreSQL: migration chain upgrade to `f6a7b8c9d012`, evidence integrity API
  checks, tamper/liveness alerts, and downgrade `-1` + upgrade `head` passed on a
  disposable local PostgreSQL server (`pgserver 0.1.4`). This is not a
  production PostgreSQL deployment test.
- Windows agent live source run (disposable backend, loopback port, temp data
  directory): registration, Ed25519 signed config verification, telemetry upload,
  heartbeat integrity, simulated config tamper (`AGT-002`) and audit chain passed.
  No Windows service was installed.
- On the local Windows machine the default pytest temp folder denied access;
  the suites passed with `--basetemp=<fresh temp folder>`. Hosted CI uses Linux and
  was not executed for this working tree.

## Upgrade notes

- **Database migration:** `f6a7b8c9d012` adds nullable `evidence.sha256`
  (`varchar(64)`, `down_revision = e5f6b7c8d901`). Existing evidence rows keep
  NULL and are reported as `legacy_unverified`. Back up the database first.
  Downgrading `-1` drops the column and all stored evidence digests; re-upgrade
  leaves those rows unverified.
- Existing process, service and startup inventory hashes are unchanged.
- **Agent configuration verification:** agents verify `config_signature` when
  `config_integrity.signing_public_key` is set. Set `require_signature: true` in
  production to reject unsigned configurations and fail startup without a key.
  Without a key and with `require_signature: false`, the legacy TLS-only path logs
  a warning. Rollback to a lower config version is always rejected.
- **New backend settings (defaults preserve old behavior):** `config_signing.*`,
  `agent_monitoring.*`, `tls.require_client_cert`, `tls.client_certificate_header`,
  `tls.trusted_proxy_ips`. A proxy-carried certificate header is ignored unless the
  direct peer is listed in `tls.trusted_proxy_ips`.
- **New agent settings:** `config_integrity.signing_public_key`, `key_id`,
  `require_signature`. No configuration key was removed; `batching.compress`
  remains rejected.

## Not included / not operational

- End-to-end agent mutual TLS deployment (certificate issuance, enrollment into
  `Agent.cert_fingerprint`, rotation, revocation and trusted-proxy setup). Primitives
  and binding checks are implemented and tested; deployment is unverified.
- A signed standalone agent installer or MSI.
- Windows Service Control Manager lifecycle, service-account Event Log collection,
  or hosted GitHub Actions results for this working tree.
- A production PostgreSQL deployment/HA test (only a disposable local PostgreSQL
  migration and application check was run).
- Docker images or multi-worker shared rate limits and metrics.

These remain listed as limitations in the project status and audit reports.

## Final submission release (26 December 2026)

This working-tree release completes the internship submission fixes. It adds OR-combined multi-endpoint snapshot SQL with stale-as-false semantics, one completed timestamp per collector snapshot, Authenticode evidence and evidence-based detection, event-log overflow initialization for empty scans, accurate collector health and enrolled health agent ID, resilient optional service metadata, organization-scoped investigations stats/pagination, and a batch-savepoint ingestion insert with concurrent-conflict fallback.

Validation: 285 agent tests passed; 667 backend tests passed with one live PostgreSQL test skipped (no isolated PostgreSQL URL); 200 frontend tests passed with typecheck, lint and production build; SQLite migration verification passed; installer PowerShell parsing passed; pip-audit, npm audit and secret scan reported no findings. Local ingestion benchmark: 500 process records 6.35 s to 1.32 s. Public checks returned 200 from the Vercel dashboard and Render `/health` and `/ready` (migration `b7e3c1d9a2f4`), but the hosted backend still returned 404 for `/api/v1/investigations`, so this release is not yet deployed. See [FINAL_SUBMISSION_REPORT.md](../00-project-overview/FINAL_SUBMISSION_REPORT.md).
