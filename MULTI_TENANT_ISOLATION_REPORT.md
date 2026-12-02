# MULTI-TENANT ISOLATION REPORT (Phase 8, WS5)

**Date:** 2026-11-29 (tests and E2E executed 2026-11-28)
**Scope:** cross-organisation isolation of agents and alerts, and authentication boundaries, as
exercised by the Phase 8 tests and E2E run.
**Documentation-only phase:** no source or test file was changed.

Status labels: **IMPLEMENTED**, **TESTED**, **RUNTIME VERIFIED**, **NOT TESTED**, **BLOCKED**,
**KNOWN LIMITATION**.

---

## 1. Verdict

Tenant isolation for the tested resources is **IMPLEMENTED**, covered by **3 automated tests**, and
exercised against a **live backend** in the E2E run. It is **not** an exhaustive per-resource
isolation proof: only agents and alerts (including bulk triage) have dedicated tests, and the E2E
checks list/detail visibility for two tenants plus unauthenticated access.

## 2. Implementation evidence — IMPLEMENTED

Isolation is enforced server-side by scoping every query to the authenticated user's organisation;
client-supplied organisation identifiers are not trusted. The test file
`backend/tests/test_phase8_tenant_isolation.py` shows the shape of the contract:

* a second organisation's agents are absent from `GET /api/v1/agents` and its detail returns 404;
* a foreign alert cannot be triaged or resolved;
* bulk triage ignores IDs that do not belong to the caller's organisation.

The E2E additionally shows that unauthenticated dashboard requests and invalid agent tokens are
rejected with 401 rather than served with empty data.

## 3. Automated tests — TESTED

File: `backend/tests/test_phase8_tenant_isolation.py` (3 tests).

| Test | Assertion |
|---|---|
| `test_cross_tenant_objects_are_invisible_and_not_found` | A second tenant sees no foreign agents/alerts; direct detail access is 404, not 403-with-data |
| `test_foreign_alert_cannot_be_triaged_or_resolved` | Mutating a foreign alert fails and does not change it |
| `test_bulk_triage_ignores_foreign_ids` | Bulk operations skip IDs outside the caller's organisation |

These are part of the backend suite recorded as **428 passed** in
`PHASE_8_P8_06_CIRCUIT_BREAKER_RECOVERY_REPORT.md` §6 (2026-11-28, `cd backend && python -m pytest
tests -q`). Not re-run during this documentation phase; the working tree is unchanged apart from
documentation files.

## 4. Runtime E2E evidence — RUNTIME VERIFIED

Artifact: `%TEMP%/sw_phase8_e2e_x7hwe7ni/evidence.json`, `status: passed`,
run 2026-11-28T10:29:33Z → 10:30:26Z, temporary SQLite database, backend on `127.0.0.1:25675`.

`steps.tenant_and_auth`:

| Probe | Result | Expected |
|---|---|---|
| Second tenant `GET /api/v1/agents` total | `0` | no foreign agents |
| Second tenant `GET /api/v1/agents/{foreign_id}` | `404` | not found, no data leak |
| Second tenant `GET /api/v1/alerts` total | `0` | no foreign alerts |
| Unauthenticated `GET /api/v1/agents` | `401` | rejected |
| Invalid agent token | `401` | rejected |

The same run's `alert_lifecycle` step triaged, resolved and read history for an alert owned by the
first tenant (`triage_status 200`, `resolve_status 200`, `history_status 200`, `audit_total 2`),
showing that isolation does not break legitimate same-tenant operations.

## 5. Distinction: automated tests vs full runtime isolation

| Evidence type | Coverage |
|---|---|
| Automated tests | Agents visibility/detail, alert triage/resolve, bulk triage — 3 tests |
| E2E runtime | Two tenants: agent list total, agent detail status, alert list total; unauthenticated and invalid-token rejection |
| **Not covered anywhere** | Per-resource isolation for processes, services, startup items, event logs, rules, reports, audit, enrollment tokens, settings; cross-tenant write attempts beyond alert triage; organisation switching; token replay across tenants |

The E2E is a live check of the two most sensitive surfaces, not a matrix over every endpoint.

## 6. Limitations and unverified scenarios — KNOWN LIMITATION

1. **Partial resource coverage.** No dedicated cross-tenant test exists for telemetry list/detail
   endpoints, rules, reports, audit logs or enrollment tokens. They are expected to be scoped the
   same way, but that is an expectation, not evidence.
2. **Single-process, single-database run.** The E2E used one backend process and one SQLite file;
   PostgreSQL row-level behaviour is untested.
3. **No adversarial testing.** No attempt to forge tokens, tamper with IDs in signed agent
   requests, or exploit caching between tenants.
4. **No load or concurrency test** for two tenants writing simultaneously.
5. **Agent-token isolation** is verified only as "invalid token → 401"; a valid token from tenant A
   being rejected for tenant B's agent is covered indirectly by the 404 detail check, not by a
   dedicated agent-ingestion test.
6. **Audit records** for denied cross-tenant attempts were not asserted.

## 7. Status summary

| Aspect | Status |
|---|---|
| Server-side organisation scoping on agents/alerts | IMPLEMENTED |
| Cross-tenant invisibility, 404 detail, bulk-triage skip | TESTED (3 tests) |
| Two-tenant live E2E + 401 checks | RUNTIME VERIFIED |
| All other resources | NOT TESTED |
| PostgreSQL / concurrency / adversarial | NOT TESTED |
