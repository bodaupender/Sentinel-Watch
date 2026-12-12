# SENTINELWATCH — WP-06 REMEDIATION REPORT

**Work package:** WP-06 — Verification package (test-only)
**Date:** 2026-12-01
**Repository:** `main` @ `e3cce92d24a7aa4550ffd175d6da959f349b3816`
**Findings in scope:** SW-101, SW-102, SW-201, SW-202, SW-203, SW-212, SW-213, SW-214
**Authorization:** WP-06 only. No WP-07…WP-10 work was started.

---

## 1. Exact roadmap scope

From `SENTINELWATCH_REMEDIATION_ROADMAP.md` (WP-06 block), verbatim:

> **Findings:** SW-101, SW-102, SW-201, SW-202, SW-203, SW-212, SW-213, SW-214
> **Severity addressed:** converts unknowns into evidence (may create new defects)
>
> | Item | Detail |
> |---|---|
> | Goal | Replace "expected" with "measured" for the highest-risk unknowns, without changing product code |
> | Sub-tasks | 1) Duplicate-ingestion test: proxy that drops responses after the backend commits; assert row count and `duplicates`; 2) Cross-tenant matrix over telemetry/rules/reports/audit/tokens/settings; 3) Multi-worker SSE test (two uvicorn workers, client subscribed to worker A, ingest via B) — expected to fail today, documenting SW-203; 4) Refresh-token revocation test harness (cookie client) to close SW-213; 5) SQLite FK test isolation strategy for SW-214; 6) PostgreSQL: run the Alembic chain when a URL is available (SW-201), and elevated Security-channel run when elevation is granted (SW-202) |
> | Must not touch | Product code |
> | Exit criteria | Each sub-task produces a pass/fail artefact under a new `docs/phase8/...` evidence directory; any failure is registered with a new SW ID |
> | Regression risk | None |
> | Notes | Sub-tasks 3-6 may be blocked in this environment; they must be recorded as blocked with the exact missing prerequisite, never as failures of the product |

No interpretation was needed beyond two mappings, both disclosed in §4.3 and §8:

* the API has no "settings" resource, so the organisation-configuration surface
  (`/organizations`, `/organizations/{id}/members`) was used for the "settings" column;
* "proxy that drops responses after the backend commits" was implemented as an in-process
  ASGI proxy that discards the response returned by the app after the request completed
  (`DroppedResponseProxy`), which is the same observable event as a lost HTTP response
  without depending on flaky socket behaviour.

No product code was changed.

---

## 2. Preservation

| Item | Value |
|---|---|
| Branch | `main` |
| HEAD | `e3cce92d24a7aa4550ffd175d6da959f349b3816` (unchanged) |
| `git status --porcelain` entries before WP-06 | 169 — 72 `M`, 96 `??`, 1 `D` |
| `git status --porcelain` entries after WP-06 | 177 — 73 `M`, 103 `??`, 1 `D` |
| Delta | +7 untracked WP-06 files (4 test modules, 2 harness scripts, this report) and +1 modified tracked file (`backend/tests/conftest.py`). The evidence directory adds nothing: `docs/phase8/` was already untracked. |
| Destructive git commands (`reset`, `clean`, `checkout`, `restore`) | none |
| Commits / pushes / deployments / submissions | none |
| Pre-existing evidence overwritten | none — all WP-06 artefacts are new files in a new directory |

The single tracked file modified is `backend/tests/conftest.py` (test-only, 11 inserted lines).
`backend/tests/test_phase8_tenant_isolation.py` was already untracked before WP-06, so the
fixture fix inside it does not change the git count. All WP-01…WP-05 files are untouched and
their tests still pass inside the full-suite run (§7).

---

## 3. Methodology

1. Read the roadmap WP-06 block, the P8-09 triage entries for SW-101/SW-102 and the
   SW-201…SW-214 descriptions, and `MULTI_TENANT_ISOLATION_REPORT.md` §5, before writing anything.
2. Inventoried existing verification assets (`scripts/phase8_*`, `docs/phase8/**`,
   `backend/tests/test_phase8_tenant_isolation.py`, `test_telemetry_tenant_isolation.py`,
   `test_auth_security.py`, `test_phase7_ingestion.py`, `test_database_reliability.py`) and
   reused their fixtures/patterns instead of re-running expensive suites.
3. Added four focused test modules plus two harness scripts; every run wrote a JUnit XML
   and a text log into `docs/phase8/wp-06-verification/`.
4. Cross-tenant checks log in as two real users (`matrix-a`/`org-a`, `matrix-b`/`org-b`) with no
   identity or tenant dependency overrides, so both `get_current_organization` and the endpoint
   query filters are exercised together.
5. Multi-worker SSE was measured with two real uvicorn worker processes sharing one database,
   with a same-worker ingest as positive control — a negative result alone would not have
   distinguished a product gap from a broken harness.
6. Environment blockers were probed, not assumed: `/health`-independent probes for PostgreSQL
   availability and an actual `wevtutil qe Security` invocation whose exit code is recorded.

---

## 4. Results

### 4.1 Summary

| # | Sub-task | Scope IDs | Verdict | Evidence |
|---|---|---|---|---|
| 1 | Duplicate ingestion with dropped acknowledgement | SW-101 | **PASS** — defect not reproduced | `junit-wp06-tests.xml`, `logs/wp06-tests.log` |
| 2 | Cross-tenant matrix | SW-102, SW-212 | **PARTIAL** — isolation verified everywhere it is testable; 2 endpoints return 500 (SW-215) | same |
| 3 | Multi-worker SSE | SW-203 | **CONFIRMED DEFECT** — cross-worker delivery absent | `sse-multiworker.json`, `logs/uvicorn-worker-*.log` |
| 4 | Refresh-token revocation | SW-213 | **PASS** — closed | `junit-wp06-tests.xml` |
| 5 | SQLite FK enforcement | SW-214 | **PASS** — closed | `junit-wp06-tests.xml`, `junit-backend-full.xml` |
| 6a | PostgreSQL Alembic chain | SW-201 | **BLOCKED** — no URL, driver absent | `environment-blockers.json` |
| 6b | Elevated Security channel | SW-202 | **BLOCKED** — not elevated (exit 5) | `environment-blockers.json` |

Test totals: **20 passed, 2 xfailed, 0 failed** (22 collected, 37.4 s).

### 4.2 Sub-task 1 — Duplicate ingestion (SW-101) — PASS

`backend/tests/test_wp06_duplicate_ingestion.py`

| Test | Scenario | Result |
|---|---|---|
| `test_lost_acknowledgement_then_retry_does_not_duplicate_rows` | ASGI proxy commits the batch, then the response is discarded (client sees a transport failure); the identical batch is retried | PASS |
| `test_partial_overlap_ingests_only_the_new_records` | retry carries already-stored plus new sequences | PASS |
| `test_duplicate_sequence_inside_one_batch_is_stored_once` | same sequence twice in one payload | PASS |
| `test_repeated_delivery_of_the_same_batch_is_idempotent` | same batch delivered three times | PASS |

In every case the stored row count equals the number of distinct records, and the response's
`duplicates` field reports the suppressed records. **SW-101 is not a defect**; the
`(agent_id, telemetry_type, sequence)` dedupe path holds under a lost acknowledgement.

### 4.3 Sub-task 2 — Cross-tenant matrix (SW-102 / SW-212) — PARTIAL

`backend/tests/test_wp06_cross_tenant_matrix.py` — two organisations, one agent, one alert,
one rule, one audit entry and one enrollment token each, then a real login per tenant.

| Surface | Check | Result |
|---|---|---|
| Telemetry | 4 telemetry types: own rows visible, foreign rows absent from list and detail | PASS |
| Telemetry exports | CSV export contains no foreign rows | PASS |
| Rules | read scoping, create/update rejected against a foreign rule (404/403), no cross-write | PASS |
| Reports — `/reports/alerts`, `/reports/endpoints` | own data only, foreign ids not reachable | PASS |
| Reports — `/reports/alerts/export` | cannot be verified: **HTTP 500 for every tenant** | FAIL → SW-215 |
| Reports — `/reports/investigation/{alert_id}` | cannot be verified: **HTTP 500 for every tenant** | FAIL → SW-215 |
| Audit | list + CSV contain only own entries | PASS |
| Enrollment tokens | list scoping; foreign token id not found | PASS |
| "Settings" (mapped) | `/organizations` list and `/organizations/{id}/members` scoped to membership; foreign org id rejected | PASS |
| Foreign organisation header | `X-Organization-ID` of the other tenant → 403 | PASS |

Both failing endpoints fail **before** any tenant filter runs, so this is not a scoping
regression: it is a broken endpoint, registered as **SW-215** (§5). Because the endpoint is
broken for everyone, the matrix must not be read as "reports exports are unscoped".

**Conclusion:** SW-102/SW-212 are verified as isolated on every surface that answers; the two
broken endpoints are excluded and carry their own defect ID.

### 4.4 Sub-task 3 — Multi-worker SSE (SW-203) — CONFIRMED DEFECT (as the roadmap predicted)

`scripts/wp06_sse_multiworker.py` started two independent uvicorn processes
(`sentinelwatch_backend.main:create_app --factory`, 127.0.0.1:3807 and :3808) over one SQLite
database, logged in through worker A, opened `/api/v1/events/stream` on worker A
(`ready` event received), then ingested telemetry.

| Measurement | Value |
|---|---|
| Cross-worker ingest through B | HTTP 200, `accepted=1` |
| `invalidate` events after the cross-worker ingest (6 s wait) | **0** |
| Same-worker ingest through A (control) | HTTP 200, `accepted=1` |
| `invalidate` events after the same-worker ingest | **1** |
| Verdict | `CONFIRMED_DEFECT` (expected same-worker `true`, cross-worker `false`) |

Root cause is the process-local `TenantUpdateHub` (`realtime.py`): `publish_organization_update`
only wakes subscribers in the publishing process. A multi-worker deployment therefore leaves
dashboards on other workers stale until their next refetch. **SW-203 is a real MEDIUM defect**,
not a test limitation; the positive control proves the harness could have delivered.

### 4.5 Sub-task 4 — Refresh-token revocation (SW-213) — PASS

`backend/tests/test_wp06_refresh_revocation.py`, cookie-carrying clients:

| Test | Result |
|---|---|
| `test_logout_revokes_a_cookie_replayed_by_another_client` | PASS — 401 `Refresh token revoked or invalid` |
| `test_rotated_out_token_is_rejected_from_another_client` | PASS — 401 |
| `test_revocation_survives_a_fresh_application_and_engine` | PASS — 401 after a new app + engine on the same database |
| `test_disabled_account_cannot_refresh_from_any_client` | PASS — 401 |

**SW-213 is closed:** revocation is persisted, not process-local, and rotation invalidates the
previous token for other clients too.

### 4.6 Sub-task 5 — SQLite FK enforcement (SW-214) — PASS

Four tests in `backend/tests/test_wp06_sqlite_fk.py`:

| Test | Result |
|---|---|
| `test_application_engine_enables_foreign_keys` | PASS — the product engine reports `PRAGMA foreign_keys = 1` |
| `test_shared_test_engine_enables_foreign_keys` | PASS (after the `conftest.py` change) |
| `test_shared_test_engine_rejects_orphan_telemetry` | PASS — orphan `ProcessTelemetry` raises `IntegrityError` |
| `test_base_engine_enables_foreign_keys` | PASS — fixture engine reports 1 |

Change made (test-only, in `backend/tests/conftest.py`): a `connect` listener on
`test_engine.sync_engine` issues `PRAGMA foreign_keys=ON`, mirroring `database.py`. Without it the
suite silently ignored every FK constraint while production enforced them.

**Regression judgement:** the first full-suite run with the pragma enabled reported
**445 passed, 2 xfailed, 3 errors** — all three in
`test_phase8_tenant_isolation.py::two_tenant_rows`, whose single `add_all()` inserted `AuditLog`
rows before their `Organization` (no ORM relationship orders those inserts). The fixture now
flushes organisations and agents first. That is a test-fixture ordering bug, not a product bug;
after the fix the full suite is **448 passed, 2 xfailed, 0 errors**. **SW-214 is closed.**

### 4.7 Sub-task 6 — Environment blockers — BLOCKED (both)

`scripts/wp06_environment_blockers.py` → `environment-blockers.json`.

**SW-201 — PostgreSQL.** `url_supplied: false`, `asyncpg_installed: false`,
`tcp_5432_listening: true`, `available: false`. A TCP listener exists on 5432, but no
credentials/URL were provided and the async driver is not installed, so no PostgreSQL connection,
no Alembic chain and no schema comparison were attempted. **No SQLite result is offered as
PostgreSQL evidence.** Exact prerequisite: a reachable PostgreSQL instance, `asyncpg` installed
in `backend/.venv`, and `SW_PHASE8_POSTGRES_URL` pointing at it with credentials.

**SW-202 — elevated Security channel.** `process_elevated: false`; a real read
(`wevtutil qe Security /c:1 /rd:true`) returned **exit 5, "Access is denied. Failed to open event
query."** This is the evidence for the blocker (the earlier `/f:json` variant was rejected as a
syntax error before any privilege check, so it was replaced by the text form to avoid recording a
misleading result). Exact prerequisite: run the agent and this probe from an elevated
Administrator context. Elevation was **not** requested.

---

## 5. New defect registered — SW-215

| Field | Value |
|---|---|
| ID | **SW-215** |
| Title | Reports CSV export and investigation report return HTTP 500 (`db.query` on an `AsyncSession`) |
| Severity | **MEDIUM** |
| Status | **CONFIRMED** (WP-06, 2026-12-01) |
| Component | `backend/src/sentinelwatch_backend/api/v1/reports.py` — `export_alerts_csv` (line 242) and `get_investigation_report` (line 172) |
| Reproduction | Authenticate as any user, `GET /api/v1/reports/alerts/export` or `GET /api/v1/reports/investigation/{alert_id}` → 500, log shows `AttributeError: 'AsyncSession' object has no attribute 'query'` |
| Evidence | `docs/phase8/wp-06-verification/logs/wp06-tests.log`; `pytest ... --runxfail` tracebacks at `reports.py:172` and `reports.py:242` |
| Root cause | the handlers call the synchronous `Session.query()` API on the async session yielded by `get_db()` |
| Impact | two read-only report surfaces are unusable for every tenant (no data exposure; a functional regression). Because they fail before filtering, their tenant scoping is unverified |
| Remediation | rewrite both queries with `select(...)` + `await db.execute(...)` and the existing async session, then re-run the two xfailed matrix tests and delete the `xfail` marks |
| Regression tests | `test_wp06_cross_tenant_matrix.py::test_alerts_csv_export_is_tenant_scoped` and `::test_investigation_report_is_tenant_scoped` (strict `xfail`, so they fail loudly once fixed) |
| Blocked by | nothing — this is fixable in a code package (WP-07+ authorization required, not taken now) |

This upgrades the earlier limitation recorded in the P8-09 triage (investigation report
"possibly uses `db.query`") to measured evidence, and adds the CSV export endpoint.

---

## 6. Commands executed

```bash
# preservation
git rev-parse --abbrev-ref HEAD
git rev-parse HEAD
git status --porcelain | wc -l
git status --porcelain | cut -c1-2 | sort | uniq -c

# WP-06 test modules (JUnit + log)
cd backend
./.venv/Scripts/python.exe -m pytest -q \
  tests/test_wp06_duplicate_ingestion.py tests/test_wp06_cross_tenant_matrix.py \
  tests/test_wp06_refresh_revocation.py tests/test_wp06_sqlite_fk.py \
  --junitxml=../docs/phase8/wp-06-verification/junit-wp06-tests.xml \
  2>&1 | tee ../docs/phase8/wp-06-verification/logs/wp06-tests.log

# full backend suite (regression check for the FK pragma)
./.venv/Scripts/python.exe -m pytest -q \
  --junitxml=../docs/phase8/wp-06-verification/junit-backend-full.xml \
  2>&1 | tee ../docs/phase8/wp-06-verification/logs/backend-full-suite.log

# the two 500s, without xfail masking
./.venv/Scripts/python.exe -m pytest \
  tests/test_wp06_cross_tenant_matrix.py::test_investigation_report_is_tenant_scoped \
  tests/test_wp06_cross_tenant_matrix.py::test_alerts_csv_export_is_tenant_scoped \
  --runxfail -q

# multi-worker SSE
backend/.venv/Scripts/python.exe scripts/wp06_sse_multiworker.py \
  --out docs/phase8/wp-06-verification/sse-multiworker.json \
  --log-dir docs/phase8/wp-06-verification/logs

# environment blockers
backend/.venv/Scripts/python.exe scripts/wp06_environment_blockers.py \
  --out docs/phase8/wp-06-verification/environment-blockers.json
```

Recorded outcomes:

| Command | Result |
|---|---|
| WP-06 modules | `20 passed, 2 xfailed in 37.42s`, exit 0 |
| Full backend suite | `448 passed, 2 xfailed, 7 warnings in 251.88s`, exit 0 |
| `--runxfail` probe | `2 failed` — both `AttributeError: 'AsyncSession' object has no attribute 'query'` (expected; documents SW-215) |
| SSE harness | exit 0, `verdict: CONFIRMED_DEFECT`, same-worker `true`, cross-worker `false` |
| Environment probe | exit 0, both blockers recorded |

---

## 7. Regression verification

| Check | Result |
|---|---|
| WP-06 test modules | 20 passed, 2 xfailed |
| Full backend suite (FK enabled) | **448 passed, 2 xfailed, 0 failed, 0 errors** |
| WP-01…WP-05 suites inside that run | all pass (no WP-01…WP-05 file was edited) |
| Product code changes | none |
| Application behaviour changed by WP-06 | none (test-only: one conftest listener + one fixture ordering fix) |

The two `xfailed` tests are the SW-215 endpoints, marked `strict=True` so a future fix fails the
suite until the marks are removed. They are the only non-passing outcomes in the suite, and they
are registered defects, not silently ignored failures.

---

## 8. Untested requirements and limitations

| Item | Why |
|---|---|
| PostgreSQL runtime, Alembic chain on PostgreSQL, dialect-specific behaviour | **BLOCKED** — no URL, `asyncpg` absent (SW-201) |
| Elevated Windows Security-channel collection | **BLOCKED** — not elevated, exit 5 (SW-202) |
| Tenant scoping of `/reports/alerts/export` and `/reports/investigation/{id}` | **NOT TESTED** — endpoints 500 for all tenants (SW-215) |
| A working cross-worker realtime path | **NOT TESTED** — no fix was implemented (SW-203 is a product gap, not in a test-only package) |
| Browser-level behaviour of a multi-worker deployment (stale dashboard, eventual refetch) | not exercised; the API-level measurement is what WP-06 requires |
| "settings" as a first-class resource | does not exist in this API; the organisation/membership surface was used instead and is noted as a mapping, not a scope expansion |
| Multi-worker SSE with a shared broker (Redis/DB notify) | out of scope — WP-06 measures the current build only |

Nothing blocked in this package is reported as a product failure; nothing measured on SQLite is
reported as PostgreSQL evidence.

---

## 9. Acceptance criteria

| Roadmap exit criterion | Status |
|---|---|
| Each sub-task produces a pass/fail artefact under a new `docs/phase8/...` directory | **MET** — `docs/phase8/wp-06-verification/` with 3 JUnit/JSON artefacts, 4 logs and `SUMMARY.json` |
| Any failure is registered with a new SW ID | **MET** — SW-215 (reports 500s). SW-203 was already a registered ID and is now CONFIRMED with measured evidence |
| Sub-tasks 3–6 recorded as blocked with the exact missing prerequisite when blocked | **MET** — SW-201/SW-202 blocked with probe evidence; sub-task 3 was measurable and is recorded as a confirmed defect (the roadmap's expected outcome) |
| Product code untouched | **MET** |
| No destructive git operations, no commits/pushes/deploys | **MET** |

**WP-06 status: COMPLETE for every criterion that this environment can satisfy.** SW-201 and
SW-202 remain open blockers with concrete prerequisites; SW-203 and SW-215 are open defects for a
future code package.

---

## 10. Recommendation (not executed)

WP-07 onward were not started. The two measured defects suggest this order when a code package is
authorized: **SW-215** first (a two-query fix that restores two user-facing report surfaces and
unblocks the last row of the tenant matrix), then **SW-203** (cross-worker fan-out, which needs a
design decision: shared broker, DB notify, or an explicit single-worker deployment constraint).

**STOP — awaiting approval before any further work package.**
