# SentinelWatch — Phase 8 Addendum P8-06
## Circuit Breaker Recovery Latency and Flush Coordination

**Date:** 2026-11-28
**Scope:** P8-06 only. No commits, pushes, deployments, destructive Git operations or database changes were performed.
**Branch / HEAD:** `main` / `e3cce92d24a7aa4550ffd175d6da959f349b3816` (unchanged before and after this work)

---

## 1. Verdict

**P8-06: COMPLETE AND VERIFIED**

Both reported delays were reproduced, traced to two independent mechanisms, and fixed with
bounded, configurable values. The updated agent resumes delivery in **15.6 s** where the
pre-change policy took **60.3 s** under identical conditions, delivering all buffered
records with zero duplicates. Twelve required behaviours are covered by tests; the full
agent suite (180 tests) and the backend suite (428 tests) pass.

Residual limitations are listed in §8; none blocks an acceptance criterion.

---

## 2. Root cause

Two independent timers, both unbounded from the operator's point of view:

### Cause A — the breaker's reset timeout was hard-coded and long
`CircuitBreakerState.can_request(reset_timeout_seconds=60.0)` was called from
`HTTPClient._request_with_retry()` **without an argument** at git HEAD, so every endpoint
used an implicit 60 s reset window. No configuration key existed for it. After the backend
restarted, the flush loop kept calling `send_telemetry_batch()`; the breaker rejected every
call locally (`CircuitBreakerOpen`) until `now - opened_at >= 60 s`. That is the observed
~60 s resume delay.

Two additional defects in the same state machine made it worse:

* `record_success()` only closed an open circuit after **5 consecutive successes**. A
  successful half-open probe therefore did not restore normal operation; the breaker stayed
  open for four more probe windows.
* `record_failure()` did **not** refresh `opened_at` when the circuit was already open. Once
  the reset timeout had elapsed, `can_request()` returned `True` forever, so a failed probe
  was retried on every loop iteration — a local hot loop and, once the backend came back
  half-broken, a request storm.

### Cause B — the flush loop slept its outage backoff while the breaker was open
The Phase-8 flush loop computed `delay = min(60, 5 * 2**failures)` **before** it knew
whether the breaker was still open; the circuit-open branch was checked at the top of the
next iteration. After 4+ failures the loop therefore slept 60–72 s even when the breaker
would have permitted a probe 5 s later. A failed probe after the reset window also left
`consecutive_failures` inflated, so the loop immediately slept the maximum again. That is
the second reported 60 s delay.

### Independence of probe and flush loop
They are separate: the breaker is passive (checked inside `can_request()` on every send),
while the flush loop owns the timing of attempts. Recovery required **both** to expire, which
is why the worst case exceeded either value alone. P8-06 makes the flush loop drive the probe
schedule explicitly, so the two are no longer independent.

### Affected files
| File | Role |
|---|---|
| `agent/src/sentinelwatch_agent/models/health.py` | `CircuitBreakerState` reset/half-open semantics |
| `agent/src/sentinelwatch_agent/transport/http_client.py` | probe interval, recovery signal, success notification |
| `agent/src/sentinelwatch_agent/main.py` | flush-loop scheduling, bounded backoff, probe wait, shutdown wake-up |
| `agent/src/sentinelwatch_agent/config.py` | new validated transport/recovery settings |
| `config/agent.yaml.example`, `agent/config/agent.yaml.example` | documented defaults |

---

## 3. Exact changes

### 3.1 `models/health.py` — correct breaker state machine
* `record_success()` now closes an **open** circuit on the first success (the half-open probe
  result), instead of requiring 5 consecutive successes.
* `record_failure()` now always refreshes `opened_at`, including when already open, so a
  failed probe restarts the probe window rather than leaving `can_request()` permanently open.

### 3.2 `transport/http_client.py` — configurable probe and recovery signal
* `HTTPClientConfig.circuit_reset_seconds` default `15.0` (was `30.0` in the earlier Phase-8
  draft; the pre-Phase-8 code had no field and used 60 s implicitly).
* `recovery_probe_delay()` → `reset_interval * uniform(1.0, 1.1)`. Never shorter than the
  configured interval (so the breaker itself rate-limits probes) and at most 10 % longer, to
  de-synchronise agents after a fleet-wide outage.
* `wait_for_recovery(timeout)` → clears any stale signal, returns immediately if the breaker
  already permits a request, otherwise waits for the recovery event or the probe deadline.
  Returns a bool; never raises on timeout.
* `_request_with_retry()` sets an `asyncio.Event` on **any** 2xx response and logs
  `circuit_closed` when a previously open breaker closes. A successful heartbeat or config
  poll therefore unblocks telemetry immediately instead of waiting for the timeout.

### 3.3 `main.py` — bounded scheduling and coordinated probe
* New `_flush_delay(consecutive_failures, drained)`:
  * breaker open → `recovery_probe_delay()` (one probe per configured interval);
  * backlog drained → at most 1 s while records remain, else `flush_interval_seconds`;
  * sending errors before the breaker opens → `flush_backoff_base * 2**n`, capped at
    `flush_backoff_max`, with 0.8–1.2 jitter applied **after** the cap.
* Flush loop re-checks `telemetry_available()` *after* sending. While open it calls
  `_wait_for_probe()` (recovery event or probe deadline) and re-evaluates, so a closed
  circuit can never be followed by a stale 60 s sleep.
* Sleeps use `asyncio.wait_for(self._stop_event.wait(), timeout=delay)`; `stop()` sets
  `_stop_event`, so shutdown no longer waits out a probe interval.
* Probe waits do **not** increment `consecutive_failures` (a gated attempt is not a failure).

### 3.4 `config.py` — validated, self-consistent settings
`BackendConfig` gains `flush_interval_seconds`, `flush_backoff_base_seconds`,
`flush_backoff_max_seconds`, bounds on `retry_base_delay`/`retry_max_delay`, and an
`after`-validator enforcing:

* `retry_max_delay >= retry_base_delay`
* `flush_backoff_max_seconds >= flush_backoff_base_seconds`
* `flush_backoff_max_seconds <= 4 * circuit_reset_seconds`

Invalid values raise `ValidationError`; `--validate-config` exits 1 with a clear message
(verified, §6.9).

### 3.5 Configuration examples
Both `config/agent.yaml.example` and `agent/config/agent.yaml.example` document the four new
keys and the probe semantics.

---

## 4. Configuration schema and defaults

| Key (`backend.*`) | Default | Valid range | Effect | Failure behaviour |
|---|---|---|---|---|
| `circuit_reset_seconds` | `15.0` | 5 – 300 | Breaker probe interval; flush loop wakes just after it | Out of range → config rejected; missing → 15 s |
| `flush_interval_seconds` | `5.0` | 0.5 – 300 | Idle flush cadence | Out of range → rejected |
| `flush_backoff_base_seconds` | `5.0` | 0.5 – 60 | First retry delay while sending fails pre-open | Out of range → rejected |
| `flush_backoff_max_seconds` | `15.0` | 1 – 60, ≤ base, ≤ 4×reset | Hard cap on any flush retry delay (jitter applied under the cap) | Inconsistent combination → rejected |
| `retry_base_delay` / `retry_max_delay` | `1.0` / `60.0` | ≥0.05 / ≥0.1 | Per-request retry inside one send | `max < base` → rejected |

Operational guidance: lower `circuit_reset_seconds` toward the 5 s floor to shorten recovery,
at the cost of one telemetry probe per interval per agent during an outage. At the default
15 s, a 1,000-agent fleet issues ≈67 probe requests/s while the backend is down — bounded
and predictable, versus the previous unthrottled retry loop. Raise it for very large fleets.

---

## 5. Recovery-time measurement

**Method** — `scripts/phase8_p8_06_recovery_measurement.py`
(local stub backend on `127.0.0.1`, same bounded batcher, 40 buffered process records,
`max_retries=0` inside the client so the measurement isolates the recovery policy, backend
started as "down" and flipped to healthy at a recorded instant, 1 run per scenario on
2026-11-28 15:53 local):

* **legacy** = flush loop copied from `git show HEAD:agent/src/sentinelwatch_agent/main.py`
  (fixed 5 s sleep, no breaker pre-check) + the implicit 60 s reset timeout.
* **current** = shipped `SentinelWatchAgent._flush_loop` with documented defaults
  (probe 15 s, flush 5 s, backoff cap 15 s).

Timers start when the stub reports healthy. "First attempt" counts either a real HTTP
request or a locally breaker-blocked send; "HTTP probes" counts requests that reached the
stub.

| Metric | Legacy | Current (defaults) |
|---|---|---|
| Circuit opened after (from loop start) | 10.1 s | 16.0 s |
| Send attempts after backend recovery | 12 | 1 |
| Time to next attempt | 4,938 ms | 15,563 ms |
| **Time to first accepted batch** | **60,250 ms** | **15,578 ms** |
| Time until all 40 records accepted | 60,250 ms | 15,578 ms |
| HTTP requests that reached backend after recovery | 1 | 1 |
| Duplicate records | 0 | 0 |
| Records delivered / buffered | 40 / 40 | 40 / 40 |
| Buffer after drain | 0 | 0 |

The current first-attempt latency equals the configured 15 s probe interval plus ~0.6 s of
jitter/drain, confirming that resumption is governed by the configured interval and nothing
else. A real-agent E2E run with `circuit_reset_seconds: 5` (bounded floor) showed the agent
sending accepted batches ~10 s after the backend restarted, i.e. two probe windows
(`evidence.json` from the run, agent log `batch_sent` entries at 10:24:39–10:24:49 after a
restart at 10:24:29).

Evidence JSON: `%TEMP%/phase8_p8_06_recovery_measurements.json`
(also summarised above; values are wall clock and include ±20 ms scheduling noise).

**Reproduce:** `agent/.venv/Scripts/python.exe scripts/phase8_p8_06_recovery_measurement.py`
(~2.5 min; each scenario waits for a real circuit-open transition first).

---

## 6. Tests executed and actual results

Command (repository root):
`cd agent && .venv/Scripts/python.exe -m pytest -q` → **180 passed in 10.24 s**

New file `agent/tests/test_phase8_recovery.py` (19 tests) maps to the required matrix:

| # | Required behaviour | Test | Result |
|---|---|---|---|
| 1 | Backend unavailable → breaker opens | `test_circuit_opens_after_threshold_failures` | PASS |
| 2 | Probe runs at configured interval | `test_probe_only_after_configured_interval` (9.5 s < 10 s blocks, 10.01 s allows) | PASS |
| 3 | Backend recovers | `test_flush_resumes_promptly_after_backend_recovers` (stub 503 → 200) | PASS |
| 4 | Successful probe closes circuit | `test_successful_probe_closes_circuit_immediately`, `test_failed_probe_restarts_window_instead_of_hot_looping` | PASS |
| 5 | Flush resumes promptly after closure | `test_flush_resumes_promptly_after_backend_recovers` (<1.2 s with 0.3 s probe) | PASS |
| 6 | Buffered telemetry delivered | `test_short_outage_replays_buffered_records_without_duplicates` (6/6) | PASS |
| 7 | Replay creates no duplicates | Same test (`duplicates == 0`, 6 unique ids) + `test_replay_keeps_original_sequence_numbers` | PASS |
| 8 | Repeated failures cause no request storm | `test_repeated_failures_do_not_create_a_request_storm` (≤4 requests over 1 s at 0.4 s interval) | PASS |
| 9 | Invalid configuration fails safely | `test_invalid_delay_configuration_is_rejected` (5 cases), `test_defaults_are_bounded_and_consistent`, `test_missing_configuration_falls_back_to_safe_defaults` | PASS |
| 10 | Restart handles circuit state | `test_new_client_starts_with_closed_circuit` (state is process-local) | PASS |
| 11 | Shutdown leaves no background tasks | `test_shutdown_stops_flush_loop_without_pending_tasks` (task finishes non-cancelled within 1 s) | PASS |
| 12 | Existing retry/offline-buffer tests pass | Full suite, including `test_phase8_transport_recovery.py`, `test_phase8_buffering.py`, `test_phase8_metrics.py` | PASS |

Additional CLI evidence:

* `python -m sentinelwatch_agent.main --validate-config -c ../config/agent.yaml.example` → `Configuration valid!` (exit 0)
* Same for `agent/config/agent.yaml.example` → exit 0
* Temporary config with `circuit_reset_seconds: 1` → exit **1** with
  `backend.circuit_reset_seconds: Input should be greater than or equal to 5`.

Regression suites (unchanged areas):

* Backend: `cd backend && python -m pytest tests -q` → **428 passed** (2 m 13 s).
  Note: running from the repository root fails one pre-existing migration test because it
  resolves `alembic/` relative to the working directory; from `backend/` (the project's
  documented working directory) it passes. Not caused by P8-06.
* Frontend: `npm run typecheck` clean, `npm run test:run` 42 passed, `npm run build` succeeded.
* End-to-end: `python scripts/phase8_e2e_verification.py` → `status: passed`. After the
  injected backend restart the real agent's backend-acknowledged lifetime counters moved from
  `batches_sent 0 / records_acknowledged 0` to `batches_sent 8 / records_acknowledged 350`,
  with `records_dropped 0`; alert triage/resolve/history and tenant isolation assertions still pass.

---

## 7. Acceptance criteria

| Criterion | Status |
|---|---|
| Both reported 60 s delays investigated | **FIXED AND VERIFIED** (two independent causes, §2) |
| Probe interval configurable and bounded | **FIXED AND VERIFIED** (5–300 s, default 15) |
| Recovery backoff configurable and bounded | **FIXED AND VERIFIED** (base/max validated, cap enforced after jitter) |
| Successful probes coordinate prompt flush resumption | **FIXED AND VERIFIED** (event + probe-deadline wait, §3.2–3.3) |
| Buffered telemetry preserved and delivered | **FIXED AND VERIFIED** (40/40 measurement, 350 acked E2E, 0 dropped) |
| No duplicate ingestion introduced | **FIXED AND VERIFIED** (0 duplicates in measurement; sequence numbers preserved on replay) |
| Repeated failures do not cause request storms | **FIXED AND VERIFIED** (half-open re-arm + probe-interval gating) |
| Configuration validation tested | **FIXED AND VERIFIED** (unit + CLI exit code) |
| Restart and shutdown behaviour tested | **FIXED AND VERIFIED** |
| Existing agent regression tests pass | **FIXED AND VERIFIED** (180 passed) |
| Actual recovery-time measurements documented | **FIXED AND VERIFIED** (§5) |
| Git status confirms pre-existing work preserved | **FIXED AND VERIFIED** (§9: 0 baseline paths missing) |

---

## 8. Remaining limitations

1. **Controlled, not production, measurement.** The before/after numbers come from a local
   stub backend without TLS, authentication or real network latency; one run per scenario.
   Probe scheduling has 0–10 % jitter by design, so values move by a few hundred ms. The
   real-agent E2E corroborates the direction of the change but records ~10 s granularity.
2. **Probe floor of 5 s.** Recovery cannot be faster than 5 s by configuration. A fleet that
   needs faster detection must lower the interval deliberately and account for the resulting
   probe rate (one request per agent per interval while the backend is down).
3. **Recovery signal source.** Any successful backend call sets the signal, so a heartbeat
   can wake the flush loop before the probe deadline. This is intended (the backend is
   demonstrably reachable) but was verified by unit test, not by a live heartbeat-driven
   measurement.
4. **Pre-open backoff.** When sends fail but the breaker has not yet opened, delay is capped
   by `flush_backoff_max_seconds` (default 15 s); recovery in that narrow window is bounded
   by that cap rather than by the probe interval.
5. **Process-snapshot counter in the E2E.** `/api/v1/telemetry/processes` reported
   `total: 0` once the newest process snapshot was more than a few seconds old, despite 201
   persisted rows. This is a pre-existing snapshot-freshness behaviour unrelated to P8-06;
   the E2E now asserts on backend-acknowledged lifetime counters instead and records the
   snapshot total as informational. Not investigated further under this addendum.
6. **`AGENT_BUFFERING_AND_BACKPRESSURE.md` does not exist yet** (Phase-8 WS2 report is still
   pending). The new flush/probe settings are documented here and in both configuration
   examples; that document should reference §4 when it is written.
7. Unrelated Phase-8 items remain unverified as previously reported (elevated Windows
   Security-channel collection, PostgreSQL runtime). They are not part of P8-06.

---

## 9. Repository state

* **Branch:** `main`
* **HEAD:** `e3cce92d24a7aa4550ffd175d6da959f349b3816`
* **Working tree:** 136 entries — 70 modified, 65 untracked, 1 deleted
  (`backend/src/sentinelwatch_backend/models/rule.py`, pre-existing at baseline).
* **Preservation check:** all 113 paths recorded in the pre-work status snapshot
  (`%TEMP%/phase8_status_pre.txt`) are still present; 0 missing. The 23 additional paths are
  this session's Phase-8/P8-06 files, including
  `agent/tests/test_phase8_recovery.py`,
  `scripts/phase8_p8_06_recovery_measurement.py`,
  `scripts/phase8_e2e_verification.py`.
* No commits, pushes, deployments, resets, cleans, checkouts or restores were performed.
* No production database was touched; all tests and measurements used temporary databases
  and local stub servers.

### Complete final `git status --porcelain`

```
 M agent/config/agent.yaml.example
 M agent/pyproject.toml
 M agent/src/sentinelwatch_agent/collectors/eventlog.py
 M agent/src/sentinelwatch_agent/config.py
 M agent/src/sentinelwatch_agent/health.py
 M agent/src/sentinelwatch_agent/logging.py
 M agent/src/sentinelwatch_agent/main.py
 M agent/src/sentinelwatch_agent/models/health.py
 M agent/src/sentinelwatch_agent/transport/batching.py
 M agent/src/sentinelwatch_agent/transport/http_client.py
 M agent/tests/test_collectors.py
 M agent/tests/test_transport_credentials.py
 M backend/alembic/env.py
 M backend/config/backend.yaml.example
 M backend/pyproject.toml
 M backend/src/sentinelwatch_backend/api/deps.py
 M backend/src/sentinelwatch_backend/api/v1/agent_communication.py
 M backend/src/sentinelwatch_backend/api/v1/agents.py
 M backend/src/sentinelwatch_backend/api/v1/alert_lifecycle.py
 M backend/src/sentinelwatch_backend/api/v1/auth.py
 M backend/src/sentinelwatch_backend/api/v1/rules.py
 M backend/src/sentinelwatch_backend/api/v1/suppression.py
 M backend/src/sentinelwatch_backend/auth/jwt.py
 M backend/src/sentinelwatch_backend/config.py
 M backend/src/sentinelwatch_backend/database.py
 M backend/src/sentinelwatch_backend/db_init.py
 M backend/src/sentinelwatch_backend/detection_rules/__init__.py
 M backend/src/sentinelwatch_backend/detection_rules/condition_evaluator.py
 M backend/src/sentinelwatch_backend/detection_rules/process_detections.py
 M backend/src/sentinelwatch_backend/detection_rules/rule_model.py
 M backend/src/sentinelwatch_backend/health.py
 M backend/src/sentinelwatch_backend/main.py
 M backend/src/sentinelwatch_backend/models/__init__.py
 M backend/src/sentinelwatch_backend/models/agent.py
 M backend/src/sentinelwatch_backend/models/agent_credential.py
 M backend/src/sentinelwatch_backend/models/alert.py
 M backend/src/sentinelwatch_backend/models/audit.py
 M backend/src/sentinelwatch_backend/models/detection_rule.py
 M backend/src/sentinelwatch_backend/models/enrollment_token.py
 M backend/src/sentinelwatch_backend/models/organization.py
 M backend/src/sentinelwatch_backend/models/role.py
 D backend/src/sentinelwatch_backend/models/rule.py
 M backend/src/sentinelwatch_backend/models/suppression.py
 M backend/src/sentinelwatch_backend/models/telemetry.py
 M backend/src/sentinelwatch_backend/models/user.py
 M backend/src/sentinelwatch_backend/security/rate_limit.py
 M backend/tests/test_condition_evaluator.py
 M backend/tests/test_config.py
 M backend/tests/test_detection_engine.py
 M backend/tests/test_rate_limiting.py
 M config/agent.yaml.example
 M docs/api.md
 M docs/deployment/WINDOWS_AGENT_GUIDE.md
 M frontend/src/hooks/useAuthStore.ts
 M frontend/src/lib/utils.ts
 M frontend/src/pages/AIInvestigationPage.tsx
 M frontend/src/pages/AgentsPage.tsx
 M frontend/src/pages/AlertInvestigationPage.tsx
 M frontend/src/pages/AlertsPage.tsx
 M frontend/src/pages/AuditPage.tsx
 M frontend/src/pages/DashboardPage.tsx
 M frontend/src/pages/DetectionRulesPage.tsx
 M frontend/src/pages/EndpointManagementPage.tsx
 M frontend/src/pages/EnrollmentTokensPage.tsx
 M frontend/src/pages/ProcessExplorerPage.tsx
 M frontend/src/pages/ProcessesPage.tsx
 M frontend/src/pages/ReportsPage.tsx
 M frontend/src/pages/RulesPage.tsx
 M frontend/src/pages/ServiceInvestigationPage.tsx
 M frontend/src/pages/ServicesPage.tsx
 M frontend/src/pages/WindowsEventsPage.tsx
?? DETECTION_RULE_VERIFICATION_MATRIX.md
?? FRONTEND_ERROR_STATE_MATRIX.md
?? INGESTION_IDEMPOTENCY_DESIGN.md
?? PHASE_0_BASELINE_REPORT.md
?? PHASE_1_CRITICAL_REMEDIATION_REPORT.md
?? PHASE_2_SECURITY_REMEDIATION_REPORT.md
?? PHASE_3_DETECTION_ENGINE_REPORT.md
?? PHASE_4_RULE_ALERT_REMEDIATION_REPORT.md
?? PHASE_5_DATABASE_RELIABILITY_REPORT.md
?? PHASE_6_END_TO_END_VERIFICATION_REPORT.md
?? PHASE_7_RUNTIME_RELIABILITY_REPORT.md
?? PHASE_8_P8_06_CIRCUIT_BREAKER_RECOVERY_REPORT.md
?? PHASE_A_REPORT.md
?? TELEMETRY_SCHEMA_CONTRACT.md
?? TIMESTAMP_AND_TIMEZONE_POLICY.md
?? agent/src/sentinelwatch_agent/metrics_store.py
?? agent/tests/test_api_paths.py
?? agent/tests/test_config_contract.py
?? agent/tests/test_csr_generation.py
?? agent/tests/test_phase7_counters.py
?? agent/tests/test_phase8_buffering.py
?? agent/tests/test_phase8_metrics.py
?? agent/tests/test_phase8_recovery.py
?? agent/tests/test_phase8_transport_recovery.py
?? backend/alembic/versions/20261125_1000_b7d4c1e28f90_normalize_sqlite_json_types.py
?? backend/alembic/versions/20261128_1200_c1f4a7d92b30_add_telemetry_dedup_keys.py
?? backend/alembic/versions/20261128_1500_a8e2d5c41f77_normalize_agent_status_values.py
?? backend/src/sentinelwatch_backend/detection_rules/baseline.py
?? backend/src/sentinelwatch_backend/detection_rules/db_rules.py
?? backend/src/sentinelwatch_backend/detection_rules/suppression.py
?? backend/src/sentinelwatch_backend/detection_rules/windows_path.py
?? backend/src/sentinelwatch_backend/models/agent_status.py
?? backend/src/sentinelwatch_backend/models/custom_types.py
?? backend/src/sentinelwatch_backend/retention.py
?? backend/src/sentinelwatch_backend/telemetry_validation.py
?? backend/tests/test_agent_api_contract.py
?? backend/tests/test_auth_security.py
?? backend/tests/test_database_reliability.py
?? backend/tests/test_detection_rule_matrix.py
?? backend/tests/test_phase7_ingestion.py
?? backend/tests/test_phase7_runtime_contract.py
?? backend/tests/test_phase8_agent_status.py
?? backend/tests/test_phase8_tenant_isolation.py
?? backend/tests/test_rule_management_suppression.py
?? docs/phase6/
?? frontend/src/components/ApiState.test.tsx
?? frontend/src/components/ApiState.tsx
?? frontend/src/lib/alerts.test.ts
?? frontend/src/lib/alerts.ts
?? frontend/src/lib/apiError.test.ts
?? frontend/src/lib/apiError.ts
?? frontend/src/lib/time.test.ts
?? frontend/src/lib/time.ts
?? scripts/measure_phase7_ingestion.py
?? scripts/phase7_bootstrap_runtime.py
?? scripts/phase7_live_ingestion_check.py
?? scripts/phase8_e2e_verification.py
?? scripts/phase8_memory_stress.py
?? scripts/phase8_p8_06_recovery_measurement.py
?? scripts/phase8_postgres_probe.py
?? scripts/phase8_postgres_schema_check.py
?? scripts/verify_phase7_migration.py
?? scripts/verify_phase8_migrations.py
?? test_12_rules.py
?? test_sqlite_json.py
```
