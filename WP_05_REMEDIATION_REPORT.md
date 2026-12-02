# WP-05 — TELEMETRY COUNTER SEMANTICS AND ACCURATE DELIVERY ACCOUNTING (SW-005)

**Authorization:** APPROVED — WP-05 only
**Date:** 2026-12-01
**Branch / HEAD:** `main` @ `e3cce92d24a7aa4550ffd175d6da959f349b3816` (unchanged, nothing committed)

| Finding | Severity | Status |
|---|---|---|
| **SW-005** `events_rejected` conflates retried-then-delivered records with permanent rejections | MEDIUM | **FIXED AND VERIFIED** |
| **SW-503** no health-counter contract in the schema documentation | LOW | **FIXED** (documentation) |
| **SW-504** `AGENT_HEALTH_METRICS.md` misdescribes `events_rejected` | LOW | **FIXED** (documentation) |

---

## 1. Root cause

One counter served three unrelated outcomes. `HealthMonitor` had exactly one “bad news” bucket:

```python
def record_batch_failed(self, event_count, retry=True):
    self._bump(batches_failed=1, events_rejected=event_count, batches_retried=1 if retry else 0)

def record_queue_overflow(self, dropped_records):
    self._bump(events_rejected=dropped_records, records_dropped=dropped_records)
```

Therefore:

1. **A temporary failure looked like permanent rejection.** A 100-record batch that hit HTTP 500,
   was requeued and later delivered contributed `events_rejected +100` — permanent — and
   `records_acknowledged +100` — delivered. P8-07 scenario D shows the exact state:
   `events_rejected: 100`, `records_acknowledged: 0`, `records_dropped: 0` for records that were
   subsequently delivered.
2. **Delivery was under-counted after a lost acknowledgement.** `_send_batch` parsed the backend's
   `duplicates` count and only logged it. If the backend stored a batch but the 2xx response was
   lost, the retry answered `{accepted: 0, duplicates: 100}`, and `records_acknowledged` advanced by
   0 even though all 100 records were stored.
3. **Documentation contradicted the code.** `AGENT_HEALTH_METRICS.md` §5 read the E2E artifact's
   `events_rejected: 100` as “server-side validation rejections”, although the same artifact records
   `batches_failed: 2`; under the old arithmetic those rejections are indistinguishable from
   records in failed attempts (SW-504).

No telemetry was lost by this defect — `records_dropped` remained the honest local-loss counter. It
was a metric-contract defect that made an outage look like data rejection.

## 2. Files changed

| File | Change |
|---|---|
| `agent/src/sentinelwatch_agent/health.py` | `records_generated`, `records_attempt_failed`, `records_rejected_validation`; `record_batch_sent` now takes `duplicate_count` + `ack_key` and counts `accepted + duplicates` as acknowledged; bounded ack history so a repeated ack is a no-op; `get_accounting_summary()`; `counter_contract_version` + `accounting` in the heartbeat block; `HealthMetrics` fields |
| `agent/src/sentinelwatch_agent/models/health.py` | new `AgentHealth` fields; `events_rejected` description marked DEPRECATED with its composition; `records_acknowledged` re-described |
| `agent/src/sentinelwatch_agent/metrics_store.py` | three counters added to `COUNTER_NAMES` (additive; `STATE_VERSION` stays 1, absent keys load as 0) |
| `agent/src/sentinelwatch_agent/main.py` | `_on_collector_result` records `records_generated`; `_send_batch` passes `duplicates` and a stable `_batch_ack_key`; docstring corrected |
| `agent/tests/test_phase7_counters.py` | expectations updated for the new counter set and for `accepted + duplicates` acknowledgement; the deprecated aggregate is asserted unchanged |
| `agent/tests/test_wp05_telemetry_accounting.py` | **new** — 13 accounting tests |
| `docs/phase8/wp-05-telemetry-accounting/COUNTER_SEMANTICS.md` | **new** — authoritative contract |
| `docs/phase8/wp-05-telemetry-accounting/ACCOUNTING_TEST_MATRIX.md` | **new** — per-scenario results |
| `AGENT_HEALTH_METRICS.md` | counter list, payload sample, corrected `events_rejected` reading, tests, limits, new §9 identity |
| `TELEMETRY_SCHEMA_CONTRACT.md` | rejection/duplicate wording; new §6 delivery-counter contract |
| `SENTINELWATCH_MASTER_DEFECT_REGISTER.md` | SW-005 → FIXED AND VERIFIED; SW-503/SW-504 → FIXED; §2.4, §2.5 corrected |

**No backend source, migration, schema, configuration or frontend file was modified.** No queue
bound, retry policy, circuit-breaker setting or deduplication logic was touched.

## 3. The contract implemented

### 3.1 New counters

| Counter | Kind | Meaning |
|---|---|---|
| `records_generated` | unique | records produced by a collector and accepted into a bounded buffer |
| `records_acknowledged` | unique, terminal | records the backend confirmed stored (`accepted + duplicates`) |
| `records_rejected_validation` | unique, terminal | records permanently rejected by backend validation |
| `records_dropped` | unique, terminal | records evicted locally by the bounded buffer (unchanged meaning) |
| `records_attempt_failed` | attempt-level | records in a batch whose upload attempt failed and was requeued; may still be delivered |
| `queue_depth` | gauge | records buffered right now (pending) |

`events_sent` keeps its old meaning (records newly persisted, i.e. `accepted`).

### 3.2 Invariant

```
records_generated == records_acknowledged + records_rejected_validation
                     + records_dropped + pending (queue_depth)
```

published as `health_metrics.accounting` with `unaccounted` and `reconciles`. It holds at
quiescence; `unaccounted` is negative only while an upload is in flight. `records_attempt_failed` is
reported next to it and is **never** summed in.

### 3.3 Duplicate and lost acknowledgements

`_send_batch` derives `"<type>:<min-seq>-<max-seq>"`. `HealthMonitor` keeps a bounded set
(2048 entries) of acknowledged keys; a repeated ack is logged
(`duplicate_batch_acknowledgement_ignored`) and ignored. A retry after a lost response returns
`duplicates`, which are counted as acknowledged **once** and never as new ingestions, so
`events_sent` cannot be inflated while `records_acknowledged` still reflects delivery.

### 3.4 Compatibility

* Legacy nine counter names, positions and `events_sent`/batch arithmetic unchanged.
* `events_rejected` kept for one release with its **old arithmetic**:
  `= records_attempt_failed + records_rejected_validation + records_dropped` (per increment since
  upgrading), documented as deprecated in the model, `AGENT_HEALTH_METRICS.md`, `COUNTER_SEMANTICS.md`
  and the register.
* Persisted state: `STATE_VERSION = 1`; new counters are additive, so pre-WP-05 files load the new
  keys as 0 rather than failing or being quarantined. Historical `events_rejected` values are
  preserved, never rewritten; the v2-identity applies to increments after the upgrade on such a file.
* Downgrade drops the unknown counters on rewrite and keeps the known ones; no corruption path.
* Heartbeat gains `counter_contract_version: 2` and `accounting`; nothing was removed.

### 3.5 Deliberate non-changes

* **No backend edit.** `GET /agent/v1/agents/{id}/health` still returns the legacy fields; the new
  counters travel inside the heartbeat `health` document. Extending that response is an additive
  backend API change and needs separate approval.
* `backend/src/sentinelwatch_backend/models/health.py` is an **unused duplicate** health model (no
  import sites in `backend/src`) that still contains the old `record_batch_failed → _events_rejected`
  arithmetic. Backend changes were out of scope; recorded as follow-up.
* `records_dropped_overflow` was **not** added as an alias — `records_dropped` already is that
  number, and two names for one number is how double counting starts. Deviation stated in
  `COUNTER_SEMANTICS.md` §10.
* Records still buffered at process exit remain undelivered and uncounted as terminal (pre-existing
  `MultiTelemetryBatcher.stop()` behaviour), documented rather than silently “fixed” in a counter
  package.

## 4. Tests and actual results

| Command | Result |
|---|---|
| `cd agent && ./.venv/Scripts/python.exe -m pytest -q tests/test_wp05_telemetry_accounting.py tests/test_phase7_counters.py tests/test_health.py tests/test_phase8_metrics.py` | **55 passed, 1 failed** — the failure was my own fixture for scenario 10 (a directory at the state path is quarantined by rename, so the write succeeded); fixture fixed to block the parent path |
| `cd agent && ./.venv/Scripts/python.exe -m pytest -q` | **PASS — 193 passed in 6.21s**, `AGENT_PYTEST_EXIT=0` (180 before WP-05 + 13 new) |
| `cd backend && ./.venv/Scripts/python.exe -m pytest -q tests/test_phase7_ingestion.py` | **PASS — 27 passed**, 1 unrelated `StarletteDeprecationWarning`, `BACKEND_PYTEST_EXIT=0` |
| Baseline full agent suite before any edit | **180 passed in 8.00s** |
| frontend `npx vitest run` / `npx tsc --noEmit` / `npm run build` | **not run — not applicable**: no frontend file changed (the only reference is an unused TypeScript field `events_rejected` in `EndpointManagementPage.tsx`) |
| `npm run lint` | not run — no ESLint configuration exists (unchanged from WP-01…WP-04) |

Required scenarios, all **PASS** (details and asserted values in
`docs/phase8/wp-05-telemetry-accounting/ACCOUNTING_TEST_MATRIX.md`):

| # | Scenario | Test | Reconciled outcome |
|---|---|---|---|
| 1 | Successful first attempt | `test_successful_first_attempt_delivery` | generated 10 = acked 10 |
| 2 | HTTP 500 then success | `test_http_500_then_successful_retry_is_not_a_rejection` | 8 = 8, attempt_failed 8, rejected 0 |
| 3 | Network failure then success | `test_network_failure_then_successful_retry` | 5 = 5, attempt_failed 5 |
| 4 | Multiple retry failures then success | `test_multiple_retry_failures_then_delivery` | 4 = 4, attempt_failed 12, batches_failed 3 |
| 5 | Permanent rejection | `test_permanent_validation_rejection_is_terminal` | 4 = rejected 4, acked 0 |
| 6 | Local buffer eviction | `test_local_buffer_eviction_is_a_local_drop` | 5 = dropped 3 + pending 2 |
| 7 | Duplicate acknowledgement | `test_duplicate_acknowledgement_does_not_inflate_delivery` | 150 = acked 150, batches_sent 2 for 3 acks |
| 8 | Ack lost after ingestion | `test_lost_acknowledgement_is_recovered_by_the_duplicate_count` | 100 = acked 100, events_sent 0 |
| 9 | Restart restoration | `test_restart_restores_lifetime_counters_and_resets_session` | session 0; lifetime 9/6/1/2; restart_count 2 |
| 10 | Counter persistence failure | `test_persistence_failure_is_surfaced_and_does_not_fake_durability` | flush false, error surfaced, no fake durability |
| 11 | Mixed success + failure batch | `test_mixed_batch_splits_accepted_and_rejected` | 100 = acked 60 + rejected 40 |
| 12 | Dashboard/metrics compatibility | `test_legacy_metrics_contract_remains_compatible` | legacy keys + aggregate preserved, contract v2 |
| — | Generated wiring | `test_collector_records_are_counted_as_generated` | 3 = pending 3 |

## 5. Security and data-integrity implications

* No delivery, authentication, authorization, tenant or deduplication path changed; this package
  edits counters and documentation only.
* A temporarily failing endpoint can no longer be reported as permanently rejecting data, and a lost
  acknowledgement can no longer hide successful delivery.
* Duplicate acknowledgements cannot inflate `batches_sent`/`records_acknowledged`; `events_sent`
  remains “new rows written”, so ingestion volume cannot be overstated.
* Counter write failures are reported (`persistence.last_flush_ok=false`) instead of silently
  pretending durability.

## 6. Remaining limitations

1. **No live agent run emitted the v2 counters.** Verification uses the real `HealthMonitor`,
   `MetricsStore`, `TelemetryBatcher` and `SentinelWatchAgent._send_batch`, not an enrolled agent
   restarted under load.
2. **In-flight window:** `unaccounted` is negative between the flush and the ack; the heartbeat is
   normally computed outside that window.
3. **Records buffered at process exit** are neither delivered nor counted as terminal (pre-existing).
4. **Hard kill** can lose ≤1 s of counter increments (debounced store, by design).
5. **`batches_attempted` is flush-level**, not wire-level; the HTTP layer's internal retries are not
   visible and were deliberately not redefined.
6. **Backend API unchanged:** the new counters are only in the heartbeat document; extending
   `/agent/v1/agents/{id}/health` needs backend approval.
7. **Unused backend duplicate model** (`backend/src/sentinelwatch_backend/models/health.py`) still
   encodes the old aggregation; untouched by scope.
8. **Historical files:** on a pre-WP-05 `health_metrics.json`, the v2 identity holds for increments
   after the upgrade, not for the preserved historical `events_rejected` total.

## 7. Scope confirmation

WP-06…WP-10 untouched. SW-002 not touched. No unrelated agent, frontend or backend functionality was
modified — explicitly no change to queue bounds, retry/backoff policy, circuit breaker, ingestion
validation or deduplication. No dashboard redesign. No commit, push, deploy or submission; no
`git reset`, `clean`, `checkout` or `restore`. WP-01…WP-04 work and reports are preserved.

## 8. Git preservation

| Snapshot | Entries | Breakdown |
|---|---|---|
| Before WP-05 | 167 | 72 modified, 94 untracked, 1 deleted |
| After WP-05 (incl. this report) | 169 | 72 modified, 96 untracked, 1 deleted |

Additions are new untracked files only: `agent/tests/test_wp05_telemetry_accounting.py` and this
report (+2 `??`). The two `docs/phase8/wp-05-telemetry-accounting/` files live inside the already
untracked `docs/phase8/` tree, so they add no new status entry. The five edited files were already
modified/untracked before WP-05; no tracked file outside those was touched.

**Classification:** **SW-005 FIXED AND VERIFIED** — the counter contract is implemented, all twelve
required accounting scenarios reconcile in passing tests, restart restoration and write-failure
handling are tested, and legacy consumers keep their keys and arithmetic with a documented
deprecation. **SW-503 / SW-504 FIXED** (documentation). Not verified: a live enrolled-agent run
emitting the new counters, and any backend API exposure of them (separate approval).

STOP — WP-05 complete; WP-06 not started.
