# WP-05 accounting test matrix

**File under test:** `agent/tests/test_wp05_telemetry_accounting.py`
**Code under test:** `HealthMonitor` (session + real `MetricsStore` lifetime), real
`TelemetryBatcher` (eviction), `SentinelWatchAgent._send_batch` / `_on_collector_result` with fakes
for the HTTP transport and the multi-batcher.
**Run:** `cd agent && ./.venv/Scripts/python.exe -m pytest -q` → **193 passed in 6.21s**
(`AGENT_PYTEST_EXIT=0`); the 13 tests below are the `test_wp05_telemetry_accounting.py` block, all
passed in that run.
**Reconciliation rule asserted by every scenario:**
`records_generated == records_acknowledged + records_rejected_validation + records_dropped + pending`
(and `accounting.reconciles is True`, `accounting.unaccounted == 0`) once no send is in flight.
`records_attempt_failed` is checked separately because it is attempt-level.

| # | Required scenario | Test | Setup | Expected counters | Actual (asserted values) | Result |
|---|---|---|---|---|---|---|
| 1 | Successful first-attempt delivery | `test_successful_first_attempt_delivery` | 10 generated; ack `accepted 10` | acked 10, rejected 0, dropped 0, attempt_failed 0, pending 0 | acked 10, events_sent 10, batches_attempted/sent 1/1, no requeue | **PASS** |
| 2 | Temporary HTTP 500 then successful retry | `test_http_500_then_successful_retry_is_not_a_rejection` | 8 generated; error, then `accepted 8` | acked 8, attempt_failed 8, rejected 0, dropped 0 | acked 8, attempt_failed 8, batches_failed 1, retried 1, requeued `[('process', 8)]`, `events_rejected 8` (deprecated aggregate only) | **PASS** |
| 3 | Network failure then successful retry | `test_network_failure_then_successful_retry` | 5 generated; `ClientConnectorError`, then `accepted 5` | acked 5, attempt_failed 5, rejected 0 | as expected, `pending 0` | **PASS** |
| 4 | Multiple retry failures then delivery | `test_multiple_retry_failures_then_delivery` | 4 generated; HTTP 500, 503, timeout, then `accepted 4` | acked 4, attempt_failed 12, batches_failed 3, retried 3 | `[False, False, False, True]`; acked 4, attempt_failed 12, batches_attempted 4 | **PASS** |
| 5 | Permanent rejection | `test_permanent_validation_rejection_is_terminal` | 4 generated; ack `accepted 0, rejected 4` | rejected_validation 4, acked 0, dropped 0 | rejected_validation 4, events_sent 0, attempt_failed 0, no requeue | **PASS** |
| 6 | Local buffer eviction | `test_local_buffer_eviction_is_a_local_drop` | real `TelemetryBatcher(max_pending_records=2)`, 5 adds | dropped 3, pending 2 | `add()` returned 3, batcher `records_dropped` 3, health `records_dropped` 3, acked 0, rejected 0, `reconciles True` | **PASS** |
| 7 | Duplicate acknowledgement | `test_duplicate_acknowledgement_does_not_inflate_delivery` | 150 generated; ack `duplicates 100` twice (same key), then `duplicates 50` (new key) | acked 150, batches_sent 2, no inflation | acked 150, batches_sent 2, events_sent 0, rejected 0 | **PASS** |
| 8 | Backend ack lost after successful ingestion | `test_lost_acknowledgement_is_recovered_by_the_duplicate_count` | 100 generated; timeout, then ack `duplicates 100` | acked 100, attempt_failed 100, events_sent 0 | acked 100, attempt_failed 100, batches_sent 1, rejected 0 | **PASS** |
| 9 | Process restart and counter restoration | `test_restart_restores_lifetime_counters_and_resets_session` | real store: generated 9, acked 6, rejected 1, dropped 2; new store on same path | session all 0; lifetime 9/6/1/2; lifetime identity holds; `restart_count 2` | as expected | **PASS** |
| 10 | Counter persistence failure | `test_persistence_failure_is_surfaced_and_does_not_fake_durability` | data dir path blocked by a file; `flush(force=True)` | `flush False`, `last_flush_ok False`, `last_error` set; session/lifetime in memory correct; fresh read 0 | as expected (see note) | **PASS** |
| 11 | Batch with successful and failed records | `test_mixed_batch_splits_accepted_and_rejected` | 100 generated; ack `accepted 60, rejected 40` | acked 60, rejected 40 | acked 60, events_sent 60, rejected_validation 40, attempt_failed 0 | **PASS** |
| 12 | Existing dashboard / metrics compatibility | `test_legacy_metrics_contract_remains_compatible` | 9 generated; 1 ack (5/1), 1 failed attempt (2), 1 overflow, pending 2 | legacy keys present in top level + session + lifetime; `events_rejected == 1+2+1`; contract version 2 | all legacy keys present, aggregate 4, `accounting.unaccounted 0`, payload `json.dumps` OK | **PASS** |
| — | Wiring: generated records | `test_collector_records_are_counted_as_generated` | `_on_collector_result` with 3 records | generated 3, pending 3, acked 0 | as expected after `_sync_transport_counters()` | **PASS** |

## Notes on the recorded run

* **First execution of scenario 10 failed** (`1 failed, 55 passed`): creating a *directory* at the
  state-file path does not block the write, because `MetricsStore._load` quarantines the unusable
  path by renaming it aside (on Windows the directory rename succeeds), after which the atomic write
  finds the name free. The fixture now blocks the **parent** path with a regular file, so
  `path.parent.mkdir()` and `os.replace()` both raise `OSError`; the write failure is real and
  surfaced. The full suite was re-run after that fixture change: 193 passed.
* Scenario 10 deliberately asserts that a fresh `MetricsStore` on the same unusable path reads
  `records_acknowledged == 0`: a failed write must not be reported as durable.
* Fakes model **outcomes**, not buffer contents: `FakeBatcher.requeue()` records the call without
  restoring records to a buffer. Real eviction/requeue accounting is covered by scenario 6 against a
  real `TelemetryBatcher`, and the shutdown/pending gap is documented in `COUNTER_SEMANTICS.md` §9.

## Suites run for this package

| Command | Result |
|---|---|
| `cd agent && ./.venv/Scripts/python.exe -m pytest -q tests/test_wp05_telemetry_accounting.py tests/test_phase7_counters.py tests/test_health.py tests/test_phase8_metrics.py` | 55 passed / 1 failed (scenario 10 fixture) → fixture fixed |
| `cd agent && ./.venv/Scripts/python.exe -m pytest -q` | **193 passed in 6.21s**, exit 0 (180 before WP-05 + 13 new) |
| `cd backend && ./.venv/Scripts/python.exe -m pytest -q tests/test_phase7_ingestion.py` | **27 passed**, 1 unrelated `StarletteDeprecationWarning` (HTTP_413 constant), exit 0 |
| frontend `npx vitest run`, `npx tsc --noEmit`, `npm run build` | not run — no frontend file changed; the only frontend reference to these counters is a TypeScript interface field (`EndpointManagementPage.tsx` `events_rejected`), unchanged and unused for rendering |
