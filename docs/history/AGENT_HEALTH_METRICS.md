# AGENT HEALTH METRICS (Phase 8, WS3)

**Date:** 2026-11-29 (implementation, tests and runtime artifact from 2026-11-28)
**Scope:** session vs lifetime transport counters, crash-safe persistence, restart behaviour and the
heartbeat health block.
**Documentation-only phase:** no source, test or configuration file was changed.

Status labels: **IMPLEMENTED**, **TESTED**, **RUNTIME VERIFIED**, **NOT TESTED**, **BLOCKED**,
**KNOWN LIMITATION**.

---

## 1. Problem being solved

Before Phase 8 the agent exposed transport counters that were reset every time the process
restarted, and the flush loop's increments were overwritten from monitor fields that were never
updated. The observable symptom was `batches_sent: 0` (and similar) in heartbeats even while
telemetry was being delivered, plus no way for an operator to distinguish "this agent has never
sent anything" from "this agent sent 50 000 records before the last service restart".

## 2. Two counter scopes — IMPLEMENTED

Source: `agent/src/sentinelwatch_agent/health.py` (`HealthMonitor`),
`agent/src/sentinelwatch_agent/metrics_store.py` (`MetricsStore`).

| Scope | Definition | Reset | Storage |
|---|---|---|---|
| **session** | Accumulated since this agent process started | On every process start (in memory) | Process memory |
| **lifetime** | Accumulated across agent restarts | Only on an explicit reset (`MetricsStore.reset_lifetime`) | `data_dir/health_metrics.json` |

Both scopes use the same counter names (`HealthMonitor._COUNTER_NAMES`, also
`metrics_store.COUNTER_NAMES`):

`batches_created`, `batches_attempted`, `batches_sent`, `batches_failed`, `batches_retried`,
`events_sent`, `events_rejected`, `records_acknowledged`, `records_dropped`,
`records_generated`, `records_attempt_failed`, `records_rejected_validation`.

> **Counter contract v2 (WP-05, 2026-12-01).** The last three names were added by WP-05 and
> `events_rejected` is now **deprecated**: it is no longer a rejection counter but an aggregate
> (`attempt-failed + validation-rejected + locally dropped`), kept for one release with unchanged
> arithmetic. The authoritative definitions, lifecycle, worked examples and invariant are in
> [`docs/phase8/wp-05-telemetry-accounting/COUNTER_SEMANTICS.md`](docs/phase8/wp-05-telemetry-accounting/COUNTER_SEMANTICS.md).
> Sections 5 and 9 below are corrected accordingly.

`record_success()` / `record_failure()`-style updates increment the session counter and mirror the
delta into lifetime state, so the two cannot drift by a code path that forgets the store.

## 3. Heartbeat payload — IMPLEMENTED

`SentinelWatchAgent._heartbeat_payload()` emits both the legacy top-level counters (session) and a
`health_metrics` block that makes the semantics explicit:

```json
{
  "queue_bytes": 0,
  "records_dropped": 0,
  "batches_sent": 0,
  "records_acknowledged": 0,
  "health_metrics": {
    "semantics": "session counters reset on agent start; lifetime counters persist",
    "counter_contract_version": 2,
    "session_started_at": "...",
    "session":  { "...": 0 },
    "lifetime": { "...": 0 },
    "accounting": {
      "generated": 0, "acknowledged": 0, "rejected_validation": 0, "dropped": 0,
      "pending": 0, "attempt_failed": 0, "unaccounted": 0, "reconciles": true
    },
    "restart_count": 1,
    "first_started_at": "...",
    "last_started_at": "...",
    "persistence": { "enabled": true, "...": "..." }
  }
}
```

Without a store (unit tests, embedded use) lifetime equals session and `persistence.enabled` is
false; the shape stays stable so consumers do not branch on presence.

## 4. Persistence design — IMPLEMENTED

`MetricsStore` (`agent/src/sentinelwatch_agent/metrics_store.py`), file
`<data_dir>/health_metrics.json` (constructed in `main.py` as
`MetricsStore(data_dir / "health_metrics.json")`):

* **Single small JSON document**, fixed schema, `STATE_VERSION = 1`; unknown keys from newer agents
  are ignored rather than trusted. The counter set grows additively: a document written before
  WP-05 lacks the three new counters and they load as `0` (accurate — they were never counted).
* **Atomic writes**: temp file in the same directory → `fsync` → `os.replace`.
* **Debounced**: at most one disk write per second unless `flush(force=True)`.
* **Crash-tolerant**: a corrupt or unreadable document is quarantined as
  `*.corrupt-<timestamp>` next to the original and a fresh state is used; startup never fails
  because of it.
* **Sanitised**: counters accept only finite non-negative integers; malformed values become 0.
* **Private**: created with `0o600` on POSIX (best effort on Windows).
* **Bounded**: the document has a fixed maximum size (a few hundred bytes).
* **Start registration**: `register_start()` increments `restart_count` and updates
  `last_started_at` before any traffic starts.

## 5. Existing runtime artifact — RUNTIME VERIFIED

Artifact: `%TEMP%/sw_phase8_e2e_x7hwe7ni/agent-data/health_metrics.json`
(written 2026-11-28T10:30:25.573993+00:00, during the Phase 8 E2E run). Exact content:

```json
{
  "version": 1,
  "first_started_at": "2026-11-28T10:29:44.827384+00:00",
  "last_started_at": "2026-11-28T10:29:44.827384+00:00",
  "updated_at": "2026-11-28T10:30:25.573993+00:00",
  "restart_count": 1,
  "counters": {
    "batches_created": 19,
    "batches_attempted": 15,
    "batches_sent": 13,
    "batches_failed": 2,
    "batches_retried": 2,
    "events_sent": 552,
    "events_rejected": 100,
    "records_acknowledged": 552,
    "records_dropped": 0
  }
}
```

Reading these values correctly:

* `restart_count: 1` with `first_started_at == last_started_at` reflects the E2E's single
  re-registration/restart of that agent data directory; the counter is durable on disk.
* `records_acknowledged` (552) equals `events_sent` (552) and `records_dropped` is 0, i.e. the
  lifetime record of accepted telemetry is complete and no buffer eviction happened.
* `events_rejected` (100) is **not** evidence of rejection under the pre-WP-05 arithmetic this file
  was written with: that counter also added every record in a failed upload attempt, and the same
  document records `batches_failed: 2`. The value therefore cannot be attributed to validation
  rejections, and it is not buffer loss (`records_dropped` is 0). WP-05 replaced the conflation with
  `records_attempt_failed`, `records_rejected_validation` and `records_dropped`. The old file is
  preserved as evidence and is not rewritten.
* `batches_attempted` (15) is lower than `batches_created` (19) because the last created batches had
  not been attempted when the file was written.

**Cross-check against the E2E artifact:** at the moment the E2E asserted recovery,
`evidence.json` recorded `lifetime_after_restart` as `batches_sent 8`,
`records_acknowledged 350`, `records_dropped 0`; the persisted file was updated later in the same
run (10:30:25) and shows the higher totals. The values therefore differ by observation time, not by
inconsistency.

## 6. Automated tests — TESTED

File: `agent/tests/test_phase8_metrics.py` (13 tests).

| Test | What it verifies |
|---|---|
| `test_missing_state_file_starts_at_zero` | Fresh data dir → zero counters, no error |
| `test_lifetime_counters_survive_store_restart` | New `MetricsStore` instance reads the same totals |
| `test_restart_count_increments_and_is_durable` | `register_start()` persists the increment |
| `test_corrupt_state_is_quarantined_and_never_blocks_startup` | Truncated/invalid JSON → quarantine, fresh state |
| `test_non_object_state_is_quarantined` | JSON that is not an object is rejected safely |
| `test_newer_state_version_keeps_known_counters` | Unknown future version handled without losing known values |
| `test_negative_and_malformed_values_cannot_corrupt_counters` | Negative/floats/strings sanitised |
| `test_state_file_is_private_on_posix` | Mode `0o600` |
| `test_concurrent_updates_are_not_lost` | Threaded updates do not drop increments |
| `test_session_counters_reset_but_lifetime_does_not` | Session reset leaves lifetime intact |
| `test_heartbeat_metrics_block_is_explicit_and_serializable` | Payload shape and JSON serialisability |
| `test_monitor_without_store_is_memory_only` | No-store mode returns session values |
| `test_reset_clears_lifetime_counters_but_keeps_identity` | Explicit reset keeps start timestamps |
| `tests/test_wp05_telemetry_accounting.py` (13 tests) | WP-05 counter contract: first-attempt delivery, retries (HTTP/network/multiple), permanent rejection, local eviction, duplicate and lost acknowledgements, restart restoration, write failure, mixed batch, legacy compatibility — see `docs/phase8/wp-05-telemetry-accounting/ACCOUNTING_TEST_MATRIX.md` |

Part of the agent suite recorded as **180 passed** in
`PHASE_8_P8_06_CIRCUIT_BREAKER_RECOVERY_REPORT.md` §6 (2026-11-28). Re-run for WP-05 on
2026-12-01 with `agent/.venv` (Python 3.12.10): **193 passed** — the 180 above plus the 13 WP-05
tests.

## 7. Limitations — KNOWN LIMITATION

1. **Single restart exercised at runtime.** Multi-restart sequences and crash-during-write are
   covered by tests, not by an observed runtime sequence beyond `restart_count: 1`.
2. **No disk-full / read-only data directory test.** Quarantine covers corrupt content, not an
   unwritable directory.
3. **Debounce window.** Up to 1 s of increments can be lost on a hard kill (`SIGKILL`/power loss),
   by design; the state is not fsync-ed per batch.
4. **`updated_at` is the last write, not the last counter change.**
5. **Lifetime reset is only via explicit API**; there is no operator-facing CLI for it in this
   phase.
6. **PostgreSQL/server-side consumption** of the lifetime block was verified only through the E2E
   heartbeat and alert/telemetry checks, not by a dedicated dashboard test.
7. **Records buffered at process exit** are neither delivered nor counted as a terminal outcome
   (`COUNTER_SEMANTICS.md` §9.2). Pre-existing behaviour, unchanged by WP-05.
8. **No live agent restart emitted the v2 counters.** Restoration is verified against the real
   `MetricsStore` in tests, not by restarting an enrolled agent under load.

## 8. Status summary

| Aspect | Status |
|---|---|
| Session vs lifetime counters, shared counter set | IMPLEMENTED |
| Atomic, debounced, quarantined persistence + restart count | IMPLEMENTED, TESTED |
| Heartbeat `health_metrics` block with explicit semantics | IMPLEMENTED, TESTED |
| Real persisted counters after an E2E run | RUNTIME VERIFIED (artifact above) |
| Multi-restart / crash / disk-full runtime behaviour | NOT TESTED |
| Counter contract v2 (`records_generated` / `records_acknowledged` / `records_rejected_validation` / `records_dropped` / pending) | IMPLEMENTED, TESTED |
| `events_rejected` deprecated aggregate with documented migration | IMPLEMENTED (kept for one release) |

## 9. Accounting identity (WP-05)

At quiescence (no upload in flight):

```
records_generated == records_acknowledged + records_rejected_validation
                     + records_dropped + queue_depth (pending)
```

`records_attempt_failed` is attempt-level (a record can be counted once per failed attempt) and is
excluded from the sum. `health_metrics.accounting` publishes this check (`unaccounted`,
`reconciles`). See `docs/phase8/wp-05-telemetry-accounting/COUNTER_SEMANTICS.md`.
