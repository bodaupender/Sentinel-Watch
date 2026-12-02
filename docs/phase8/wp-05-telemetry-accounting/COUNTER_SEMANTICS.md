# Telemetry counter semantics and delivery accounting (WP-05)

**Package:** WP-05 — telemetry counter semantics and accurate delivery accounting
**Findings:** SW-005 (fixed here), SW-503 / SW-504 (documentation)
**Date:** 2026-12-01
**Source of truth:** `agent/src/sentinelwatch_agent/health.py` (`HealthMonitor`),
`agent/src/sentinelwatch_agent/main.py` (`_on_collector_result`, `_send_batch`),
`agent/src/sentinelwatch_agent/transport/batching.py` (`TelemetryBatcher`),
`agent/src/sentinelwatch_agent/metrics_store.py` (`MetricsStore`).

Status labels: **IMPLEMENTED**, **TESTED**, **PARTIAL**, **NOT TESTED**, **UNCHANGED**.

---

## 1. The defect this contract replaces

Before WP-05 a failed upload was recorded as rejection:

```python
def record_batch_failed(self, event_count, retry=True):
    self._bump(batches_failed=1, events_rejected=event_count, batches_retried=1 if retry else 0)
```

A batch of 100 records that hit HTTP 500 and was requeued therefore added 100 to
`events_rejected` — the same counter a permanently invalid record incremented. When the retry later
succeeded, `records_acknowledged` advanced by 100 but `events_rejected` stayed at 100. P8-07
scenario D (`docs/phase8/p8-07-stress-evidence/runs/20261129T023652Z-e3cce92/scenario-d-restart.json`)
showed exactly that: `events_rejected: 100`, `records_acknowledged: 0`, `records_dropped: 0` for a
batch that was later delivered. The counter was not data loss; it was three unrelated outcomes
sharing one name.

The same code path also ignored the backend's `duplicates` count entirely, so a retry whose first
acknowledgement was lost (the backend had already stored the records) advanced
`records_acknowledged` by 0 even though the records **were** stored.

## 2. Counter scopes

Every counter exists twice, with identical names and identical arithmetic:

| Scope | Meaning | Reset | Storage |
|---|---|---|---|
| **session** | accumulated since this agent process started | every process start | process memory |
| **lifetime** | accumulated across agent restarts | only an explicit `MetricsStore.reset()` | `<data_dir>/health_metrics.json` |

`HealthMonitor._bump()` increments the session field and mirrors the same delta into the store, so
the two cannot drift through a code path that forgets one of them.

## 3. Counter table

“Terminal” means the count is part of the delivered/rejected/dropped partition. “Attempt-level”
means a record can be counted more than once and must not be added to a partition.

| Counter | Unit | Kind | Increment site | Meaning |
|---|---|---|---|---|
| `records_generated` | records | unique, terminal partition input | `main._on_collector_result` → `HealthMonitor.record_records_generated` | records produced by a collector and accepted into a bounded buffer |
| `queue_depth` | records | gauge (not cumulative) | `main._sync_transport_counters` from `MultiTelemetryBatcher.total_buffered_records()` | records buffered **right now** (also in the top-level heartbeat) |
| `queue_bytes` | bytes | gauge | same | approximate buffered payload size |
| `records_acknowledged` | records | unique, **terminal** | `HealthMonitor.record_batch_sent` | records the backend confirmed as stored: `accepted + duplicates` for each acknowledged batch |
| `records_rejected_validation` | records | unique, **terminal** | `record_batch_sent` | records permanently rejected by backend validation (`rejected` in the ack); never retried |
| `records_dropped` | records | unique, **terminal** | `record_queue_overflow` ← `_on_collector_result` / `_send_batch` requeue overflow | records evicted locally by the bounded buffer (drop-oldest), i.e. local loss |
| `records_attempt_failed` | records × attempts | **attempt-level** | `record_batch_failed` | records contained in a batch whose upload attempt failed and was requeued; may still be delivered |
| `batches_created` | batches | attempt-level | diff of batcher `batches_created` in `_sync_transport_counters` | chunks produced by the batchers |
| `batches_attempted` | batches | attempt-level | `_send_batch` | one `_send_batch` call. The HTTP layer may itself retry a wire request up to `backend.max_retries` times inside one attempt, so this is a **flush-level**, not wire-level, count |
| `batches_sent` | batches | attempt-level | `record_batch_sent` | batches the backend acknowledged with a 2xx response |
| `batches_failed` | batches | attempt-level | `record_batch_failed` | `_send_batch` calls that did not receive a 2xx |
| `batches_retried` | batches | attempt-level | `record_batch_failed` | failed batches requeued for another attempt |
| `events_sent` | records | attempt-level | `record_batch_sent` | records **newly persisted** by the backend (`accepted`). Meaning unchanged from before WP-05 |
| `events_rejected` | records | **DEPRECATED aggregate** | `record_batch_failed`, `record_batch_sent`, `record_queue_overflow` | see §8 — kept for one release with unchanged arithmetic |

Deliberately **not** introduced: `records_dropped_overflow`. The roadmap sketch proposed it as a new
name for the bound-eviction count, but `records_dropped` already is exactly that number; a second
name would be an alias that invites double counting. See §10.

## 4. Lifecycle of one record

1. **Collected.** A collector returns records; `main._on_collector_result` hands each one to
   `MultiTelemetryBatcher.add_record()`. `records_generated += len(result.records)` — once per
   record, before any outcome is known.
2. **Buffered.** `TelemetryBatcher.add()` enforces `max_pending_records` **and** `max_pending_bytes`.
   If a limit is exceeded the **oldest** records are evicted; `add()` returns the number evicted and
   the caller adds it to `records_dropped`. The evicted record is terminal (local loss) and is never
   sent.
3. **Batched.** `flush()` cuts at most `max_batch_size` records into a `TelemetryBatch` and the
   batcher's own `batches_created` increments; `_sync_transport_counters()` mirrors the delta.
4. **Attempted.** `_send_batch()` increments `batches_attempted`, serialises once and calls the HTTP
   client. Inside that call the transport applies its own retries, backoff and circuit breaker.
5. **Failed attempt.** No 2xx → the whole batch is requeued (`requeue()`, ahead of newer records),
   `batches_failed += 1`, `batches_retried += 1`, `records_attempt_failed += len(batch.records)`.
   Requeueing is bounded; any eviction it causes is added to `records_dropped` as in step 2. The
   record is **pending again** and its terminal outcome is still unknown.
6. **Acknowledged.** 2xx with `{accepted, rejected, duplicates}`:
   * `records_acknowledged += accepted + duplicates`;
   * `records_rejected_validation += rejected`;
   * `events_sent += accepted`;
   * `batches_sent += 1`.
   The record is now terminal (acknowledged or permanently rejected).
7. **Persisted.** Each delta is mirrored into `MetricsStore`, written atomically at most once per
   second and forced on graceful shutdown.

## 5. The accounting identity

At any observation point:

```
records_generated
    == records_acknowledged
     + records_rejected_validation
     + records_dropped
     + queue_depth (pending)
```

This is exposed in the heartbeat as `health_metrics.accounting`:

```json
"accounting": {
  "generated": 150, "acknowledged": 145, "rejected_validation": 2,
  "dropped": 1, "pending": 2, "attempt_failed": 300,
  "unaccounted": 0, "reconciles": true
}
```

* `unaccounted` is `generated − (terminal + pending)`. It is **0 at quiescence** and **negative while
  a batch is in flight** (the records left the buffer but have no outcome yet).
* `attempt_failed` is reported alongside but excluded from the sum: it is attempt-level. A batch
  that fails three times before succeeding contributes 3 × its size here and its size once to
  `records_acknowledged`.
* `records_dropped` and `records_rejected_validation` are separate names for separate causes: local
  loss versus backend refusal. Neither implies the other.
* The identity is per agent, not per telemetry type. Batchers share one `HealthMonitor`.

## 6. Duplicate acknowledgements and lost acknowledgements

`record_batch_sent` accepts `duplicate_count` and an optional `ack_key`
(`"<type>:<min-sequence>-<max-sequence>"`, built by `main._batch_ack_key`). A repeated ack for a key
that is already in the bounded history (`_ACK_HISTORY_LIMIT = 2048`) is logged and **ignored**.

| Situation | Backend answer | Counter effect |
|---|---|---|
| first attempt succeeds | `accepted: 100` | `acknowledged +100`, `events_sent +100` |
| ack lost after ingestion; retry reaches the stored rows | `duplicates: 100` | `acknowledged +100`, `events_sent +0`, plus `attempt_failed +100` from the failed attempt |
| the same ack is processed twice (same `ack_key`) | identical payload | second call ignored: `batches_sent` and `acknowledged` unchanged |
| a genuinely new batch that happens to be all duplicates | `duplicates: 50`, new key | `acknowledged +50` |
| mixed batch | `accepted: 60, rejected: 40` | `acknowledged +60`, `rejected_validation +40` |
| duplicate rows inside one batch | `accepted: 1, duplicates: 1` for 2 records | `acknowledged +2` — the batch's records are all accounted for |

Counting `duplicates` as acknowledged is what makes a lost ack reconcile: the records are stored, the
agent simply never learned it on the first attempt. Counting them as **new** ingestion would inflate
`events_sent`, which is why `events_sent` stays at `accepted`.

## 7. Restart and persistence

* `MetricsStore` keeps one small JSON document, `STATE_VERSION = 1`, atomic write
  (temp → `fsync` → `os.replace`), `0o600` where the OS supports it, corrupt files quarantined.
* On start, `HealthMonitor(metrics_store=...)` calls `register_start()`: `restart_count += 1`,
  `last_started_at` updated, then a forced flush.
* Session counters start at 0; lifetime counters are reloaded. The identity in §5 holds for the
  lifetime counters when nothing was pending at the previous stop.
* **Write failure is surfaced, not hidden.** `flush()` returns `False`, `status()["last_flush_ok"]`
  is `false`, `status()["last_error"]` names the error, and the heartbeat reports it under
  `health_metrics.persistence`. In-memory counters stay correct; durability is not claimed. Test 10
  asserts exactly this.

## 8. Compatibility and migration

**What is unchanged (verified by test 12):**

* The nine legacy counter names still exist with the same names in the heartbeat top level,
  `health_metrics.session` and `health_metrics.lifetime`.
* `events_sent` still means “records newly persisted by the backend”.
* `batches_attempted/sent/failed/retried` arithmetic is unchanged.
* `records_dropped` still means local buffer eviction.
* `events_rejected` keeps its **old arithmetic** for one release:
  `= records_attempt_failed + records_rejected_validation + records_dropped` (per increment after
  upgrading — see the caveat below). It is documented as deprecated in the model descriptions, here,
  and in `AGENT_HEALTH_METRICS.md`, and consumers should move to the specific counters.
* The persisted document keeps `STATE_VERSION = 1`. The new counters are additive: a file written by
  an older agent lacks those keys and they load as `0`, which is accurate (“never counted”).

**Caveat — historic totals.** A `health_metrics.json` written before WP-05 contains an
`events_rejected` produced by the old conflation. After upgrading, that value is preserved (it is not
silently rewritten), while `records_attempt_failed` / `records_rejected_validation` /
`records_dropped` start at 0. The identity in §8 therefore holds for **increments since the upgrade**
on a pre-existing file; it holds for the whole lifetime on a fresh data directory. The heartbeat
exposes `health_metrics.counter_contract_version = 2` so a consumer can tell which contract produced
the numbers.

**Downgrade.** An older agent reading a new file keeps the counters it knows and drops the unknown
ones on the next rewrite, and logs `metrics_state_newer_version` only for a *higher* version (it
stays 1). A rollback therefore loses the new counters but never corrupts the document.

## 9. Known limits (documented, not fixed here)

1. **In-flight window.** Between the flush removing a batch from the buffer and its ack, the records
   are neither pending nor terminal; `unaccounted` is negative. The heartbeat is normally computed
   between flush iterations.
2. **Records buffered at process exit.** `MultiTelemetryBatcher.stop()` (with `auto_flush=False`)
   does not deliver the remaining buffer. Those records are counted as `records_generated` and are
   neither acknowledged, rejected nor dropped. This is **pre-existing behaviour** (unchanged by
   WP-05); the last published `queue_depth` shows them. They are not counted as a terminal outcome
   because this package deliberately does not add a shutdown-drain or shutdown-drop path.
3. **Hard kill.** The store is debounced (≤ 1 write/s, forced on graceful shutdown), so up to one
   second of increments can be lost on `SIGKILL`/power loss. By design, unchanged.
4. **Unknown collector name.** If a collector name did not match a batcher, its records would be
   counted as generated and then discarded by `MultiTelemetryBatcher.add_record` (which logs
   `unknown_telemetry_type`). Not reachable with the four collectors
   (`process`, `service`, `startup`, `eventlog`).
5. **Wire-level attempts are not counted.** `batches_attempted` counts `_send_batch` calls; the
   transport's internal retries (`backend.max_retries`) are invisible. A future counter could expose
   them, but changing `batches_attempted` to wire-level would silently change its meaning.
6. **Backend API not extended.** `GET /agent/v1/agents/{id}/health` (`AgentHealthResponse` in
   `backend/src/sentinelwatch_agent.../agent_communication.py`) still returns the legacy fields only.
   The new counters travel inside the heartbeat `health` document and its `health_metrics` block.
   Extending that response is additive but is a backend API change and was outside this package's
   approval (`STOP and report` rule), so it is listed as follow-up.
7. **Unused backend duplicate.** `backend/src/sentinelwatch_backend/models/health.py` contains its
   own `AgentHealth` / `HealthMonitor` with the old `record_batch_failed → _events_rejected`
   arithmetic. Nothing in `backend/src` imports that module (verified: zero import sites), and
   ingestion does not use it. It is therefore untouched — changing backend code is outside WP-05 —
   and recorded as follow-up.
8. **No live agent run emitting the new counters.** Verification is by unit/integration tests against
   the real `HealthMonitor`, `MetricsStore`, `TelemetryBatcher` and `SentinelWatchAgent._send_batch`.
   No enrolled live agent was restarted under load for this package.

## 10. Deviation from the roadmap sketch (explicit)

| Sketch item | What was done | Why |
|---|---|---|
| `records_attempt_failed` | added, counts records per failed **flush-level** attempt | name kept; documented as attempt-weighted so it is never summed with unique counts |
| `records_rejected_validation` | added | as sketched |
| `records_dropped_overflow` | **not added** — `records_dropped` is the local-drop counter | a second name for one number is a double-counting hazard; the invariant uses `records_dropped` |
| `events_rejected` deprecated alias | kept with unchanged arithmetic for one release | consumers stay compatible; composition documented here, in the model and in `AGENT_HEALTH_METRICS.md` |
| `acknowledged + dropped + rejected_validation == produced` | implemented as `generated == acknowledged + rejected_validation + dropped + pending` | the sketch omitted both pending/in-flight records and the new `generated` term needed to make the identity checkable |

## 11. Where the contract is tested

`agent/tests/test_wp05_telemetry_accounting.py` — 13 tests covering the twelve required scenarios
plus collector wiring. Per-scenario expectations and results are in
[`ACCOUNTING_TEST_MATRIX.md`](./ACCOUNTING_TEST_MATRIX.md).
