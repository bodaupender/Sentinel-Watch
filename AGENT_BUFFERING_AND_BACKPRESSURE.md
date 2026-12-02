# AGENT BUFFERING AND BACKPRESSURE (Phase 8, WS2)

**Date:** 2026-11-29 (documents work executed 2026-11-28)
**Scope:** bounded telemetry buffers, memory limits, backpressure, outage buffering, flush
coordination and the P8-06 circuit-breaker recovery policy.
**Documentation-only phase:** no source, test or configuration file was changed.

Status labels: **IMPLEMENTED**, **TESTED**, **RUNTIME VERIFIED**, **NOT TESTED**, **BLOCKED**,
**KNOWN LIMITATION**.

> This document records the P8-06 transport settings that
> `PHASE_8_P8_06_CIRCUIT_BREAKER_RECOVERY_REPORT.md` §4 referenced. The defaults, ranges and
> validator rules below were read from `agent/src/sentinelwatch_agent/config.py` and both example
> configuration files; they are not invented.

---

## 1. Why bounds exist

The Phase 8 memory defect was an unbounded pending queue: a backend outage made the flush loop
stop draining while collectors kept appending, so RSS grew without limit (the historical symptom
was multi-gigabyte growth). A record-count-only cap is also unsafe because process records and
event-log records differ by orders of magnitude, so P8 implements **two independent limits per
telemetry type** and an explicit drop counter.

Four telemetry types share the policy: process, service, startup, eventlog.

## 2. Queue and memory limits — IMPLEMENTED

Source: `agent/src/sentinelwatch_agent/transport/batching.py` (`BatcherConfig`),
`agent/src/sentinelwatch_agent/config.py` (`BatchingConfig`).

| Setting (`batching.*`) | Default | Valid range | Effect |
|---|---|---|---|
| `max_size` | 100 | 1 – 5000 | Records per batch (chunk size on flush) |
| `max_interval` | 5.0 s | 0.5 – 300 | Maximum time a record waits before a batch is built |
| `max_pending_records` | 10 000 | 100 – 1 000 000 | Records buffered per telemetry type |
| `max_pending_bytes` | 33 554 432 (32 MiB) | ≥ 1 MiB | Approximate serialised bytes buffered per telemetry type |
| `backpressure_threshold` | 0.8 | 0.1 – 1.0 | Saturation fraction at which collectors slow down |
| `compress` | false | must be `false` | WP-08: wire compression is **not implemented**. `true` is rejected at load time with an actionable error, because the transport sends uncompressed JSON with no `Content-Encoding` and the backend has no request decompression. |
| `compression_level` | 3 | 1 – 22 | Reserved; validated but unused until a real compressor exists. |

Consequences of the defaults, stated by `BatchingConfig`'s own docstring and the example
configuration comment: roughly **128 MiB** of buffered telemetry across the four collectors
(4 × 32 MiB) and 40 000 records maximum across the four collectors (4 × 10 000).

Enforcement details:

* Both limits are checked **on every enqueue**; byte accounting is incremental
  (`_sizes`, `_buffer_bytes`) with an O(n) resynchronisation guard if the buffer is replaced.
* Per-record size is the UTF-8 length of the compact JSON serialisation, floored by a minimum
  record size so tiny records cannot make the byte budget meaningless.
* When the record budget is exceeded the **oldest** records are evicted first. Eviction increments
  `records_dropped`; nothing is silently discarded.
* `saturation()` reports the fullest dimension (records or bytes) as a 0–1 fraction;
  `is_saturated()` is true at or above `backpressure_threshold`.
* `MultiTelemetryBatcher` exposes totals and per-type chunks; capacity is the sum of the four
  batchers.

## 3. Backpressure behaviour — IMPLEMENTED

`agent/src/sentinelwatch_agent/main.py` (`_on_collector_result`, `_flush_loop`) and the batcher API:

1. Collector output is passed record by record to `MultiTelemetryBatcher.add_record()`.
2. Any drop caused by the bound is added to the health monitor (`record_queue_overflow`).
3. If the buffer is saturated, the callback sleeps `min(2.0, 0.2 + saturation)` seconds. The
   collector's run loop **awaits** that callback, so collection slows down instead of piling
   records into a queue that cannot drain.
4. The flush loop flushes **chunks** (`max_batches_per_type=2` per cycle, `max_size` records per
   batch), so a 10 000-record backlog is never serialised into one request.
5. `queue_bytes` and `records_dropped` are published in the heartbeat health block.

This is deliberately drop-oldest rather than block-forever: a bounded, counted loss under extreme
saturation is preferable to unbounded memory growth on an endpoint.

## 4. Outage buffering and recovery — IMPLEMENTED, TESTED

While the backend is unreachable:

* sends fail and records are **requeued** into the same bounded buffers, preserving original
  sequence numbers;
* the circuit breaker opens after 5 consecutive failures (`CircuitBreakerState.record_failure`,
  threshold 5), at which point the flush loop stops building payloads entirely;
* the buffers stay bounded and continue to evict oldest records if the outage outlasts capacity,
  counting each eviction;
* `records_acknowledged` only advances when the backend acknowledges a batch, so it is safe
  evidence of delivery.

After recovery:

* any 2xx response sets an `asyncio.Event` that wakes the flush loop immediately;
* the flush loop otherwise wakes just after the configured probe deadline;
* a single success closes the breaker (first success, not five);
* a backlog drains at ≤ 1 s between cycles until empty, then returns to the idle cadence.

## 5. P8-06 circuit-breaker and flush settings — IMPLEMENTED, TESTED

Source: `agent/src/sentinelwatch_agent/models/health.py`,
`transport/http_client.py`, `main.py`, `config.py`.

### 5.1 Configuration

| Key (`backend.*`) | Default | Valid range | Meaning |
|---|---|---|---|
| `circuit_reset_seconds` | 15.0 | 5 – 300 | Probe interval while the breaker is open. The flush loop waits for this deadline (plus jitter) or for a recovery signal. |
| `flush_interval_seconds` | 5.0 | 0.5 – 300 | Idle cadence when buffers are empty. Shortened to ≤ 1 s while records remain. |
| `flush_backoff_base_seconds` | 5.0 | 0.5 – 60 | First flush delay while sends fail but the breaker has not yet opened. |
| `flush_backoff_max_seconds` | 15.0 | 1 – 60, ≥ base, ≤ 4 × `circuit_reset_seconds` | Hard cap on any flush retry delay. |
| `retry_base_delay` / `retry_max_delay` | 1.0 / 60.0 | 0.05 – 60 / 0.1 – 600 | Per-request retries inside one send attempt. |

Cross-field validation (`BackendConfig._validate_transport_delays`) rejects:

* `retry_max_delay < retry_base_delay`;
* `flush_backoff_max_seconds < flush_backoff_base_seconds`;
* `flush_backoff_max_seconds > 4 × circuit_reset_seconds`.

An invalid file fails `--validate-config` with a field-prefixed message and exit code 1; a missing
key falls back to the safe default. Both behaviours are covered by tests and CLI runs
(§6, §7).

Both examples document the four new keys:
`config/agent.yaml.example` (YAML) and `agent/config/agent.yaml.example` (JSON-formatted despite the
`.example` name — observed, not changed).

### 5.2 Bounds, jitter and coordination

* **Probe delay** = `circuit_reset_seconds × uniform(1.0, 1.1)`. Never shorter than the configured
  interval (the breaker itself rate-limits probes) and at most 10 % longer, so a fleet that lost
  the backend together does not probe in lockstep.
* **Flush backoff** = `base × 2^n`, clamped to `flush_backoff_max_seconds`, multiplied by
  `uniform(0.8, 1.2)`, then clamped to the cap again (`main.py::_flush_delay`), so the delay never
  exceeds the configured cap (15 s by default).
* **Drain cadence**: while a backlog remains after a successful cycle, the next delay is at most
  1 s.
* **Probe wait** does not increment `consecutive_failures`; a gated attempt is not a send failure.
* **Shutdown**: sleeps are `asyncio.wait_for(self._stop_event.wait(), timeout=delay)`, and `stop()`
  sets the event, so shutdown never waits out a probe interval.
* **Breaker state machine corrections**: a success while open closes the breaker immediately; a
  failure while open re-arms `opened_at`, so a failed probe restarts the probe window instead of
  leaving `can_request()` permanently true.

## 6. Automated tests — TESTED

### Buffering (`agent/tests/test_phase8_buffering.py`, 9 tests)
`test_record_bound_is_enforced_on_every_add`,
`test_byte_bound_is_enforced_independently_of_record_count`,
`test_flush_splits_a_backlog_into_bounded_chunks`,
`test_flush_max_batches_limits_work_per_cycle`,
`test_requeue_respects_both_bounds_and_keeps_oldest_sequences`,
`test_saturation_reports_the_fullest_dimension`,
`test_multi_batcher_exposes_totals_and_chunk_lists`,
`test_estimate_record_bytes_has_a_floor`,
`test_event_seen_cache_is_bounded`.

### Transport (`agent/tests/test_phase8_transport_recovery.py`, 5 tests)
`test_telemetry_payload_is_serialized_once_as_json_bytes`,
`test_circuit_breaker_blocks_telemetry_after_repeated_failures`,
`test_send_batch_returns_true_only_after_acknowledgement`,
`test_send_batch_returns_false_and_requeues_on_failure`,
`test_telemetry_available_is_consulted_before_flushing`.

### Recovery (`agent/tests/test_phase8_recovery.py`, 19 collected tests, 15 functions)
Includes `test_circuit_opens_after_threshold_failures`,
`test_probe_only_after_configured_interval`,
`test_successful_probe_closes_circuit_immediately`,
`test_failed_probe_restarts_window_instead_of_hot_looping`,
`test_probe_delay_is_bounded_by_reset_interval`,
`test_defaults_are_bounded_and_consistent`,
`test_invalid_delay_configuration_is_rejected`,
`test_missing_configuration_falls_back_to_safe_defaults`,
`test_flush_resumes_promptly_after_backend_recovers`,
`test_short_outage_replays_buffered_records_without_duplicates`,
`test_repeated_failures_do_not_create_a_request_storm`,
`test_shutdown_stops_flush_loop_without_pending_tasks`,
`test_recovery_signal_wakes_probe_wait_early`,
`test_replay_keeps_original_sequence_numbers`.

### Results
* Full agent suite: **180 passed** in 10.24 s
  (`PHASE_8_P8_06_CIRCUIT_BREAKER_RECOVERY_REPORT.md` §6, run 2026-11-28). Not re-run in this
  documentation phase; the working tree is unchanged apart from documentation.
* CLI: both example configurations validate (exit 0); `circuit_reset_seconds: 1` is rejected with
  `backend.circuit_reset_seconds: Input should be greater than or equal to 5` (exit 1).

## 7. Recovery measurements — evidence split

### 7.1 Controlled measurement (stub backend, not a real agent)

Artifact: `%TEMP%/phase8_p8_06_recovery_measurements.json`, produced by
`scripts/phase8_p8_06_recovery_measurement.py` on 2026-11-28 15:53 local.
Method: local aiohttp stub on `127.0.0.1`, 40 buffered process records, `max_retries=0` inside the
client, backend "down" then healthy at a recorded instant, one run per scenario. Timer starts when
the stub reports healthy.

| Metric | Legacy policy | Current defaults |
|---|---|---|
| Circuit opened after | 10.125 s | 16.031 s |
| Buffered at recovery | 40 | 40 |
| Send attempts after recovery | 12 | 1 |
| First attempt after recovery | 4 938 ms | 15 563 ms |
| **First accepted batch** | **60 250 ms** | **15 578 ms** |
| All records accepted | 60 250 ms | 15 578 ms |
| HTTP probe requests after recovery | 1 | 1 |
| Accepted records | 40 / 40 | 40 / 40 |
| Duplicate records | 0 | 0 |
| Buffer after drain | 0 | 0 |

**This is stub-backend evidence.** No TLS, no authentication, no real network latency, one run per
scenario. It isolates the recovery policy; it is not a production latency claim.

### 7.2 Real-agent evidence

Artifact: `%TEMP%/sw_phase8_e2e_x7hwe7ni/evidence.json` and `agent.log` from the Phase 8 E2E run
(2026-11-28T10:29:33Z → 10:30:26Z). A real agent with `circuit_reset_seconds: 5` (the configured
floor) recovered after an injected backend restart; backend-acknowledged lifetime counters moved
from all zeros to `batches_sent 8`, `records_acknowledged 350`, `records_dropped 0`.
`agent.log` shows `batch_sent` entries after the restart. The E2E records ~10 s granularity, and the
agent log corroborates delivery rather than measuring the probe interval precisely.

### 7.3 Memory stress — no persisted artifact

`scripts/phase8_memory_stress.py` exists (20 s-class outage against a closed port, then a local 2xx
server). Earlier in this session it was executed and reported bounds holding (max buffered 2 000
records at a 2 000-record test capacity, ≈10.6 MB for 10 000 records, transient RSS growth ≈4.5 MB,
full drain after recovery). **No output file was saved**, so those numbers are session observations,
not re-inspectable evidence. They are recorded here as such and are **not** a claim that the
historical 6.2 GB figure was reproduced.

## 8. Limitations — KNOWN LIMITATION

1. Recovery cannot be faster than the 5 s probe floor, and a 1 000-agent fleet issues ≈67 probe
   requests/s at the 15 s default while the backend is down — bounded, but a capacity input.
2. Byte accounting is an estimate of serialised size, not allocator usage; Python object overhead
   means RSS can exceed `max_pending_bytes` somewhat.
3. Drop-oldest means a long outage loses the oldest security events first; this is counted, not
   prevented.
4. Memory-stress evidence was not persisted (above).
5. The recovery-signal path (a successful heartbeat waking the flush loop) is unit-tested, not
   measured live.
6. Pre-open backoff is capped at 15 s by default; recovery inside that narrow window is bounded by
   the cap, not the probe interval.
7. `agent/config/agent.yaml.example` is JSON-formatted; both examples carry the same four keys but
   differ in other values (collection intervals, redaction pattern list).

## 9. Summary

| Aspect | Status |
|---|---|
| Record + byte bounds, drop-oldest with counters | IMPLEMENTED |
| Chunked flush, saturation signal, upstream slowdown | IMPLEMENTED |
| Requeue on failure, sequence preservation | IMPLEMENTED, TESTED |
| Bounded/configurable probe and backoff, jitter, recovery signal | IMPLEMENTED, TESTED |
| Buffered delivery with zero duplicates (stub) | RUNTIME VERIFIED (stub defect measurement) |
| Real-agent outage recovery | RUNTIME VERIFIED (E2E, ~10 s granularity) |
| Memory-stress numbers | NOT PERSISTED — session observation only |
| Long-duration (hours) soak | NOT TESTED |
