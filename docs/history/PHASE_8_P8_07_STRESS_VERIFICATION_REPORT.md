# Phase 8 · P8-07 — Persistent Stress-Test Evidence and Agent Resource Verification

**Status:** COMPLETE AND VERIFIED for the scope exercised below.
**Phase 8 overall:** remains PARTIALLY COMPLETE (see `PHASE_8_OPERATIONAL_RELIABILITY_REPORT.md`);
P8-07 does not change the PostgreSQL or elevation blockers.

- Run date: 2026-11-29, manifest start `2026-11-29T02:36:52Z`
- Repository: `main` @ `e3cce92d24a7aa4550ffd175d6da959f349b3816`
- Evidence: `docs/phase8/p8-07-stress-evidence/runs/20261129T023652Z-e3cce92/`
- Harness: `scripts/phase8_p8_07_stress.py`
- Every number in this report is read from that run's JSON. Nothing is estimated
  unless it is explicitly labelled as arithmetic rather than measurement.

---

## 1. Question this phase had to answer

A previous testing round reported an agent RSS of approximately **6.2 GB** during a
backend outage. P8-07 had to establish whether that is reproducible in the current
build, explain the mechanism, and prove that the implemented record/byte bounds,
backpressure, drop accounting, recovery and restart behaviour actually hold under
sustained load.

**Answer:** it is **not reproducible**. Under every tested outage and saturation
workload the process's OS-maintained peak working set stayed at or below
**102.7 MB**, and private committed bytes at or below **81.9 MB**, while the
unbounded workload kept producing and the bounded buffer discarded records by the
documented drop-oldest policy. Section 11 explains the mechanism and why the
historical figure cannot be verified either way.

---

## 2. Test environment

| Item | Value |
| --- | --- |
| OS | Windows 11, build 10.0.26300 (reported `Windows-11-10.0.26300-SP0`) |
| Machine | AMD64, Intel64 Family 6 Model 151 Stepping 2 |
| CPU | 8 physical / 12 logical cores |
| RAM | 11.73 GiB (12,595,355,648 bytes) |
| Python | CPython 3.12.10 (agent virtual environment) |
| psutil | 7.2.2 |
| aiohttp | 3.14.5 |
| pydantic | 2.14.4 |
| Backend | loopback only: a closed TCP port, or an in-process stub returning 200 |
| Database | none used by any scenario |
| Git | `main` @ `e3cce92`, working tree unchanged by this phase apart from new files |

The run is a single-user desktop session; other applications were running on the
machine throughout, which is visible in the CPU figures and in working-set
trimming (section 13).

---

## 3. System under test and configured limits

The harness drives the shipped code paths, not a copy of them:

| Concern | Component |
| --- | --- |
| Drain loop, circuit-probe wait, bounded backoff, requeue | `SentinelWatchAgent._flush_loop`, `_send_batch`, `_flush_delay`, `_wait_for_probe` |
| Enqueue, drop accounting, backpressure sleep | `SentinelWatchAgent._on_collector_result` |
| Record/byte bounds, drop-oldest, chunking, saturation | `MultiTelemetryBatcher`, `TelemetryBatcher` |
| Retries, jitter, circuit breaker, recovery signal | `HTTPClient`, `CircuitBreakerState` |
| Lifetime counters and persistence | `MetricsStore`, `HealthMonitor` |

Limits were loaded from the shipped `config/agent.yaml.example` and recorded in
`manifest.json`; they were **not** taken from documentation:

| Setting | Value in force |
| --- | --- |
| `batching.max_pending_records` | **10 000 records per telemetry type** (40 000 across four types) |
| `batching.max_pending_bytes` | **33 554 432 bytes per type** (128 MiB across four types) |
| `batching.max_size` | 100 records per batch/request |
| `batching.max_interval` | 5.0 s |
| `batching.backpressure_threshold` | 0.8 of capacity |
| `backend.flush_interval_seconds` | 5.0 s |
| `backend.flush_backoff_base_seconds` / `_max_seconds` | 5.0 s / 15.0 s |
| `backend.circuit_reset_seconds` | 15.0 s |
| `backend.max_retries` | 3 (four HTTP attempts per batch) |
| `backend.retry_base_delay` / `retry_max_delay` | 1.0 s / 60.0 s |
| `batching.compress` | true (see limitation in §14: the wire payload is still JSON) |

Process record size measured by the harness:

| Variant | Command line | Serialized record |
| --- | --- | --- |
| Typical | 512 bytes | **1 159 bytes** |
| Maximum | 32 000 bytes (model limit) | **32 647 bytes** |

At 1 159 bytes, 10 000 records ≈ 11.75 MB, so for typical process telemetry the
**record limit binds first** and the byte limit is not reached. The byte limit is
therefore exercised separately with maximum-size records (§7).

---

## 4. Methodology

### 4.1 Execution model

`scripts/phase8_p8_07_stress.py --all` runs **one subprocess per scenario**. The
orchestrator writes a timestamped run directory (never overwriting an earlier
run), records the environment and effective limits in `manifest.json`, launches
each scenario with a private data directory, captures its stdout/stderr under
`raw/`, and finally aggregates `summary.json`.

Isolation of each scenario in its own process matters because the resident-set
measurement would otherwise carry allocations from earlier scenarios.

### 4.2 Backends

* **Closed port** — a loopback port that was free and is left unbound. Connections
  are refused immediately, which is deterministic and does not depend on firewall
  behaviour. Used for the outage, saturation and restart scenarios.
* **Stub backend** — `ThreadingHTTPServer` on loopback that returns
  `{"accepted": n, "rejected": 0, "duplicates": d}` and tracks, per
  `(telemetry_type, sequence)`, whether a record was seen before. Used for
  recovery and long-running stability.

Neither backend authenticates, validates schema or writes to a database. This is
deliberate: the phase measures the agent, not the backend.

### 4.3 Workload

Telemetry is generated as `ProcessTelemetry` and enqueued through the real
collector callback (`_on_collector_result`), so the batcher's sequence
assignment, drop accounting and backpressure sleep all execute. Only the
`process` telemetry type is exercised; the other three batchers stay empty.

### 4.4 Measurements

Every scenario samples its own process (agent components + in-process stub +
producer) at fixed intervals:

* `rss_mb` — Windows working set.
* `private_mb` — private committed bytes.
* `peak_wset_mb` — the OS-maintained peak working set since process start.
* `cpu_percent` per sample, plus an aggregate `cpu_average_percent_of_one_core`
  computed from CPU-time deltas over wall time.
* buffered records, buffered bytes, drop count and saturation per sample.

Statistics are robust to a single bad sample: plateau checks compare the peak of
the last quarter of the run with the first quarter, and slopes are fitted on
5-second bucket medians. All raw samples are retained in each scenario JSON.

No sampler wraps shutdown (except where noted), so the window describes the
workload, not process teardown.

### 4.5 Two runs, one superseded

Two full runs exist:

| Run | Disposition |
| --- | --- |
| `20261129T022502Z-e3cce92` | **Superseded.** Its outage scenarios read the health counters just before shutdown, so requeue evictions performed *during* shutdown left health `records_dropped` 100–200 below the batcher total. The snapshot was moved after shutdown and a `drop_counters_consistent` check was added. |
| `20261129T023652Z-e3cce92` | **Authoritative.** All eight scenarios, all checks passing, counters reconciled. Cited throughout this report. |

The earlier run is retained rather than deleted: it is real evidence, and it
documents the measurement defect that was corrected. It is not cited for any
number below.

---

## 5. Scenario A — sustained backend outage, increasing durations

Continuous production of 1 000-record batches against a closed port, measured for
15 s, 30 s and 60 s. No delivery is possible, so every produced record must end up
either buffered or counted as dropped.

| Measurement | 15 s | 30 s | 60 s |
| --- | --- | --- | --- |
| Window measured | 15.078 s | 30.828 s | 60.516 s |
| Records produced | 18 000 | 30 000 | 52 000 |
| Production rate | 1 193.8 /s | 973.1 /s | 859.3 /s |
| Backpressure events | 10 | 22 | 44 |
| Records buffered at end | 10 000 | 10 000 | 10 000 |
| Records dropped (drop-oldest) | 8 000 | 20 000 | 42 000 |
| Unaccounted records | **0** | **0** | **0** |
| Peak buffered records | 10 000 | 10 000 | 10 000 |
| Peak buffered bytes | 11 747 001 | 11 750 000 | 11 750 000 |
| Peak working set | 93.2 MB | 93.8 MB | 92.7 MB |
| Private committed, max | 73.5 MB | 74.1 MB | 74.7 MB |
| Private bytes, first vs last quarter peak | 70.1 → 73.5 | 73.1 → 74.1 | 73.4 → 74.7 |
| CPU, average of one core | 5.29 % | 5.12 % | 4.83 % |
| Batch attempts / failures / retries | 2 / 2 / 2 | 2 / 2 / 2 | 4 / 4 / 4 |
| Shutdown (natural, no forced cancel) | 18.9 s | 7.1 s | 14.1 s |

Checks recorded by the harness, all passing: `record_bound_enforced`,
`byte_bound_enforced`, `no_silent_loss`, `drop_counters_consistent`,
`memory_bounded`, `memory_plateau`.

**Interpretation.** Production keeps rising (18 000 → 52 000 records) and the
number of discarded records rises with it (8 000 → 42 000), while the queue stops
at exactly 10 000 records and ~11.75 MB, and private bytes move by roughly 1 MB
between the 15 s and 60 s runs. Memory does not track duration; it tracks the
fixed buffer budget. That is the property the phase had to demonstrate.

The production rate falls as the outage continues (1 194 → 859 records/s). This is
the designed backpressure: `_on_collector_result` sleeps up to 2 s per callback
once any buffer reaches 80 % of capacity, so collection slows rather than queuing
without limit.

The shutdown times (7–19 s) are the flush loop waiting for an in-flight retry
sequence and a probe deadline; no forced cancellation was needed. This is
operational behaviour worth knowing: stopping an agent during an outage can take
up to one retry sequence plus one probe interval.

---

## 6. Scenario B1 — record limit

No flush loop is started, isolating the buffer. 12 000 records of 1 159 bytes are
enqueued in 1 000-record batches.

| Measurement | Value |
| --- | --- |
| Produced | 12 000 |
| Buffered at end | **10 000** (= `max_pending_records`) |
| Dropped | **2 000** |
| Buffered bytes | 11 735 001 |
| Saturation | 1.0 |
| Batcher `records_dropped` | 2 000 |
| Health `records_dropped` | 2 000 |
| Unaccounted | **0** |
| Peak working set / private max | 92.6 MB / 73.3 MB |
| CPU average / peak sample | 6.26 % / 53.1 % |

The buffer stopped exactly at the configured record limit, the two oldest
thousand records were evicted, and both the batcher counter and the health
counter report the same 2 000. Drop-oldest is confirmed: the test asserts that
the surviving sequences are the newest ones (`agent/tests/test_phase8_buffering.py`,
plus the sequence-based accounting here).

---

## 7. Scenario B2 — byte limit

3 000 records carrying the model's maximum 32 000-byte command line
(32 647 bytes serialized) are enqueued in 150-record batches. The record count
stays far below its limit, so only the byte budget can stop the buffer.

| Measurement | Value |
| --- | --- |
| Produced | 3 000 |
| Buffered at end | **1 027 records** |
| Buffered bytes | **33 542 847** (limit 33 554 432; 99.97 % used) |
| Dropped | **1 973** |
| Batcher `records_dropped` | 1 973 |
| Health `records_dropped` | 1 973 |
| Unaccounted | **0** |
| Peak working set / private max | **102.7 MB** / **81.9 MB** |
| CPU average / peak sample | 1.09 % / 11.7 % |
| Production | 161.2 records/s (32 KB serialization dominates) |

The byte budget bound at 1 027 records — about a tenth of the record limit — with
99.97 % of the byte budget in use and no overshoot. This is the case a
record-count-only bound cannot protect, and it is the reason `max_pending_bytes`
exists.

---

## 8. Scenario C — recovery and duplicate handling

A 2 000-record backlog is created against a closed port, the harness waits for the
circuit to open, then starts the stub on the same port and measures recovery.

| Measurement | Value |
| --- | --- |
| Records produced / buffered at circuit open | 2 000 / 2 000 (2.34 MB) |
| **Time to circuit open** | **107.0 s** |
| Backend returned (stub start) to first acknowledged batch | **15.1 s** |
| Backend returned to queue fully drained | **24.4 s** |
| Requests received by stub | 20 |
| Largest request | 100 records / 117 505 bytes |
| Unique records acknowledged | 2 000 |
| **Duplicate records** | **0** |
| Dropped | 0 |
| Unaccounted | **0** |
| Batch attempts / failed / retried / sent | 26 / 6 / 6 / 20 |
| `events_rejected` (see §13) | 600 |
| Peak working set / private max | 70.5 MB / 52.3 MB |
| CPU average of one core | 0.42 % |

**Interpretation.** Once the circuit is open, the flush loop waits for the probe
deadline instead of hammering the backend; the first acknowledged batch arrives
15.1 s after the backend returns, inside the configured 15 s probe interval plus
jitter. The whole backlog drains in 24.4 s at a 1 s cadence with 100-record
chunks. The stub saw each of the 2 000 sequences exactly once: **no duplicate
ingestion**, including for the six failed batches that were requeued and resent.

The 107 s to open the circuit is a direct consequence of the shipped retry
policy: each failed batch costs four HTTP attempts (~7 s of retries), and the
breaker opens only after five failed *batch* attempts, with a bounded backoff
between them. This is worth stating plainly because it is much slower than the
5-failure threshold suggests.

---

## 9. Scenario D — restart durability

Three separate OS processes share one data directory:

1. `writer` (PID 32292) runs an outage workload, enqueues 3 000 records, waits
   until at least two batch attempts have failed, records its counters, and exits
   with `os._exit(0)` — **no graceful shutdown, no forced metrics flush, no
   batcher drain**.
2. `verify1` (PID 30188) constructs a fresh agent on the same directory.
3. `verify2` (PID 13576) constructs a second fresh agent.

| Measurement | Value |
| --- | --- |
| `restart_count` across the three processes | **1 → 2 → 3** |
| Counters on disk after the hard exit | attempted 1, failed 1, retried 1, `events_rejected` 100, others 0 |
| Writer's in-memory counters at exit | attempted 2, created 2, failed 1, retried 1, `events_rejected` 100 |
| Counters after restart 1 and restart 2 | identical to the on-disk values |
| Queued records before the hard exit | **2 900** (all `process`) |
| Queued records after restart | **0** |
| Data directory files after restart | only `health_metrics.json` |
| State file size | **380 bytes** |
| State file load error | none; `version` 1 |

**What is verified:** lifetime counters persist across an abrupt exit and two
further starts, the restart counter increments monotonically, and the state file
stays a small, valid, fixed-schema document.

**What is not claimed:** the queue does **not** survive a restart. The 2 900
buffered records were lost with the process, no queue/buffer file exists in the
data directory, and the harness asserts exactly that. Buffered telemetry is
in-memory by design.

**Observed lag:** the writer's last counter update (attempt 2) was not on disk at
the moment of the hard exit; the file held attempt 1. `MetricsStore` debounces
writes to at most one per second, so up to about one second of counter increments
can be lost in a crash. The restart evidence reflects that honestly rather than
asserting exact equality.

---

## 10. Scenario E — long-running stability

180 s at a target 100 records/s against a stub that always returns 200, then a
drain to empty.

| Measurement | Value |
| --- | --- |
| Duration | **180.1 s** |
| Production rate achieved | **91.8 records/s** (16 540 records) |
| Records delivered / acknowledged | **16 540** |
| Records dropped | **0** |
| Records buffered at end | **0** |
| Unaccounted | **0** |
| Peak sampled queue depth | **450 records** |
| Backpressure events | 0 |
| Requests | 177 (100 records / 117 706 bytes max) |
| Duplicates | **0** |
| Batch attempts / sent | 177 / 177 (0 failures, 0 retries) |
| Peak working set | **68.4 MB** |
| Private committed: baseline → max | **45.7 → 50.5 MB** |
| Private bytes, first vs last quarter peak | 49.2 → 50.5 MB |
| Private slope on bucket medians | +0.95 MB/min |
| Working set: median / max | 14.4 MB (trimmed) / 68.4 MB |
| CPU average / peak sample | 2.07 % / 10.9 % |
| Shutdown | 0.0 s, no forced cancel |

**Interpretation.** Over three minutes the private footprint grew by 4.8 MB
(+10.5 %), most of it in the initial warm-up, with a fitted slope below
1 MB/min. The queue stayed below 450 records, nothing was dropped, nothing was
duplicated, and every produced record was acknowledged. There is no sign of leak
or queue instability at this rate and duration.

The achieved rate is 91.8/s rather than 100/s because the producer sleeps
`batch_size / rate` between enqueues and the enqueue call itself costs time; the
measured rate is reported rather than the target.

---

## 11. The 6.2 GB question

### 11.1 What the evidence shows

| Workload | Records produced | Peak working set | Private max |
| --- | --- | --- | --- |
| Outage 15 s | 18 000 | 93.2 MB | 73.5 MB |
| Outage 30 s | 30 000 | 93.8 MB | 74.1 MB |
| Outage 60 s | 52 000 | 92.7 MB | 74.7 MB |
| Record saturation | 12 000 | 92.6 MB | 73.3 MB |
| Byte saturation | 3 000 (32 KB each) | 102.7 MB | 81.9 MB |
| Recovery | 2 000 | 70.5 MB | 52.3 MB |
| Stability 180 s | 16 540 | 68.4 MB | 50.5 MB |

The largest working set observed anywhere is **102.7 MB**, roughly 60× smaller
than 6.2 GB. The outage results do not trend upward with duration: the 60 s run
uses less peak working set than the 30 s run (92.7 vs 93.8 MB), and the
longest/shortest peak ratio across durations is 1.023.

### 11.2 Why the current build cannot reach it

Three mechanisms in the shipped code bound the footprint, and each is visible in
this evidence:

1. **Both limits are enforced on every enqueue.** `TelemetryBatcher.add` appends
   and then calls `_evict_until_within_bounds()`, so the buffer can never exceed
   the record or byte budget by more than the record being added. The scenarios
   show the queue pinned at 10 000 records / 33.54 MB with rising drop counts.
2. **Sends are chunked.** `flush()` emits at most `max_size` (100) records per
   request; the stub never saw a request larger than 100 records / 117.7 KB, so no
   single serialization working set can grow with the backlog.
3. **The buffer does not depend on send success.** During an outage, failed
   batches are requeued into the same bounded buffer and evicted under the same
   policy, so a long outage changes the drop count, not the memory ceiling.

### 11.3 Why the historical figure is plausible but unverifiable

No artifact from the earlier 6.2 GB observation exists in the repository (no raw
measurement, log or JSON). It therefore cannot be confirmed or refuted as a
historical observation, and this phase does not claim to have reproduced or
disproved that specific event.

What can be said is arithmetic, not measurement: at the A-60 production rate
(859 records/s × 1 159 bytes ≈ 0.95 MiB/s ≈ 3.4 GiB/h), an *unbounded* buffer
would reach 6.2 × 10⁹ bytes in about **1.7 hours**. That is consistent with an
overnight outage on a build that did not bound `add()`, and it is exactly the
failure mode the current limits remove.

The source comments in `transport/batching.py` and `http_client.py` record the
two historical defects (bounds enforced only on requeue; payload encoded twice
via `json=`), but those comments are design rationale, not measurements, and are
not treated as evidence here.

---

## 12. Telemetry accounting (no silent loss)

`produced = dropped + delivered + buffered` must hold for every scenario.
`produced` comes from the batcher's monotonic sequence counter, `dropped` from the
batcher statistics, `delivered` from the stub's unique-sequence acknowledgements,
`buffered` from the queue at the end of the scenario.

| Scenario | Produced | Dropped | Delivered | Buffered | Unaccounted |
| --- | --- | --- | --- | --- | --- |
| Outage 15 s | 18 000 | 8 000 | 0 | 10 000 | **0** |
| Outage 30 s | 30 000 | 20 000 | 0 | 10 000 | **0** |
| Outage 60 s | 52 000 | 42 000 | 0 | 10 000 | **0** |
| Record limit | 12 000 | 2 000 | 0 | 10 000 | **0** |
| Byte limit | 3 000 | 1 973 | 0 | 1 027 | **0** |
| Recovery | 2 000 | 0 | 2 000 | 0 | **0** |
| Stability 180 s | 16 540 | 0 | 16 540 | 0 | **0** |

In the outage scenarios the health `records_dropped` counter equals the batcher
total exactly after shutdown (8 000 / 20 000 / 42 000), so every discarded record
was surfaced to the health layer, not merely dropped silently. In the saturation
scenarios the two counters agree as well (2 000 and 1 973). The fundamental
no-silent-loss requirement of the phase is therefore met and measured.

---

## 13. Anomalies and observations

1. **Windows trims the working set.** `rss` samples collapse to 2–15 MB while
   private bytes stay at 45–75 MB — for example the 180 s stability run has a
   working-set median of 14.4 MB against 45.7–50.5 MB of private bytes. This is
   OS working-set trimming, not a measurement of memory returned to the OS.
   Private bytes and `peak_wset` are the sound metrics here; both are reported.
   A historical "6.2 GB RSS" figure is closest to `peak_wset`, which never
   exceeded 102.7 MB in this phase.
2. **`events_rejected` counts failed attempts, not only rejections.** In recovery,
   `events_rejected` is 600 for six failed 100-record batches whose records were
   all subsequently delivered. `records_dropped` remained 0. The counter's
   documented meaning ("rejected by backend or queue overflow") does not cover
   "attempt failed, will retry", so 600 is an over-count for rejections. Recorded
   as an observation; no code was changed in this evidence-only phase.
3. **Circuit opening is slow under the default retry policy** (107 s here). Each
   failed batch performs four HTTP attempts with 1 s base backoff and jitter, and
   five failed batch attempts are required. This is expected behaviour, but it
   means an operator should not expect the breaker to open within seconds.
4. **Shutdown during an outage is not instantaneous:** 7.1–18.9 s in scenario A,
   because the flush loop finishes an in-flight retry sequence and probe wait.
   No shutdown needed a forced cancellation (`shutdown_forced_cancel: false` in
   every run).
5. **One-second counter debounce loses the newest increments in a crash.** The
   hard-exit writer had attempted 2 batches in memory and 1 on disk (§9).
6. **First-run measurement defect, corrected.** The superseded run read health
   counters before shutdown, so requeue evictions during shutdown produced a
   100–200 record gap between batcher and health drop counters. The counters are
   now read after shutdown and `drop_counters_consistent` is checked explicitly.

No scenario failed, threw, hung or exited non-zero.

---

## 14. Limitations and NOT TESTED

| Item | Status |
| --- | --- |
| Real backend, database ingestion, authentication, detection rules | **NOT TESTED** — loopback stubs only |
| Windows collectors (WMI/process/service/event log/startup) | **NOT TESTED** — synthetic process records only |
| Concurrent use of all four telemetry types | **NOT TESTED** — only `process` was exercised |
| Wire compression (`compress: true`) | **NOT TESTED** — `send_telemetry_batch` sends JSON; compression never happens on the wire |
| TLS/mTLS | **NOT TESTED** |
| Partial or lost HTTP responses causing real duplicate ingestion | **NOT TESTED** — the duplicate path is covered only by requeue/retry after connection refusal |
| Outage longer than 60 s for memory behaviour | **NOT TESTED** — the 180 s run has a reachable backend; the 60 s outage is the longest outage measured |
| Multi-hour soak | **NOT TESTED** — longest run is 180 s |
| Low-memory or memory-pressure conditions | **NOT TESTED** |
| Disk-full, corrupt or unwritable `health_metrics.json` | **NOT TESTED** — only the clean-file path is exercised |
| Real crash, power loss, file-system corruption | **NOT TESTED** — `os._exit(0)` in a child process is the closest simulation |
| Windows Security-channel elevation | **NOT TESTED** — unchanged from earlier phases (error 1314) |
| PostgreSQL runtime | **NOT TESTED** — unchanged; no credentials |

Additional measurement caveats:

* Memory and CPU belong to the whole scenario process (agent components + stub +
  producer), so they are an upper bound for the agent alone.
* The stub's duplicate-detection set holds up to 16 540 sequence keys and the
  producer allocates transient record lists; both are included in the footprint.
* Logging was set to `CRITICAL` in the harness. The agent emits one ERROR per
  enqueue that evicts a record, so a saturated buffer would otherwise write tens
  of thousands of identical lines; drops are measured through the counters
  instead. This is a harness setting, not a product setting.
* Timings depend on the machine's load. The run is reproducible on the same
  machine and comparable across machines, but wall-clock figures such as the
  107 s circuit opening will vary with CPU contention.

---

## 15. Acceptance criteria

| Criterion | Result | Evidence |
| --- | --- | --- |
| Stress tests are reproducible | **MET** — one command, fixed config, isolated subprocesses, timestamped output | `scripts/phase8_p8_07_stress.py`, `README.md` |
| Raw evidence saved in the repository | **MET** — 29 files, 344 KB in the run directory (manifest, raw logs, per-scenario JSON, agent data) | `runs/20261129T023652Z-e3cce92/` |
| Buffer record and byte limits demonstrated | **MET** — 10 000 records; 33 542 847 / 33 554 432 bytes | §6, §7 |
| Backpressure and drop accounting verified | **MET** — rate falls 1 194 → 859 /s; drops 8 000–42 000; batcher = health counters | §5, §12 |
| Memory measurements over time | **MET** — 0.5–1 s sampling; private bytes and OS peak working set | scenario JSON `samples` |
| Recovery and duplicate handling verified | **MET** — first ack 15.1 s, drain 24.4 s, 0 duplicates | §8 |
| Restart behaviour accurately documented | **MET** — counters persist (1-update lag), queue does not survive | §9 |
| No existing user work lost | **MET** — 147 → 150 status entries, all 147 pre-existing preserved | §18 |
| Reported results match saved evidence | **MET** — every figure read from the run JSON | this report |

---

## 16. Evidence index

Run root: `docs/phase8/p8-07-stress-evidence/runs/20261129T023652Z-e3cce92/`

| File | Bytes | Contents |
| --- | --- | --- |
| `manifest.json` | 2 736 | environment, git HEAD, effective limits, record sizes, scenario plan |
| `summary.json` | 32 707 | per-scenario return code, wall time, checks, headline metrics, plateau comparison |
| `scenario-a-outage-15s.json` | 18 857 | A, 15 s |
| `scenario-a-outage-30s.json` | 27 808 | A, 30 s |
| `scenario-a-outage-60s.json` | 44 477 | A, 60 s |
| `scenario-b-record-limit.json` | 6 180 | B, record budget |
| `scenario-b-byte-limit.json` | 6 301 | B, byte budget |
| `scenario-c-recovery.json` | 84 314 | C, recovery + stub request log |
| `scenario-d-restart.json` | 13 209 | D, three-process restart |
| `scenario-e-stability.json` | 58 373 | E, 180 s |
| `raw/<scenario>.log` | ~230 each | raw stdout/stderr of each scenario process |
| `agent-data/<scenario>/health_metrics.json` | 380–392 | persisted lifetime counters per scenario |
| `agent-data/restart-writer.json`, `restart-verify-1.json`, `restart-verify-2.json` | — | per-process restart snapshots |
| `../README.md` | — | layout, reproduction, metric definitions, caveats |

Superseded run retained for audit: `runs/20261129T022502Z-e3cce92/` (348 KB).

Each scenario JSON contains: `environment`, `config` (effective limits),
`workload`, `measurements` (including the full sample series), `accounting`,
`checks` and `started_at`/`finished_at`.

---

## 17. Reproduction

```bash
# repository root, agent virtualenv (provides psutil/aiohttp/pydantic)
agent/.venv/Scripts/python.exe scripts/phase8_p8_07_stress.py --all
```

Writes a new timestamped directory under
`docs/phase8/p8-07-stress-evidence/runs/`; never overwrites an earlier run.
A single scenario can be re-run with
`--scenario outage --duration 60 --output <json> --data-root <dir>`.

Full suite wall time in this run: **526.1 s (8 min 46 s)** across eight scenario processes, matching the sum of their individual wall times (526.0 s).

---

## 18. Repository preservation and Git verification

| Check | Before P8-07 | After P8-07 |
| --- | --- | --- |
| Branch / HEAD | `main` / `e3cce92d24a7aa4550ffd175d6da959f349b3816` | unchanged |
| Git status entries | 147 (70 modified, 76 untracked, 1 deleted) | **150** (70 modified, 79 untracked, 1 deleted) |
| Pre-existing untracked entries | 76 | **76** (all still present) |
| Pre-existing deletion `models/rule.py` | present | untouched |
| Modified/deleted files with a 2026-11-29 mtime | none | **none** (newest is 2026-11-28 15:33:34) |

New paths created by this phase (untracked, not committed):

* `scripts/phase8_p8_07_stress.py`
* `docs/phase8/` — `p8-07-stress-evidence/README.md` plus two timestamped run directories
* `PHASE_8_P8_07_STRESS_VERIFICATION_REPORT.md` (this file)

No application source, test, migration, dependency or configuration file was
modified. No `git reset`, `clean`, `checkout`, `restore`, commit, push, deploy or
external submission was performed. All databases used were in-process SQLite
directories under the run's `agent-data/`, never the primary database.

---

## 19. Verdict

| Item | Verdict |
| --- | --- |
| P8-07 stress evidence | **COMPLETE AND VERIFIED** |
| Sustained outage memory bound | **RUNTIME VERIFIED** (peak working set ≤ 93.8 MB over 15–60 s, 18 000–52 000 records produced) |
| Record budget | **RUNTIME VERIFIED** (stops at exactly 10 000) |
| Byte budget | **RUNTIME VERIFIED** (stops at 33 542 847 of 33 554 432 bytes) |
| Backpressure | **RUNTIME VERIFIED** (rate falls as saturation persists) |
| Drop accounting / no silent loss | **RUNTIME VERIFIED** (unaccounted = 0 in all seven workloads) |
| Recovery | **RUNTIME VERIFIED** (15.1 s to first ack, 24.4 s to drain) |
| Duplicate ingestion | **RUNTIME VERIFIED** (0 duplicates across recovery and stability) |
| Restart durability | **RUNTIME VERIFIED for counters; queue explicitly does not survive** |
| Long-running stability | **RUNTIME VERIFIED for 180 s at ~92 records/s** |
| Real backend, collectors, compression, TLS, multi-hour soak, crash/power loss | **NOT TESTED** |
| PostgreSQL runtime | **NOT TESTED** (unchanged blocker) |
| Phase 8 overall | **PARTIALLY COMPLETE** — unchanged |

**STOP.** No P8-08 workstream, no PostgreSQL testing and no implementation change
has been started. The only code written in this phase is the measurement harness.
