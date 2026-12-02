# P8-07 stress evidence

Reproducible evidence for agent memory usage, bounded buffering, backpressure,
outage recovery and telemetry preservation. Produced by
`scripts/phase8_p8_07_stress.py`.

Nothing in this directory is hand-written measurement data: every JSON file is
written by the harness, and every number in
`PHASE_8_P8_07_STRESS_VERIFICATION_REPORT.md` is read from these files.

## Layout

```
p8-07-stress-evidence/
  README.md                       this file
  runs/<UTC timestamp>-<sha7>/
    manifest.json                 environment, git HEAD, effective limits, scenario plan
    summary.json                  per-scenario exit status, checks and headline metrics
    scenario-a-outage-15s.json    scenario evidence (one file per scenario)
    scenario-a-outage-30s.json
    scenario-a-outage-60s.json
    scenario-b-record-limit.json
    scenario-b-byte-limit.json
    scenario-c-recovery.json
    scenario-d-restart.json
    scenario-e-stability.json
    raw/<scenario>.log            raw stdout/stderr of that scenario process
    agent-data/<scenario>/        per-scenario agent data directory
                                  (health_metrics.json, logs when enabled)
```

Run directories are timestamped and never overwritten. A second run of the same
minute and commit gets a `-2` suffix.

## Reproduction

From the repository root, using the agent virtual environment (it provides
`psutil`, `aiohttp` and the project's dependencies):

```bash
agent/.venv/Scripts/python.exe scripts/phase8_p8_07_stress.py --all
```

The harness writes to `docs/phase8/p8-07-stress-evidence/runs/` by default; use
`--output-dir <path>` to write elsewhere. One scenario can be re-run alone:

```bash
agent/.venv/Scripts/python.exe scripts/phase8_p8_07_stress.py \
    --scenario outage --duration 60 \
    --output /tmp/outage.json --data-root /tmp/agent-data-outage
```

Available scenarios: `outage`, `saturation` (`--mode records|bytes`),
`recovery`, `restart`, `stability`. `restart-writer` and `restart-verify` are
internal children of `restart`.

Requirements: Windows (the telemetry models and psutil reporting are the
shipped Windows ones), Python 3.12, loopback networking. No database, no
credentials, no external network access, no Docker.

## What each scenario does

| Scenario | Backend | Workload | Purpose |
| --- | --- | --- | --- |
| A `outage-15s/30s/60s` | closed loopback port | 1 000 process records per enqueue, continuously | memory and queue behaviour during a sustained outage, over increasing durations |
| B `record-limit` | none (flush loop not started) | 12 000 records | exceed `max_pending_records`, verify drop-oldest and counters |
| B `byte-limit` | none (flush loop not started) | 3 000 records with 32 000-byte command lines | exceed `max_pending_bytes` before the record limit |
| C `recovery` | closed port, then a stub that returns 200 | 2 000 records | time to circuit open, first acknowledged batch, full drain, duplicate check |
| D `restart` | closed loopback port | 3 000 records, then a hard process exit | lifetime-counter durability and whether the queue survives a restart |
| E `stability` | stub that always returns 200 | 100 records/s for 180 s | long-running memory, queue and drop stability |

All scenarios drive the shipped code:

* `SentinelWatchAgent._flush_loop` (the production drain loop, including the
  circuit-probe wait and bounded backoff),
* `SentinelWatchAgent._on_collector_result` (the production enqueue path, drop
  accounting and backpressure sleep),
* `MultiTelemetryBatcher` / `TelemetryBatcher` (record and byte bounds,
  drop-oldest eviction, chunking),
* `MetricsStore` (lifetime counters),
* `HTTPClient` (retries, jitter, circuit breaker).

Limits come from the shipped `config/agent.yaml.example`. Only `backend.url`,
`data_dir`, agent identity and logging are overridden per run; the effective
values are recorded in `manifest.json` and in each scenario's `config` block.

## Metric definitions

* `produced` — records handed to the production enqueue path. Derived from the
  batcher's monotonic sequence counter, which increments for every accepted
  record including records later evicted.
* `dropped` — records evicted by the bounded buffer (drop-oldest), summed from
  the batcher statistics. Mirrored by `records_dropped` in the health counters.
* `delivered` — records the stub backend acknowledged as newly accepted, counted
  by `(telemetry_type, sequence)` so a retransmission counts as a duplicate, not
  as a delivery.
* `unaccounted` — `produced - (dropped + delivered + buffered)`. Zero means no
  telemetry vanished without a counter.
* `rss_mb` — Windows working set. The OS may trim this while the process sleeps,
  so it is noisy and can fall far below the memory the process actually holds.
* `private_mb` — private committed bytes, the process's own committed memory.
* `peak_wset_mb` — the OS-maintained peak working set since process start; this
  is the high-water mark a historical "6.2 GB RSS" figure would correspond to.
* `cpu_average_percent_of_one_core` — CPU time delta divided by wall time, so
  100 % means one fully busy core.
* `tail`/`quarter` statistics — the peak of the last quarter of the run is
  compared with the first quarter, and slopes are fitted on 5-second bucket
  medians, so a single anomalous sample cannot decide the outcome.

RSS, private bytes and CPU are measured for the whole scenario process, which
hosts the agent components plus the in-process stub backend and the producer
coroutine. They are therefore an upper bound for the agent alone; the stub's
duplicate-detection set and the producer's transient record batches are
included.

## Interpretation limits

* The backend is a loopback stub. It verifies transport, buffering and
  accounting, not backend ingestion, authentication, database writes or
  detection rules.
* No Windows collectors run (no WMI, event log, service or process collection),
  so collector CPU and the real per-record size mix are not represented.
* `compress: true` is configured, but the shipped `send_telemetry_batch` sends
  JSON without wire compression, so compression is not exercised.
* The restart scenario simulates an abrupt termination with `os._exit(0)` in a
  dedicated child process; it does not simulate a machine crash, power loss or
  file-system corruption.
