# WINDOWS SECURITY LOG VERIFICATION (Phase 8, WS5)

**Date:** 2026-11-29 (agent runs executed 2026-11-28)
**Scope:** Windows Event Log collection by the SentinelWatch agent, specifically the `Security`
channel and the effect of missing privileges.
**Documentation-only phase:** no source or configuration file was changed, and no elevated process
was started.

Status labels: **IMPLEMENTED**, **TESTED**, **RUNTIME VERIFIED**, **NOT TESTED**, **BLOCKED**,
**KNOWN LIMITATION**.

---

## 1. Verdict

**Elevated Security-channel collection is NOT TESTED.** The agent was run as the ordinary
interactive user, without elevation. The `Security` channel could not be opened, and the agent
recorded Windows error **1314** on every polling cycle. This document does **not** claim successful
Security-channel collection.

`System` and `Application` collection did produce records in the same run, and those records were
delivered to the backend.

## 2. Configuration — IMPLEMENTED

Both example configurations list the same three channels:

```yaml
eventlog:
  channels: ['Security', 'System', 'Application']
```

Defaults in `agent/src/sentinelwatch_agent/config.py` (`EventLogConfig`) match: `Security`,
`System`, `Application`; `max_events_per_poll: 1000`; bookmarks at
`data/eventlog_bookmarks.json` (atomic save, bounded seen-cache).

## 3. Observed runtime evidence — RUNTIME VERIFIED (failure path)

Artifacts from the Phase 8 E2E run
(`%TEMP%/sw_phase8_e2e_x7hwe7ni/agent.log`, run 2026-11-28T10:29:33Z → 10:30:26Z):

```
{"channel": "Security",
 "error": "(1314, 'OpenEventLogW', 'A required privilege is not held by the client.')",
 "event": "channel_read_failed", "level": "error",
 "timestamp": "2026-11-28T10:29:46.695160Z"}

{"channel": "Security",
 "error": "(1314, 'OpenEventLogW', 'A required privilege is not held by the client.')",
 "event": "channel_read_failed", "level": "error",
 "timestamp": "2026-11-28T10:30:13.208848Z"}
```

The failure repeats on each collection cycle, so it is not a one-off. The agent stayed running and
continued collecting other telemetry; the error is contained to the channel.

Same-run collection and delivery evidence:

```
{"collector": "eventlog", "records": 2, "errors": 1, "duration_ms": 17734,
 "event": "collection_complete", "level": "info",
 "timestamp": "2026-11-28T10:30:03.226446Z"}

{"telemetry_type": "eventlog", "records": 2, "accepted": 2, "rejected": 0,
 "duplicates": 0, "event": "batch_sent", "level": "info",
 "timestamp": "2026-11-28T10:30:20.600219Z"}
```

Interpretation, kept deliberately narrow:

* one channel failed (`Security`, error 1314);
* the collector still completed with 2 records and 1 error, and those 2 records were accepted by
  the backend with 0 rejects and 0 duplicates;
* the only logged channel error is `Security`, so the records came from another configured channel
  (`System`/`Application`) — this is an inference from the absence of other channel errors, not a
  per-channel record attribution.

The E2E ingestion step also submitted a synthetic event-log telemetry record through the API and it
was accepted (`eventlog_valid: http 200, accepted 1`). That verifies the ingestion path, **not**
local Security-channel reading.

## 4. Related privilege noise (not the same defect)

The same run logs service-collector `AccessDenied` / `WinError 2` errors for individual services
(e.g. `PerplexitySandboxSvc`, `WaaSMedicSvc`, `McmSvc`). Service collection completed with
`records: 305, errors: 0` on each cycle despite those per-service errors, so they are non-fatal
detail lookups, not a collection failure. They are recorded here so they are not mistaken for the
Security-channel issue.

## 5. Why elevation was not attempted

* The phase is documentation-only and the review rules prohibit driving elevated system changes
  without explicit user approval.
* Reading the `Security` channel requires membership in `Event Log Readers` or administrative
  rights; the agent was run as a normal user by design for the E2E.
* No `sudo`/administrator prompt, service installation, or security policy change was used.

## 6. What would be required to verify (NOT TESTED)

1. Run the agent as a member of `Event Log Readers` (or with administrative rights) on this host.
2. Confirm `channel_read_failed` disappears for `Security`, and that `collection_complete` reports
   `errors: 0` for the eventlog collector.
3. Confirm Security event IDs (e.g. 4688/4689, 4698–4702) appear in the delivered batches and in
   `/api/v1/telemetry/events` (or the Windows Events page).
4. Verify bookmark advancement across a restart so events are neither duplicated nor skipped.
5. Confirm behaviour when the privilege is revoked mid-run (error containment, no data corruption).

None of these has been executed.

## 7. Limitations — KNOWN LIMITATION

* Security-channel content, volume and bookmark semantics are unverified.
* The E2E's eventlog coverage is a synthetic API record plus whatever `System`/`Application`
  produced; it does not prove Security audit-policy coverage.
* Whether the host's audit policy even generates the expected 4688/4689 events was not checked.
* Elevation would change the execution context; results under an elevated agent may differ from the
  service-account context used in production (`LocalSystem` per the example config).

## 8. Status summary

| Aspect | Status |
|---|---|
| Event-log collector supports Security/System/Application | IMPLEMENTED |
| `System`/`Application` records collected and delivered | RUNTIME VERIFIED (inferred channel attribution) |
| Synthetic eventlog ingestion via API | RUNTIME VERIFIED |
| `Security` channel read without elevation | RUNTIME VERIFIED FAILURE (error 1314, repeated) |
| **Elevated Security-channel collection** | **NOT TESTED — BLOCKED on privileges** |
| Security event-ID coverage / audit policy | NOT TESTED |
