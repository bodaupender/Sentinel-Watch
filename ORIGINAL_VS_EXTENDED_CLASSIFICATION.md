# Original Internship Scope vs Extended SOC Platform

Date: 30 December 2026, 14:10 UTC (19:40 IST)

## A. Original Unified Mentor internship requirements (mandatory)

1. Enumerate active Windows processes — PASS
2. Capture PID, PPID, process names, executable paths and signature information — PASS
3. Build and analyse parent-child relationships — PASS
4. Detect suspicious process chains — PASS
5. Audit Windows services and startup configurations — PASS for audit; runtime startup baseline calibration is PARTIAL and tracked as a remaining original-scope blocker
6. Detect suspicious service paths — PASS
7. Detect newly registered or modified services — PASS
8. Detect service permission misconfigurations — PASS
9. Detect unknown, unsigned or unauthorised processes — PASS
10. Whitelist/blacklist equivalent — PASS (host behavioural baseline + trust/path policy + suppression/DB rules; no explicit user whitelist/blacklist UI is claimed)
11. Detect processes from temporary or user-writable directories — PASS
12. Generate timestamped alerts with severity and detection reasons — PASS
13. Generate consolidated detection reports — PASS (API and tests; live report generated from read-only snapshot)
14. Process-injection indicators — PASS (limited to implemented indicators; no memory scanner claimed; correlation rules disabled)

Original assignment verdict: **NOT READY FOR SUBMISSION** until the single original-scope runtime action (approved activation to reset the contaminated startup baseline and load the fixed agent) completes. All six mandatory deliverables are prepared.

## B. Extended SentinelWatch SOC platform issues (not internship requirement blockers)

| Item | Current state | Classification |
|---|---|---|
| Historical telemetry accounting discrepancy (8,960 records; fresh simple formula 10,496 including queue) | Not resolved; no loss proven; shutdown evidence missing; fresh read-only counters at 13:50 UTC: 1,320,643 generated, 1,309,417 acknowledged, 730 dropped, 11,372 attempts failed, 140 batches failed | Extended SOC acceptance issue — not used to block internship deliverables |
| Host memory limitations | 424 MB free / 96.5% used / 17 Chrome processes at 19:45 IST | Extended operational issue; also blocks the runtime baseline reset |
| Previous readiness failures | `/ready` 503 at 13:48 UTC from memory check only; database, schema, migrations, config and disk healthy; 103 historical 503s all on `/ready` with zero 500/ingest failures | Extended SOC operational issue |
| Incomplete continuous 60-minute observation | No clean run; earlier run had gaps and timeouts | Extended operational acceptance — explicitly not an internship requirement |
| VMware second endpoint acceptance | Not tested | Extended deployment scope |
| Public deployment | Not done; publication on hold | Extended scope |
| Live email delivery | Disabled; not tested | Extended scope |
| Full 72-hour storage observation | Policy 72 h / 900 s / 45 GB budget / 25 GB reserve configured; full horizon not observed | Extended scope |
| Enterprise-scale performance validation | Isolated benchmark median 937 records/s, p95 525 ms (under memory pressure); no production load test | Extended scope |
| History secret scan | 20 findings (18 generic, 2 JWT) in tests/scripts/docs; no genuine exposure confirmed; earlier 43 count unreconciled | Release review issue — review before publication |

## C. Disclosures retained

- No memory scanning / thread injection detection is implemented. Only heuristic indicators are implemented.
- No explicit user whitelist/blacklist feature exists. The equivalent is behavioural baseline, trust/path checks, suppression and DB rules.
- Live dashboard queue unit fix is in code and built, but the latest actual dashboard screenshot (`card0.jpg`) was captured at 11:31 IST before the queue label fix; `card1.jpg` shows the old "110 batches" label and is retained as historical evidence only. No fresh browser screenshot was captured in this pass because the user's Chrome window is in personal use and the memory gate is closed.
- Controlled synthetic fixtures are labelled SIMULATED and kept separate from live endpoint observations.
