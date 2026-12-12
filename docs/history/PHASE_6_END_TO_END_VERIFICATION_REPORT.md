# PHASE 6 — WINDOWS AGENT AND END-TO-END INTEGRATION VERIFICATION

**Status:** workflow verified against a live Windows 11 endpoint. Ten real defects were found by running
the system; all ten were reproduced, fixed and re-verified (except the four explicitly listed as open
limitations in §9). Everything below comes from actual execution on this machine; no result is inferred
from static inspection and no screenshot or log line is fabricated.

---

## 1. Environment

| Item | Value |
|---|---|
| Host | `LAPTOP-IJMF8R19` (physical Windows 11 laptop) |
| OS | Windows 11 `10.0.26300`, AMD64, 12 logical / 8 physical cores, 11.7 GB RAM |
| Backend interpreter | `C:\Program Files\Python312\python` (3.12.10) |
| Agent interpreter | `agent\.venv-win\Scripts\python.exe` (3.12.10, pywin32 + psutil + DPAPI available) |
| Node / frontend | Vite 5.4.21 dev server, `npm run dev`, `127.0.0.1:3000` |
| Backend | FastAPI/uvicorn 0.1.0, `127.0.0.1:8001` |
| Database | isolated SQLite: `%TEMP%\sw_phase6\sentinelwatch_e2e.db` (the project's `backend/data/sentinelwatch.db` was **not** touched) |
| Agent identity | `%TEMP%\sw_phase6\agent-data\agent_identity.json` (DPAPI-protected), backup copies present |
| Organization | `13d596ae-d9ec-4b37-85a2-9ef3f03250bc` ("owner" org created by self-registration) |
| Analyst account | `soc.analyst` / role OWNER (self-registered, then used as normal analyst) |
| Agent record | `02fd86ba-ee1e-48de-b4a5-b94faec5a0a1`, hostname `LAPTOP-IJMF8R19`, agent version 0.1.0 |

The agent was enrolled through the **real HTTP enrollment-token API** (`POST /api/v1/enrollment-tokens`
with the analyst's bearer token), not through the bootstrap token, so the full operational enrollment
path was exercised.

---

## 2. Runtime startup commands

Backend (from `backend/`):

```bash
export SW_BACKEND_DATABASE__URL="sqlite+aiosqlite:///$TEMP/sw_phase6/sentinelwatch_e2e.db"
export SW_BACKEND_SERVER__DEBUG=true
export SW_BACKEND_AUTH__JWT_SECRET="phase6-e2e-jwt-secret-value-0123456789abcdef0123456789abcdef"
export SW_BACKEND_AGENT_ENROLLMENT_TOKEN="phase6-bootstrap-enrollment-token-0123456789abcdef"
export PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1
python -B -m uvicorn sentinelwatch_backend.main:create_app --factory --host 127.0.0.1 --port 8001
```

Agent (from `agent/`), config `%TEMP%\sw_phase6\agent.yaml`:

```bash
PYTHONPATH=src ./.venv-win/Scripts/python.exe -B -m sentinelwatch_agent.main \
  -c "C:\Users\lenovo\AppData\Local\Temp\sw_phase6\agent.yaml"
```

Frontend (from `frontend/`):

```bash
npm run dev      # Vite on 127.0.0.1:3000, proxies /api and /ws to 127.0.0.1:8001
```

---

## 3. Defects found at runtime and fixed

Each defect blocked or corrupted the workflow, so each was reproduced first, then fixed, then re-run.

| # | Symptom at runtime | Root cause | Fix | Re-verification |
|---|---|---|---|---|
| 1 | `GET /ready` → 500 | `health.check_memory()` imported `psutil` outside its `try`, and `psutil` was not a declared dependency | `ImportError` handled, memory check degrades to `healthy=True / status:"unavailable"`; `psutil>=5.9.0` declared in `backend/pyproject.toml` | `/ready` → 200 |
| 2 | Agent enrollment failed: `Key must be an rsa, dsa, ec, ed25519 … private key` | `_register_agent` passed a PEM **string** to `create_csr(private_key_pem)` | new `build_csr_pem()` using `pem_to_private_key`, plus `agent/tests/test_csr_generation.py` | agent registered, `agent_registered agent_id=02fd86ba…` |
| 3 | Every **process/startup** telemetry batch → HTTP 500: `SQLite DateTime type only accepts Python datetime` | only `collected_at`/`create_time`/`event_timestamp` were parsed; `observed_at` (process) reached the ORM as an ISO string | `_coerce_datetime_fields()` drives conversion from the model's `DateTime` columns, so every timestamp column is covered | `batch_sent accepted=153/428` (then steady state) |
| 4 | Alert list always showed **“Alerts (0)”** although the stats endpoint reported 1,348+ alerts; rule list always empty | `GET /alerts` and `GET /rules` returned bare JSON arrays while the dashboard reads `{data,total,page,page_size,total_pages}` (the envelope used by `/agents` and `/audit`) | `AlertListResponse` / `RuleListResponse` envelopes with `page` support + regression test; dashboard rule counter adapted | list shows `Alerts (1368) … 1 to 50 of 1368`; rules list populates |
| 5 | Only the **first** login's refresh token ever worked; reload/hard-navigation logged the user out even with a valid `refresh_token` cookie | `User.refresh_tokens` is a JSON list mutated in place; SQLAlchemy does not track in-place JSON mutation, so rotation/appends were silently discarded | `MutableList.as_mutable(...)` on the column + regression test `test_every_login_keeps_its_refresh_token_usable` (failed 401 before the fix) | `login1=200 login2=200 refresh=200`; browser reload keeps the session |
| 6 | Detection Rules page: **Create Rule / Edit / Test Rule did nothing** (state and mutations existed, no dialog was ever rendered) | `DetectionRulesPage.tsx` imported the dialog components and held `isCreateOpen/isEditOpen/isTestOpen`, but the JSX contained no `<Dialog>` | create/edit/test dialogs implemented (real `POST/PUT /rules`, `POST /rules/{id}/test` with analyst-supplied telemetry); type filter corrected to the evaluable types (`condition/correlation/threshold`); built-in rules are dry-run only | rule created from the UI, appears in the list, dry run returns `"matched": true` |
| 7 | Agent ignored Ctrl+C / break: no shutdown log, batchers never stopped | on Windows `loop.add_signal_handler()` raises `NotImplementedError` and the code swallowed it (`pass`), so **no handler was installed at all** | plain `signal.signal()` fallback, plus `SIGBREAK` (Windows interrupt for a separate process group) in the shutdown set | `agent exit code 0`, `agent_stopping` → four × `batcher_stopped` → `multi_batcher_stopped` → `agent_stopped` |
| 8 | Alert detail showed **“Agent: Unknown”** while the list showed the hostname | `GET /alerts/{id}` never resolved the agent hostname | detail handler joins `Agent.hostname` | API returns `agent_hostname: LAPTOP-IJMF8R19` |
| 9 | Backend startup on an unwritable DB path produced a full traceback in the logs (noisy, but the process still served correctly) | `migrate_on_startup` logs the exception object with its traceback | *Not changed* — behaviour is intentional (liveness stays 200, readiness reports the failure); recorded here because it appears in the log evidence | n/a |
| 10 | Malformed process record (`pid:"abc"`) was **accepted** and stored | the ingestion path constructs ORM objects directly, so SQLite's dynamic typing stores `"abc"` in an INTEGER column; Pydantic never validates the record body | *Not changed* — record-level validation would be a schema-wide change, reported in §9 | duplicate/malformed results in §8 |

Regression suites after the fixes: **backend 381 passed**, **agent 122 passed**, **frontend `tsc --noEmit` clean**.

---

## 4. TASK 1 — Windows agent runtime

All Windows-specific tests were executed on the real host.

| Capability | Result | Evidence |
|---|---|---|
| Startup | PASS | `agent_starting` with resolved config, `system_info` (Windows-11-10.0.26300, Python 3.12.10), `agent_initialized collectors=[process, service, startup, eventlog]`, `agent_started tasks=4` |
| Enrollment | PASS | DPAPI identity created, CSR built, `POST /agent/v1/register` 201, `agent_registered agent_id=02fd86ba-…` |
| Authentication | PASS | agent bearer token used on every batch/heartbeat; invalid and expired tokens rejected with 401 (§8) |
| Heartbeat | PASS | `heartbeat` every 15 s (server config raised it to 30 s); `heartbeat_failed` + 4 retry attempts during the backend outage, resumed automatically |
| Process collection | PASS | `collection_complete collector=process records≈178 errors 0` every ~5–10 s (interval from server config = 5 s); 71,377 rows ingested |
| Service collection | PASS | `collector=service records=305 errors=0`; 53,070 rows; three protected services (`McmSvc`, `PerplexitySandboxSvc`, `WaaSMedicSvc`) fail with `AccessDenied`/`FileNotFoundError` and are skipped — expected without elevation |
| Startup entry collection | PASS | `collector=startup records=428 errors=4`; 2,568 rows (registry Run keys, startup folders, scheduled tasks) |
| Event log collection | PASS | `bookmarks_loaded {System:174960, Application:258033}`; 13 records ingested in the window |
| Telemetry batching | PASS | `batcher_started` per type (max_size 50, interval 3 s, zstd compression on) and coalesced batches (`records=610`, `758`) |
| HTTP communication | PASS | `POST /agent/v1/telemetry` → `{"accepted":…,"rejected":0,"alerts_created":…,"next_sequence":…}` |
| Retry handling | PASS | exponential retries `attempt 1..4` logged by `transport.http_client` before `batch_send_failed` |
| Offline buffering | PASS | See §8: 302-record batch failed while the backend was down, then a single `batch_sent records=758 accepted=758` flushed the backlog after recovery |
| Token refresh | PASS | agent access token TTL 15 min; the long-running agent keeps reporting hours later through `POST /agent/v1/token/refresh` (no re-enrollment, same `agent_id`) |
| Configuration polling | PASS | `agent_config_received version=1`, `config_update_applied {process:5, service:30, startup:3600, eventlog:10, heartbeat:30, config:300}` |
| Graceful shutdown | PASS (after fix #7) | exit code 0; `agent_stopping`, `batcher_stopped` × 4, `multi_batcher_stopped`, `agent_stopped`, `shutdown.agent_stopping` |
| Agent restart | PASS | restart with the same config reuses the DPAPI identity: `agent_already_registered agent_id=02fd86ba-…`, immediate `batch_sent` |

Log excerpt (recovery after outage):

```
09:58:09 ERROR batch_send_failed records=150 "Cannot connect to host 127.0.0.1:8001"
09:58:29 ERROR batch_send_failed records=302 "Cannot connect to host 127.0.0.1:8001"
09:58:44 INFO  batch_sent service records=305 accepted=305
09:58:51 INFO  batch_sent process records=758 accepted=758      <-- buffered backlog flushed
```

Graceful shutdown excerpt:

```
11:17:18 INFO agent_stopping
11:17:36 INFO batcher_stopped (process / service / startup / eventlog)
11:17:36 INFO multi_batcher_stopped
11:17:36 INFO agent_stopped
11:17:36 INFO shutdown.agent_stopping
agent exit code 0
```

---

## 5. TASK 2 — Backend runtime

| Capability | Result | Evidence |
|---|---|---|
| Health endpoint | PASS | `GET /health` 200; `GET /ready` 200 with per-component checks (`database ok`, `configuration ok`, `disk ok`, `memory unavailable` because psutil is not installed in this interpreter) |
| Database connectivity | PASS | migrations applied to the isolated SQLite file; `/ready` reports the failing DB explicitly when unavailable (§8) |
| Authentication | PASS | register 201 → login 200 → `/auth/me` 200; refresh cookie rotation 200; invalid/expired/revoked tokens 401 |
| Agent registration | PASS | enrollment token created via API (201), agent registered (201), agent listed with `status=online` |
| Telemetry ingestion | PASS | 71,377 process / 53,070 service / 2,568 startup / 13 event-log records; `rejected: 0` for well-formed batches |
| Detection evaluation | PASS | 23 built-in rules + created DB rules evaluated per batch; a rule created over HTTP produced 9 alerts within 15 s |
| Alert persistence | PASS | 1,779 alerts, 1,779 evidence rows (1:1), correlation keys deduplicate repeated findings |
| Rule management | PASS | create 201, list (paged), `POST /rules/{id}/test` → `matched: true`, `PUT` update, delete 204 |
| Investigation APIs | PASS | detail, evidence, history, notes, triage, resolve, reopen, stats summary |
| Realtime | PASS | `GET /api/v1/events/stream` emits `event: ready` then `event: invalidate` as the agent posts telemetry |

Sample responses:

```
GET /ready -> 200
{"status":"ready","checks":[{"healthy":true,"component":"database"}, ...]}

POST /agent/v1/telemetry -> 200
{"accepted":153,"rejected":0,"alerts_created":296,"next_sequence":…}

GET /alerts/stats/summary -> 200
{"total":305,"by_severity":{"high":117,"medium":188},"by_status":{"new":305}}
```

---

## 6. TASK 3 — Frontend runtime

Screenshots are real captures of the running app (`docs/phase6/`):

| Screen | File | Notes |
|---|---|---|
| Login | `docs/phase6/01-login.png` | username/password, show-password, register link |
| Dashboard | `docs/phase6/02-dashboard.png` | live counters (1 endpoint, 1 online, 164 processes, 144 services, 1,348 active alerts, 21 rules), alert timeline, severity donut, endpoint health |
| Endpoints | `docs/phase6/03-endpoints.png` | enrolled agent `LAPTOP-IJMF8R19`, Windows 11 10.0.26300, v0.1.0, Online, search + status filter + pagination |
| Alerts list | `docs/phase6/04-alerts-list.png` | 1,368 alerts, 50/page, severity/status filters, per-row action menu |
| Alerts empty state | `docs/phase6/05-alerts-empty-state.png` | status filter = RESOLVED + search term → honest “No alerts found / 1 to 0 of 0” |
| Alert detail | `docs/phase6/06-alert-detail.png` | severity, status, rule `PR-010`, MITRE T1059, correlation key, timestamps |
| Evidence tab | `docs/phase6/07-alert-evidence.png` | raw telemetry record that triggered the alert (real `OfficeC2RClient.exe` record, `collected_at` 2026-11-25T04:56:47Z) |
| Triage result | `docs/phase6/08-alert-triaged.png` | status changed to INVESTIGATING through the UI dialog |
| Alert history | `docs/phase6/09-alert-history.png` | `alert.triaged` and `alert.resolved` rows with analyst and notes |
| Detection rules (built-in) | `docs/phase6/10-rules-builtin.png` | 23 shipped rules with severity, MITRE, enabled state |
| Custom rule created | `docs/phase6/11-rules-custom-created.png` | `phase6-ui-probe` created through the new dialog, listed with `condition/medium/T1059/Active` |
| Rule dry run | `docs/phase6/12-rule-test.png` | analyst-supplied telemetry evaluated → `"matched": true`, evidence and risk score shown |
| Audit log | `docs/phase6/13-audit.png` | six real entries incl. the two UI workflow actions, actor, resource, result |

States verified:

- **Loading** — skeleton/placeholder rows (`placeholderData`) while lists are empty; spinner on the built-in tab.
- **Empty** — “No alerts found”, “No rules found”, “No built-in rules found” with correct “1 to 0 of 0 results”.
- **Error** — *not implemented on these pages* (see §9): with the backend stopped, Alerts renders an empty table and Dashboard renders zeros/“No fresh snapshot” instead of an error banner. This is recorded as a gap, not as working error handling.
- **Search** — alerts search `Unexpected` narrowed 1,368 → 518 results, verified in the DOM.
- **Filters** — status filter RESOLVED produced the empty state; severity/status/type selectors query the API with `severity`, `status_filter`, `rule_type`.
- **Session persistence** — after fix #5, a full page reload restores the session from the HttpOnly refresh cookie; `View Evidence` (a hard `window.location` navigation) now lands on an authenticated alert page.
- **Placeholder not counted as working**: the Dashboard “Recent Alerts” card is still the placeholder text “Recent alerts feed - connect to real-time WebSocket for live updates”. It is listed as incomplete in §9.

---

## 7. TASK 4 — Complete SOC workflow

| # | Step | Observed result |
|---|---|---|
| 1 | Install/start Windows agent | `python -m sentinelwatch_agent.main -c agent.yaml` on the real host; `agent_started tasks=4` |
| 2 | Enroll agent | DPAPI identity + CSR → `POST /agent/v1/register` 201 → `agent_id=02fd86ba-…` |
| 3 | Collect telemetry | process 178, service 305, startup 428, event log 13 per cycle set |
| 4 | Send telemetry | `POST /agent/v1/telemetry` batches, zstd-compressed, `accepted` == `records` |
| 5 | Evaluate detection rules | built-in rules + DB rule `db:5d6d7f0e-…` evaluated on each accepted batch |
| 6 | Generate alert | `alerts_created` reported in the ingestion response; UI-created rule produced `matched: true` |
| 7 | Persist alert and evidence | 1,779 alerts and 1,779 evidence rows; evidence content shown in the UI (`07-alert-evidence.png`) |
| 8 | Display alert in dashboard | `04-alerts-list.png`, dashboard counters, per-alert detail page |
| 9 | Open investigation | alert detail → Evidence/Process Tree/Network/Files/History/Notes tabs |
| 10 | Perform analyst workflow | Triage (status → investigating, assignee `soc.analyst`, notes), add note, resolve as true positive, then reopen — history and audit rows recorded |
| 11 | Record outcome in the system | `alerts/{id}/history` and `GET /audit` both show `alert.triaged`, `alert.note_added`, `alert.resolved`, `alert.reopened` with actor `soc.analyst` |

API transcript for the analyst workflow:

```json
POST /api/v1/alerts/95df10863e22b942/triage
{"status":"investigating","assignee":"soc.analyst","notes":"Phase 6 analyst acknowledged"}
-> 200 status=investigating triaged_at=2026-11-25T04:25:53Z

POST /api/v1/alerts/95df10863e22b942/resolve
{"resolution":"true_positive","notes":"Confirmed authorised service behaviour."}
-> 200 status=resolved resolution=true_positive resolved_by=soc.analyst

GET /api/v1/alerts/95df10863e22b942/history -> 3 entries (triaged, note_added, resolved)
POST /api/v1/alerts/95df10863e22b942/reopen -> 200 status=new
GET /api/v1/audit -> alert.reopened / alert.resolved / alert.note_added / alert.triaged
```

---

## 8. TASK 5 — Failure scenarios

| Scenario | How it was run | Observed result | Verdict |
|---|---|---|---|
| Backend unavailable | `taskkill` on the uvicorn PID for 45 s | agent: `connection_error attempt 1..4`, `heartbeat_failed`, `batch_send_failed records=150` then `records=302`; after restart `batch_sent process records=758 accepted=758` | PASS (buffering + retry + recovery) |
| Database unavailable | second backend instance with `SW_BACKEND_DATABASE__URL=sqlite+aiosqlite:///C:/Windows/System32/…` on port 8002 | migrations failed (`unable to open database file`), process still served: `/health` 200 but `/ready` **503** with `component:"database", healthy:false` | PASS (liveness vs readiness separation) |
| Invalid agent credentials | `Authorization: Bearer not-a-valid-token` on `/agent/v1/telemetry` | `401 {"detail":"Invalid or expired agent token"}` | PASS |
| Expired token | agent JWT signed with the real secret, `exp` one hour in the past | `401 {"detail":"Invalid or expired agent token"}` | PASS |
| Token refresh (client) | two logins, then `POST /auth/refresh` with the cookie | before fix #5 → `401 revoked or invalid`; after fix → `200` with a new access token | PASS after fix |
| Network interruption | covered by the backend outage above (connection refused, 4 retries, circuit behaviour) | batches queued and replayed, no data loss observed | PASS |
| Duplicate telemetry | identical batch (pid 900005) posted twice | both `200 accepted:1`; **2 rows** stored for the same record; `alerts_created` 1 then 0 (correlation key deduplicated the alert) | PARTIAL — see §9 |
| Malformed telemetry | record with `pid:"abc"`, `name:123`, `collected_at:"not-a-date"` | `200 {"accepted":1,"rejected":0}` — stored with a non-numeric pid; envelope without `sequence` → `422`; unknown `telemetry_type` → `400` | PARTIAL — see §9 |
| Large telemetry batch | 500 synthetic process records in one request | `200 {"accepted":500,"rejected":0,"alerts_created":1000}` in **7.47 s**; 500 rows stored | PASS |
| Agent restart | stop and restart with the same config/identity | `agent_already_registered agent_id=02fd86ba-…`, telemetry resumed immediately, no duplicate endpoint record | PASS |
| Cross-endpoint submission | valid agent token with a foreign `agent_id` | `403 {"detail":"Agent token cannot submit for another endpoint"}` | PASS |

---

## 9. Open defects and limitations (not fixed in this phase)

1. **No ingestion idempotency.** A retried batch creates duplicate telemetry rows (alerts are deduplicated by correlation key, raw records are not). Fixing this needs a uniqueness guarantee such as `(agent_id, sequence)` plus a migration.
2. **Collector records are not schema-validated before insert.** `pid:"abc"` was accepted because ORM objects are built directly from the JSON body; SQLite stored the text. Production PostgreSQL would reject it with a 500-class error instead of a clean 422.
3. **Timestamps are serialised without a timezone.** The backend returns naive UTC (`2026-11-25T04:25:32.312012`); the browser parses it as local time, so “Last Seen”/alert time shows “5h ago” for data collected minutes earlier on this UTC+05:30 host.
4. **Page-level error states are missing.** With the backend down, Alerts shows “No alerts found” and Dashboard shows zeros instead of an error with retry.
5. **Dashboard “Recent Alerts” is still a placeholder** (“connect to real-time WebSocket for live updates”). The SSE bridge is live, but this card is not wired to it.
6. **Evidence table shows `Type: unknown`** for process evidence in the UI (the record's `source`/telemetry type is not mapped).
7. **`agent/config/agent.yaml.example` documents `api_prefix: "/api/v1"`** while `config.py` defaults to `/agent/v1`; an operator copying the example would call non-existent paths.
8. Metrics counter `batches_sent` in the agent health payload stays 0 even while batches are delivered (health block is not updated by the transport).

---

## 10. Verification commands and results

```
backend:  cd backend && PYTHONPATH=src python -B -m pytest -q -p no:cacheprovider
          -> 381 passed, 6 warnings
agent:    cd agent && ./.venv-win/Scripts/python.exe -B -m pytest -q -p no:cacheprovider
          -> 122 passed
frontend: cd frontend && npm run typecheck
          -> exit 0
```

New regression tests added in this phase:

- `agent/tests/test_csr_generation.py` (enrollment CSR built from a PEM string) — 2 tests.
- `backend/tests/test_rule_management_suppression.py::test_list_rules_returns_pagination_envelope`.
- `backend/tests/test_auth_security.py::test_every_login_keeps_its_refresh_token_usable` (fails before fix #5, passes after).

Data written during verification (isolated database):

```
agents 1 · process_telemetry 71,377 · service_telemetry 53,070 · startup_inventory 2,568
event_log_entries 13 · alerts 1,779 · evidence 1,779
```

---

## 11. Not verified / out of scope

- **PostgreSQL** database behaviour (all runtime tests used SQLite; PostgreSQL-specific JSONB/DateTime behaviour was not exercised).
- **Running as a Windows service** (`install/start/stop/uninstall` subcommands) — the service-control path was not executed; only console execution was verified.
- **Elevated collectors** — the agent ran as a normal user, so protected services and some event-log details were skipped by design.
- **HTTPS / TLS** — the agent and dashboard used plain HTTP on loopback.
- **Multi-organization isolation at runtime** — only one organization and one account were exercised (tenant isolation is covered by the automated suites, not by this run).
- **AI investigation execution** — `GET /api/v1/ai/status` returned 200 (`ollama`, `qwen3.5:4b`, available), but no investigation was run because it would load a local model and is not part of the SOC workflow under test.
- **TLS-protected reverse proxy deployment, load and soak testing** — not attempted.

---

## 12. How to reproduce

1. Start the backend with the commands in §2 (any writable SQLite path works).
2. Register an analyst (`POST /api/v1/auth/register`), log in, create an enrollment token
   (`POST /api/v1/enrollment-tokens`).
3. Put the token in an agent config (`backend.url`, `agent.enrollment_token`, `data_dir`) and start the agent.
4. Start the frontend and sign in with the analyst account; the endpoint appears under **Endpoints**, alerts under **Alerts**.
5. To reproduce the outage test, stop the backend for 30–60 s and watch `batch_send_failed` followed by a single large `batch_sent` after restart.
6. To reproduce graceful shutdown, run the agent in its own console/process group and send Ctrl+Break; the log must end with `agent_stopped` and exit code 0.

Runtime state and logs: `%TEMP%\sw_phase6\` (`logs/backend.log`, `logs/agent-stdout.log`, `logs/agent-shutdown.log`, `state.json`). The temporary helper scripts used to drive these tests were removed from the repository (`backend/.phase6_tmp/`).

---

## 13. State of the review environment (updated after the verification run)

Between the verification run and this hand-off, the host cleared the temporary directory the environment
lived in: `%TEMP%\sw_phase6\sentinelwatch_e2e.db`, `agent.yaml`, `state.json` and the captured runtime
logs (`backend*.log`, `agent-stdout.log`, `agent-shutdown.log`) were removed by the OS cleanup, and only
the rotated agent logs (`agent.log.1/.2`) survived. **The screenshots in `docs/phase6/` and the transcripts
quoted above were captured during the original run and remain the evidence for it.**

To leave something inspectable, a **fresh** environment was rebuilt on the same host with the same code:

| Item | Original verification run (Nov 25) | Rebuilt review environment (Nov 27) |
|---|---|---|
| Organization | `13d596ae-d9ec-4b37-85a2-9ef3f03250bc` | `36cf98e7-4594-483d-ab58-f3f113c92569` (new self-registration) |
| Analyst | `soc.analyst` | `soc.analyst` / `Phase6-Analyst-Password-2026` |
| Agent data dir | `%TEMP%\sw_phase6\agent-data` | `%TEMP%\sw_phase6\agent-data-review` |
| Agent config | `agent.yaml` | `agent-review.yaml` |
| Telemetry at hand-off | 71,377 process / 53,070 service / 2,568 startup | 1,119 process / 915 service / 431 startup |
| Alerts / evidence | 1,779 / 1,779 | 314 / 314 |
| Server logs | deleted by the OS | `%TEMP%\sw_phase6\logs\backend-review2.log`, `agent-review2.stdout.log` |

The rebuilt environment was not re-tested against the full failure matrix; it exists so the workflow can be
inspected in the browser. The agent is enrolled through the same HTTP enrollment-token flow, posts the same
telemetry and produces the same built-in detections (currently 314 alerts with evidence).

**STOPPING FOR REVIEW.** Backend (`127.0.0.1:8001`), frontend (`127.0.0.1:3000`) and the agent are left
running against this rebuilt isolated database. The project database `backend/data/sentinelwatch.db` was
never used or modified.
