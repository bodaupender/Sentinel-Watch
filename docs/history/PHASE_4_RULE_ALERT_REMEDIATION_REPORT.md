# PHASE 4 — RULE MANAGEMENT AND ALERT LIFECYCLE

**Scope:** SW-008 (database rules never evaluated), SW-009 (rule test endpoint returns HTTP 500), SW-014 (suppression never applied during alert creation), plus verification of the alert lifecycle (Task 4) and an end-to-end rule → alert → suppression flow (Task 5).

**Date:** 2026-11-25
**Repository state:** working tree on `main`, HEAD `e3cce92`, nothing committed.
**Environment:** Windows 11, Python 3.12, backend `pytest` against real SQLite + real FastAPI ASGI app.

---

## 1. Executive summary

All three findings were reproduced and are fixed. Investigating them uncovered **six additional defects on the same code paths**, without which the findings could not actually be closed:

| # | Defect | Consequence | Status |
|---|--------|-------------|--------|
| 1 | `api/v1/rules.py` used `logger` but never defined it (`get_logger` imported only) | **Every** rule create/update/promote/demote/delete raised `NameError` → HTTP 500. No database rule could be created at all. | Fixed |
| 2 | `api/v1/suppression.py` had the same undefined `logger` | Every suppression create/update/delete raised `NameError` → HTTP 500. No suppression could be created. | Fixed |
| 3 | `agent_communication.py` imports `uuid as uuid_mod` but evidence creation calls `uuid.uuid4()` | Alert creation raised `NameError` → HTTP 500 for any batch that detected something. | Fixed |
| 4 | A function-local `import json` inside `submit_telemetry` shadowed the module import | Evidence sizing raised `NameError: cannot access free variable 'json'` → HTTP 500. | Fixed |
| 5 | `_record_to_telemetry_dict` put a `datetime` into evidence | `TypeError: Object of type datetime is not JSON serializable` when writing `Evidence.raw_records`. | Fixed |
| 6 | `POST /alerts/bulk/triage` was declared after `POST /alerts/{alert_id}/triage` | The literal "bulk" was captured as an `alert_id`; bulk triage was unreachable (always 404). | Fixed (route order) |

Two further defects were found **by** the end-to-end run rather than by reading code:

| # | Defect | Consequence | Status |
|---|--------|-------------|--------|
| 7 | The rule test endpoint evaluated a draft/staging/disabled rule as inactive | Testing a rule before promoting it returned `matched=false` for telemetry that matched — the opposite of "meaningful evaluation results". | Fixed |
| 8 | `GET /alerts` accepted only `?status_filter=`; `?status=` was silently ignored | An analyst filtering by status received **every** alert, including ones of other statuses. | Fixed (both spellings accepted) |

Because of defects 1–5, the pre-remediation system could not create a database rule, could not create a suppression, and **could not create any alert at all** from telemetry — the engine ran, matched, and then the request died while persisting the finding. That is why SW-008 and SW-014 were observed as "rules are not evaluated" and "suppression is not applied": neither feature had ever completed a single successful alert write.

**Verification (all executed, real results):**

| Check | Command | Result |
|---|---|---|
| Backend suite | `python -B -m pytest -q` in `backend/` | **356 passed, exit 0** (308 before this phase + 48 new) |
| Agent suite | `python -B -m pytest -q` in `agent/` | **120 passed, exit 0** |
| Frontend | `npm run typecheck` in `frontend/` | **exit 0** |
| Phase 4 tests | `pytest tests/test_rule_management_suppression.py` | **48 passed** |
| End-to-end flow | scripted run against the real app + real SQLite file | 19/19 requests returned 200/201 (transcript in §7) |

---

## 2. Root cause analysis

### SW-008 — database rules were not evaluated

Three independent reasons, all on the ingestion path (`api/v1/agent_communication.py`):

1. **The engine was built from built-ins only.**
   ```python
   engine = DetectionEngine(ALL_RULES, baseline=get_baseline_store())
   ```
   No stored rule was ever loaded, for any tenant.
2. **The representations did not match.** The detection engine evaluates `DetectionRule` pydantic objects; `DetectionEngine.add_rule` reads `rule.rule_id`, `rule.category`, `rule.is_active()`. The rules API stored a SQLAlchemy `Rule` row (`id`, `name`, `display_name`, `condition`, `status`, …) and handed that row to the engine.
3. **No rule could be created in the first place** (defect 1): `create_rule` called an undefined `logger` after `commit()`, raising `NameError` → HTTP 500.

### SW-009 — rule test endpoint returned HTTP 500

`test_rule` did:

```python
rule = (await db.execute(select(Rule).where(...))).scalar_one_or_none()
...
engine = DetectionEngine([rule])          # SQLAlchemy row
return _dry_run(rule.rule_id, rule.name, engine, test_data)
```

`DetectionEngine([rule]) → add_rule(rule) → rule.rule_id` raises `AttributeError: 'Rule' object has no attribute 'rule_id'`, which the app's global exception handler converts to HTTP 500. The built-in branch had already been repaired in an earlier phase; the stored-rule branch had not. Reproduced before the fix: `POST /api/v1/rules/{id}/test` → **500**. After: **200** with a full evaluation result (§7, steps 3a/3b).

### SW-014 — suppression not applied during alert creation

`SuppressionRule` had a model, a full CRUD API and a UI surface, but `submit_telemetry` never read the table. An alert was always written with `status="new"`. Additionally, suppressing required *creating* a suppression, which returned HTTP 500 because of defect 2.

---

## 3. TASK 1 — Database rule execution

### 3.1 What the rule lifecycle does now

| Operation | Endpoint | Behaviour after remediation |
|---|---|---|
| Create | `POST /api/v1/rules` | Validates `rule_type`, condition syntax, `severity`, `status`; rejects duplicate names in the organisation with **409**; stores `author`/`owner`; reports `evaluation_supported`. |
| Store | `rules` table | Unchanged schema; `status` is `Enum(RuleStatus)` (stored as the member name). |
| Load | `load_active_db_rules()` | Selects rows for the agent's organisation where `status == ACTIVE` and `deleted_at IS NULL`, converts each to `DetectionRule`, and **skips** (with a warning) any row whose condition no longer parses or whose `rule_type` has no evaluator. |
| Validate | `validate_condition()` | On create, update, promote **and** on load. An invalid condition can no longer enter the table, and a legacy bad row cannot break ingestion. |
| Enable | `POST /{id}/promote` | Re-validates the condition, sets `status = active`, records `promoted_from_staging_at` / `promoted_by`. |
| Disable | `PUT /{id}` with `{"status": "disabled"}` or `POST /{id}/demote` | `disabled` or `staging`; both are excluded from loading. |
| Evaluate | `submit_telemetry` | `DetectionEngine(ALL_RULES + db_rules, baseline=…)`. |
| Update | `PUT /{id}` | Validates, bump version and `condition_version`, sets `updated_at`, and **commits once** (the previous implementation incremented `version` after an unreachable `return`). |
| Delete | `DELETE /{id}` | Hard delete scoped to the caller's organisation; returns 204. |

### 3.2 The adapter

New module `detection_rules/db_rules.py`:

* `db_rule_id(row_id) -> "db:<uuid>"` — stored-rule ids can never collide with a built-in id (`PR-001`) and the origin of an alert is visible from `Alert.rule_id`.
* `rule_from_orm(row) -> DetectionRule` — maps `id → rule_id`, `display_name → rule_name`, `rule_type → rule_type`, `status → status`/`enabled`, keeps `mitre_techniques`/`mitre_tactics`/`version`/`author`, and supplies the two values the table has no columns for (`confidence = 50.0`, `duplicate_window_seconds = 3600`).
* `load_active_db_rules(db, organization_id) -> List[DetectionRule]`.

Only `rule_type == "condition"` rules are loaded. `correlation` and `threshold` rows are stored for authoring but have no evaluator, so loading them would add rules that can never fire; the API now returns `evaluation_supported: false` and a `warning` when such a rule is created rather than pretending it is live.

### 3.3 Tenant scope

`load_active_db_rules` filters on `Rule.organization_id == agent.organization_id`, where the agent is resolved from its bearer token. A rule created in organisation A is never present in organisation B's engine.

**Verified:** `test_database_rule_is_not_applied_across_tenants` (other tenant's telemetry produces no `db:` alert).

### 3.4 Persistence across backend restarts

**Verified:** `test_rule_persists_across_database_restart` writes a rule through one engine, disposes that engine, opens a **new** engine + session against the same SQLite file, and loads the rule through `load_active_db_rules` — the rule and its condition are identical. Nothing about detection is held in process memory except the behavioural baseline (see §9).

### 3.5 Tests

| Test | Proves |
|---|---|
| `test_rule_created_via_api_is_evaluated_on_telemetry` | Rule created through the API produces an alert with `rule_id = db:<id>`, correct name/severity/status |
| `test_rule_alert_carries_the_agent_identity` | Alert is bound to the reporting agent and has a dedup key |
| `test_disabled_rule_is_not_evaluated` / `test_draft_rule_is_not_evaluated` | Lifecycle state gates evaluation |
| `test_rule_promoted_to_active_starts_detecting` | Promote makes it live |
| `test_disabling_rule_through_api_stops_detection` | `PUT {"status": "disabled"}` removes it from detection |
| `test_rule_with_invalid_condition_does_not_break_ingestion` | One bad row is skipped; the valid rule still fires; ingestion returns 200 |
| `test_database_rule_is_not_applied_across_tenants` | Tenant isolation |
| `test_rule_persists_across_database_restart` | DB persistence |
| `test_demote_to_staging_then_promote` | `staging` round-trip (previously `LookupError` → 500) |
| `test_delete_removes_rule_and_stops_detection` | Delete is effective |
| `test_duplicate_rule_name_is_rejected` | 409 instead of a 500 from the unique index |
| `test_update_advances_version_and_condition_version` / `test_updated_condition_is_used_by_detection` | Update semantics are real |

---

## 4. TASK 2 — Rule test endpoint

### 4.1 Verification matrix

| Aspect | Finding |
|---|---|
| Request schema | `{"telemetry": {...}, "expected": true|false|null}` (`RuleTestRequest`). `telemetry` is required; `expected` is optional and turns the call into an assertion. |
| Rule validation | The stored condition is validated before evaluation; a structurally invalid condition returns **422** with `Rule condition is invalid: …`, never 500. |
| Test telemetry | Evaluated through the same `DetectionEngine` path used for live telemetry (`_normalize_telemetry`, `ConditionEvaluator`), so the test and the live verdict cannot diverge. |
| Evaluation | `DetectionEngine([rule]).evaluate(telemetry)`. The engine rule is explicitly marked active for the dry run: testing exists to answer "would this fire?" for a **draft/staging/disabled** rule. |
| Response schema | `{"rule_id", "rule_name", "matched", "result"}`; `result` is the full `to_alert_dict()` (severity, confidence, risk score, description, evidence fields, MITRE technique) or `null`. |
| Exception handling | Invalid condition → 422; expectation mismatch → 422 with both values; unknown rule → 404; no other exception path remains. |
| Authorization | `get_current_analyst` + `get_current_organization`. A user without a membership is rejected by the real dependency chain (**403**, verified by `test_requires_analyst_membership`). |

### 4.2 Before / after

```
BEFORE  POST /api/v1/rules/7a7d…/test     ->  HTTP 500
        (AttributeError: 'Rule' object has no attribute 'rule_id')

AFTER   POST /api/v1/rules/dde8…/test     ->  HTTP 200
        {"rule_id": "db:dde8…", "rule_name": "Beacon process observed",
         "matched": true,
         "result": {"rule_id": "db:dde8…", "severity": "high", "confidence": 50.0,
                    "risk_score": 35.0, "description": "Beacon process observed: beacon.exe",
                    "evidence": {"rule_id": "db:dde8…", "telemetry_source": "process",
                                 "condition": "process_name == \"beacon.exe\"",
                                 "fields": {"process_name": "beacon.exe"}}}}
```

Built-in rules are testable through the same endpoint (`test_builtin_rule_can_be_tested`, `PR-008` → `matched: true`).

### 4.3 Authorization evidence

```
$ curl -X POST /api/v1/rules/PR-008/test        # authenticated user, no org membership
< HTTP 403
```

`test_requires_analyst_membership` overrides only `get_current_user`; the real `get_current_organization` chain performs the rejection.

---

## 5. TASK 3 — Suppression

### 5.1 Semantics

New module `detection_rules/suppression.py`. Suppression is evaluated **per candidate alert, inside ingestion, before the alert is written**.

| Dimension | Rule |
|---|---|
| **Tenant scope** | Only `SuppressionRule` rows whose `organization_id` equals the reporting agent's organisation are loaded. There is no cross-tenant path. |
| **Time window / expiration** | A suppression applies only while `is_active` and `expires_at` is `NULL` or in the future. `expires_at` is coerced to UTC (SQLite returns naive datetimes) and re-checked **per alert**, so a suppression that lapses mid-batch stops applying. |
| **Rule-based** | `rule_type = "rule"`: `target_id` must equal the alert's `rule_id` (`db:<uuid>`) or `rule_name`. Other rules are untouched. |
| **Agent-based** | `rule_type = "agent"`: `target_id` must equal the reporting agent id. |
| **Global** | `rule_type = "global"`: matches any alert in the tenant. |
| **Alert-based** | `rule_type = "alert"`: targets an existing alert id; a new alert has no id yet, so it never applies at creation (alert-level suppression remains a triage action). |
| **Severity** | When `severity` is set, the alert's severity must equal it (case-insensitive). |
| **Matching conditions** | A non-empty `condition` is parsed and evaluated with the same `ConditionEvaluator` used by detection rules, against the normalised telemetry that triggered the alert. Empty condition = match (scoped by the other dimensions). |
| **Fail-safe** | A suppression whose condition cannot be parsed matches **nothing** and logs `suppression_condition_invalid`. An unreadable expression must never behave like "match all". The API also rejects such a condition at authoring time (422). |
| **Audit** | Every applied suppression writes an `audit_log` row: `action = "alert.suppressed"`, `actor_type = system`, `actor_id = detection-engine`, resource = the alert, details = suppression id, name, scope, reason, rule id/name, severity, agent id. |

### 5.2 "Suppression must not silently discard unrelated alerts"

Two independent guarantees:

1. **Matching cannot over-reach**: scope + severity + condition must *all* agree. A rule-scoped suppression for rule A has no effect on rule B's alert.
2. **Nothing is discarded**: a suppressed finding is still **created** as an `Alert` with `status="suppressed"`, `resolution="suppressed"`, an explanatory `triage_notes`/`resolution_notes`, and its full `Evidence` row. It is excluded from the response's `alerts_created` count (it is not a new actionable alert) and is fully visible in the alert list, evidence endpoint and history.

`test_suppression_does_not_discard_unrelated_alerts` creates two rules that both fire on the same record, suppresses one, and asserts the response contains exactly one new alert, with `db:<A> → suppressed` and `db:<B> → new`.

### 5.3 Tests

`TestSuppression` (15 cases): global scope, rule scope (match and non-match), agent scope (match and non-match), severity filter, condition-based match/non-match, expired suppression ignored, future expiry still suppresses, inactive ignored, tenant isolation, invalid condition does not suppress everything, audit row written, unrelated alert preserved, suppressed alert reviewable with evidence.

### 5.4 API hardening (same file)

`api/v1/suppression.py` additionally: defines its logger; validates `rule_type` against `SuppressionType` (previously a raw string reached an `Enum` column → 500); validates severity and condition; requires `target_id` for `rule`/`agent` scopes (a scoped suppression with no target can never match); filters by `SuppressionType` rather than a raw string (the enum filter silently returned nothing); and declares `response_model=List[SuppressionRuleResponse]` instead of `list` (raw ORM objects).

---

## 6. TASK 4 — Alert lifecycle verification

| Stage | Endpoint | Verified behaviour |
|---|---|---|
| Creation | `POST /agent/v1/telemetry` | Alert + evidence + audit written in one transaction; `alerts_created` counts only non-suppressed alerts |
| Deduplication | ingestion | `dedup_key = sha256(rule_id \| agent_id \| entity)[:16]`, window from the rule (`3600 s` for stored rules); a duplicate within the window creates no alert and no evidence |
| Acknowledgement / assignment | `POST /alerts/{id}/triage` | Sets status, assignee (defaults to the caller), notes, `triaged_at`; writes `alert.triaged` |
| Investigation | same endpoint with `status="investigating"` | Status transition recorded with old/new status |
| Resolution | `POST /alerts/{id}/resolve` | Validates resolution against `true_positive/false_positive/benign/suppressed`; sets `resolution`, `resolution_notes`, `resolved_at`, `resolved_by`; writes `alert.resolved` |
| Reopening | `POST /alerts/{id}/reopen` **(new)** | Returns status to `new` and clears `resolution`, `resolution_notes`, `resolved_at`, `resolved_by`, `triaged_at`; writes `alert.reopened`; 400 when the alert is already open |
| Evidence preservation | `GET /alerts/{id}/evidence` | Raw telemetry preserved, including for suppressed alerts |
| Audit history | `GET /alerts/{id}/history` | Returns `alert.triaged`, `alert.resolved`, `alert.reopened`, `alert.suppressed`, `alert.note_added` in timestamp order |

Defects fixed on this path:

* `AlertResponse.from_orm(...)` (deprecated, and inconsistent with the `model_validate(..., from_attributes=True)` used by the list/get endpoints) replaced in triage, resolve and bulk triage.
* `POST /alerts/bulk/triage` moved **before** `POST /alerts/{alert_id}/triage`; it was unreachable because the path parameter captured the literal `bulk`.
* Bulk triage now writes one `alert.triaged` audit row per alert (previously it changed state with no audit trail at all).
* `GET /alerts?status=…` now filters; `?status_filter=…` (what the UI sends) keeps working.

---

## 7. TASK 5 — End-to-end run

Real FastAPI application, real SQLite file database, real detection engine, real evidence/audit writes. Only identity/tenant resolution is injected through FastAPI dependency overrides (the same seam the test suite uses); routing, validation, persistence, detection, suppression and audit are the product code. The harness was a temporary script and has been removed.

```
1.  POST /api/v1/rules                                   -> 201   (draft rule created)
2.  GET  /api/v1/rules                                   -> 200   (persisted)
3a. POST /api/v1/rules/{id}/test   (matching sample)     -> 200   matched=true
3b. POST /api/v1/rules/{id}/test   (other sample)        -> 200   matched=false
4.  POST /api/v1/rules/{id}/promote                      -> 200   status=active
5.  POST /agent/v1/telemetry                             -> 200   alerts_created=1
6.  GET  /api/v1/alerts                                  -> 200   db:<id> alert, status=new
6b. GET  /api/v1/alerts/{id}/evidence                    -> 200   raw telemetry preserved
7.  POST /api/v1/suppressions                            -> 201   rule-scoped + condition
8a. POST /agent/v1/telemetry   (matching suppression)    -> 200   alerts_created=1  (only PR-010; db rule suppressed)
8b. POST /agent/v1/telemetry   (unrelated account)       -> 200   alerts_created=2  (db rule NOT suppressed)
9a. GET  /api/v1/alerts?status=new                       -> 200   only status=new
9b. GET  /api/v1/alerts?status=suppressed                -> 200   only status=suppressed
9c. GET  /api/v1/alerts/{suppressed}/evidence            -> 200   evidence preserved
10a.POST /api/v1/alerts/{id}/triage                      -> 200   investigating
10b.POST /api/v1/alerts/{id}/resolve                     -> 200   resolved / true_positive
10c.POST /api/v1/alerts/{id}/reopen                      -> 200   new, resolution cleared
10d.GET  /api/v1/alerts/{id}/history                     -> 200   3 transitions
```

### 1. Create the rule (draft)

```http
POST /api/v1/rules
{
  "name": "beacon-process-name",
  "display_name": "Beacon process observed",
  "description": "Detects the Acme beacon client by image name",
  "rule_type": "condition",
  "condition": "process_name == \"beacon.exe\"",
  "severity": "high",
  "status": "draft",
  "mitre_techniques": ["T1059.001"]
}
```
```json
HTTP 201
{"id": "dde8b36d-9249-4be9-9eb1-5bf13657b45f", "name": "beacon-process-name",
 "display_name": "Beacon process observed", "rule_type": "condition",
 "condition": "process_name == \"beacon.exe\"", "condition_version": 1,
 "severity": "high", "status": "draft", "version": 1,
 "author": "analyst", "owner": "analyst",
 "created_at": "2026-11-25T03:34:37.351672",
 "updated_at": "2026-11-25T03:34:37.351672",
 "evaluation_supported": true}
```

### 3a. Test it **before** promoting (draft)

```http
POST /api/v1/rules/dde8b36d-…/test
{"telemetry": {"source": "process", "process_name": "beacon.exe",
               "process_exe": "C:\\Program Files\\Acme\\beacon.exe",
               "process_cmdline": "beacon.exe --sync",
               "process_pid": 4242, "process_username": "analyst"},
 "expected": true}
```
```json
HTTP 200
{"rule_id": "db:dde8b36d-…", "rule_name": "Beacon process observed", "matched": true,
 "result": {"rule_id": "db:dde8b36d-…", "severity": "high", "confidence": 50.0,
            "risk_score": 35.0, "description": "Beacon process observed: beacon.exe",
            "evidence": {"rule_id": "db:dde8b36d-…", "rule_name": "Beacon process observed",
                         "telemetry_source": "process",
                         "condition": "process_name == \"beacon.exe\"",
                         "fields": {"process_name": "beacon.exe"}}}}
```

### 4–6. Promote, submit telemetry, read the alert

```http
POST /api/v1/rules/dde8b36d-…/promote            -> 200
{"message": "Rule promoted to active", "rule_id": "dde8b36d-…", "status": "active"}
```

```http
POST /agent/v1/telemetry
Authorization: Bearer <agent token>
{"agent_id": "agent-e2e", "telemetry_type": "process", "sequence": 1,
 "batch": [{"pid": 4242, "ppid": 1, "name": "beacon.exe",
            "exe": "C:\\Program Files\\Acme\\beacon.exe",
            "cmdline": "beacon.exe --sync", "username": "analyst"}]}
```
```json
HTTP 200
{"accepted": 1, "rejected": 0, "alerts_created": 1, "next_sequence": 2}
```

```json
GET /api/v1/alerts -> 200
[{"id": "4f729997d48c70d4", "agent_id": "agent-e2e",
  "rule_id": "db:dde8b36d-9249-4be9-9eb1-5bf13657b45f",
  "rule_name": "Beacon process observed", "severity": "high", "status": "new",
  "mitre_techniques": ["T1059.001"], "summary": "Beacon process observed: beacon.exe",
  "evidence_id": "a590cf18-0a27-414f-8e63-a75c03ba93bf",
  "assignee": null, "resolution": null, "agent_hostname": "WKS-01", …}]
```

Evidence (`GET /api/v1/alerts/4f729997d48c70d4/evidence` → 200) keeps the record that caused the verdict:

```json
{"alert_id": "4f729997d48c70d4", "telemetry_type": "process",
 "raw_records": [{"source": "process", "process_name": "beacon.exe",
                  "process_exe": "C:\\Program Files\\Acme\\beacon.exe",
                  "process_pid": 4242, "process_username": "analyst",
                  "process_cmdline": "beacon.exe --sync",
                  "collected_at": "2026-11-25T03:34:37.620348+00:00",
                  "agent_id": "agent-e2e", "sequence": 1, …}]}
```

### 7–8. Create a suppression and prove it is scoped

```http
POST /api/v1/suppressions
{"name": "temp-powershell by service account",
 "description": "Approved maintenance window",
 "rule_type": "rule",
 "target_id": "db:dde8b36d-…",
 "condition": "process_username == \"svc_backup\"",
 "severity": "high"}
```
```json
HTTP 201
{"id": "39ff1fa9-0814-4e87-b5cd-dbc3abb2427a",
 "name": "temp-powershell by service account", "rule_type": "rule",
 "message": "Suppression rule created"}
```

```
8a. same rule, username = svc_backup   -> 200  alerts_created=1   (db rule suppressed; only PR-010 counted)
8b. same rule, username = helpdesk     -> 200  alerts_created=2   (db rule NOT suppressed)
```

Final alert table for the run (from the database, not the API):

| alert | rule | status | resolution |
|---|---|---|---|
| `4f729997d48c70d4` | `db:dde8…` | `new` | – |
| `aface59fdeb7bea7` | `PR-010` | `new` | – |
| `98b10af6cf5fba0c` | `db:dde8…` | **`suppressed`** | **`suppressed`** |
| `ff42d6ba8f104f46` | `PR-010` | `new` | – |
| `3789134b2624aa98` | `db:dde8…` | `new` | – |

`PR-010` (built-in, baseline-based) also fired for the `svc_backup` and `helpdesk` submissions because the baseline entity key includes the account — the same binary under a different owner is a different observation. That is Phase 3 rule behaviour, unrelated to suppression, and it correctly stayed `new` in both cases.

### 9. Display

```json
GET /api/v1/alerts?status=suppressed -> 200
[{"id": "98b10af6cf5fba0c",
  "rule_id": "db:dde8b36d-9249-4be9-9eb1-5bf13657b45f",
  "rule_name": "Beacon process observed", "severity": "high",
  "status": "suppressed", "resolution": "suppressed",
  "triage_notes": "Suppressed at creation by \"temp-powershell by service account\" (39ff1fa9-…)",
  "evidence_id": "da0ec556-fa15-4ff1-9c98-c01e7833ea81", …}]
```

The suppressed alert's evidence is intact (`GET …/evidence` → 200, `process_username: "svc_backup"`, `process_pid: 5151`).

Audit row written by ingestion:

```json
{"action": "alert.suppressed", "actor_type": "system",
 "details": {"suppression_rule_id": "39ff1fa9-0814-4e87-b5cd-dbc3abb2427a",
             "suppression_rule_name": "temp-powershell by service account",
             "scope": "rule",
             "reason": "matched rule suppression rule 'temp-powershell by service account' for severity high condition 'process_username == \"svc_backup\"'",
             "rule_id": "db:dde8b36d-…", "rule_name": "Beacon process observed",
             "severity": "high", "agent_id": "agent-e2e"}}
```

### 10. Lifecycle

```json
POST /api/v1/alerts/4f729997d48c70d4/triage  {"status": "investigating", "assignee": "analyst", "notes": "reviewing the parent process"}
-> 200 {"status": "investigating", "assignee": "analyst", "triage_notes": "reviewing the parent process", "triaged_at": "2026-11-25T03:34:37.9…"}

POST /api/v1/alerts/4f729997d48c70d4/resolve {"resolution": "true_positive", "notes": "confirmed payload execution"}
-> 200 {"status": "resolved", "resolution": "true_positive", "resolution_notes": "confirmed payload execution",
        "resolved_at": "2026-11-25T03:34:38.0…", "resolved_by": "analyst"}

POST /api/v1/alerts/4f729997d48c70d4/reopen
-> 200 {"status": "new", "resolution": null, "resolved_at": null, "resolved_by": null, "triaged_at": null}

GET /api/v1/alerts/4f729997d48c70d4/history
-> 200 {"history": [
     {"action": "alert.triaged",  "old_status": "new",           "new_status": "investigating", "user_name": "analyst"},
     {"action": "alert.resolved", "old_status": "investigating", "new_status": "resolved",      "user_name": "analyst"},
     {"action": "alert.reopened", "old_status": "resolved",      "new_status": "new",           "user_name": "analyst"}]}
```

---

## 8. Verification

### 8.1 Suites

```
cd backend && PYTHONPATH=src python -B -m pytest -q -p no:cacheprovider
356 passed, 6 warnings in 69.42s          exit 0     (308 before Phase 4)

cd agent && ./.venv-win/Scripts/python.exe -B -m pytest -q -p no:cacheprovider
120 passed in 8.66s                        exit 0

cd frontend && npm run typecheck
exit 0
```

The six remaining warnings are Starlette deprecation notices for `HTTP_422_UNPROCESSABLE_ENTITY` (the constant is still supported; renaming it is a separate, non-functional change and was not made here).

### 8.2 New test file

`backend/tests/test_rule_management_suppression.py` — **48 tests**, real ASGI app + real SQLite schema, with only `get_db`/`get_current_*` overridden:

* `TestDatabaseRuleExecution` (9): API-created rule evaluated; agent identity on the alert; disabled/draft skipped; promote starts detection; invalid stored condition does not break ingestion; tenant isolation; persistence across a database restart; disabling via API stops detection.
* `TestRuleTestEndpoint` (10): match; non-match; **draft rule testable**; built-in testable; unknown → 404; invalid condition → 422; expectation mismatch → 422; missing field → no match; membership required → 403.
* `TestRuleManagementValidation` (10): invalid condition; invalid severity; invalid status; failed update leaves the condition unchanged; version/condition_version advance; new condition used by detection; staging round-trip; delete; duplicate name → 409.
* `TestSuppression` (15): all scopes and dimensions listed in §5.3.
* `TestAlertLifecycle` (7): triage/assign; resolve; reopen; history; bulk triage audit; invalid resolution → 400; suppressed alert reviewable with evidence and status filtering (both `?status=` and `?status_filter=`).

### 8.3 Regression scope

Because ingestion is on the hot path, the **whole** backend suite was re-run after the final edit (356 passed) rather than only the new file, and the agent suite and frontend typecheck were re-run to confirm nothing outside the backend moved.

---

## 9. Remaining limitations (explicitly not claimed)

1. **No live Windows endpoint was exercised.** All telemetry is constructed; the agent's own signature and ACL checks remain stubs from earlier phases.
2. **The behavioural baseline is process-local.** `get_baseline_store()` keeps state in memory, so "first seen" decisions restart from scratch when the backend restarts. Database rules persist; baseline-derived rules (`PR-010`) do not. This is a pre-existing Phase 3 limitation, unchanged here.
3. **`correlation` and `threshold` rule types are stored but not evaluated.** The engine has no evaluator for them. The API now says so (`evaluation_supported: false`, `warning`) instead of implying they are live.
4. **Alert-scoped suppression does not apply at creation**, by definition: a new alert has no id. It remains available as a triage action. Rule-, agent- and global-scoped suppressions are applied at creation.
5. **Suppressed alerts still take part in deduplication.** A suppressed finding creates (or reuses) the dedup key for its window, so repeated matches during suppression do not flood the table; after the suppression expires, a new alert appears once the rule's duplicate window has passed. This is deliberate and should be reviewed if analysts expect immediate re-alerting.
6. **`RuleStatus.STAGING` was added to the Python enum only.** SQLite stores the member name in a plain `VARCHAR`, so no migration is needed there. A deployment on PostgreSQL with a native enum column would need `ALTER TYPE … ADD VALUE 'STAGING'`.
7. **No pagination/search changes** were made to the alerts list; only the `status` filter was repaired.
8. **The rate limiter remains process-local** (unchanged from earlier phases).

---

## 10. Modified files

| File | Change |
|---|---|
| `backend/src/sentinelwatch_backend/detection_rules/db_rules.py` | **new** — ORM `Rule` → `DetectionRule` adapter, `db_rule_id`, `load_active_db_rules` |
| `backend/src/sentinelwatch_backend/detection_rules/suppression.py` | **new** — `SuppressionMatch`, `suppression_is_effective`, `load_active_suppressions`, `evaluate_suppressions` |
| `backend/tests/test_rule_management_suppression.py` | **new** — 48 tests |
| `backend/src/sentinelwatch_backend/models/detection_rule.py` | added `RuleStatus.STAGING` (the API already wrote it; reading it raised `LookupError`) |
| `backend/src/sentinelwatch_backend/api/v1/rules.py` | logger defined; condition/severity/status/rule_type validation; duplicate-name 409; version bump and single commit on update; dead built-in guards removed; `test_rule` converts to `DetectionRule` and evaluates regardless of lifecycle status; demote writes the `STAGING` member; list/status filter uses the enum |
| `backend/src/sentinelwatch_backend/api/v1/suppression.py` | logger defined; validation for type/severity/condition/target; enum-typed filter; real response model |
| `backend/src/sentinelwatch_backend/api/v1/agent_communication.py` | `import uuid` (was `uuid_mod` while the code used `uuid`); removed shadowing `import json`; ISO-8601 timestamps in telemetry dicts; load tenant rules into the engine; evaluate and apply suppressions per alert; `alert.suppressed` audit rows; suppressed alerts excluded from `alerts_created` |
| `backend/src/sentinelwatch_backend/api/v1/alert_lifecycle.py` | `model_validate(..., from_attributes=True)`; bulk-triage route moved before `/{alert_id}/triage`; bulk triage audit rows; new `POST /{alert_id}/reopen`; history includes `alert.reopened`/`alert.suppressed`; `?status=` alias alongside `?status_filter=` |

---

## STOP

Phase 4 is complete and verified. Awaiting review before any further phase.
