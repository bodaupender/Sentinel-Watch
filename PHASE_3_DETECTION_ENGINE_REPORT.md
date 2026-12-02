# Phase 3 — Detection Engine and Rule Reliability

**Project:** SentinelWatch
**Scope:** Detection rule expression engine, path comparison, baseline detection, telemetry/rule field contract, parser correctness, confidence/risk/evidence, per-rule verification.
**Findings addressed:** SW-005, SW-006, SW-007, SW-011, SW-012, SW-013
**Date:** 2026-11-25
**Status:** Remediation complete, all supported rules tested, awaiting review before Phase 4.

---

## 1. Method

1. Read the whole detection path: `condition_evaluator.py`, `rule_model.py`, `process_detections.py`, `framework.py`, the ingestion endpoint `agent_communication.py::submit_telemetry`, `_record_to_telemetry_dict`, and the agent collector models.
2. Reproduced each finding with a probe script **before** changing anything, so the "before" column below is measured, not assumed.
3. Made small, targeted changes; no file was reformatted and no unrelated behaviour was touched.
4. Verified with a new 158-test suite (`backend/tests/test_detection_rule_matrix.py`) that drives every built-in rule through the real `DetectionEngine` with positive, negative, missing-field and malformed inputs.
5. Re-ran the entire backend suite and the agent suite.

Nothing was committed. All changes are in the working tree.

---

## 2. Findings and resolution

### SW-005 — Regex operator dispatch

**Measured before the change**

| Input | Result | Correct? |
|---|---|---|
| `a matches regex "x"` with `a="x"` | `True` | yes |
| `a matches regex "("` (invalid regex) | `False` | **no** — a broken rule silently became "no match" |
| `a matches regex "ABC"` with `a="abc"` | `True` | **no** — the evaluator forced `re.IGNORECASE` on every pattern |
| `service_account.matches regex(r"...")` (SV-005's condition) | parsed as an identifier chain, not a comparison | **no** |
| `a ! b` | `True` | **no** — `!` was dropped by the tokenizer and the expression collapsed to `a` |

**Root causes**

1. The tokenizer was one alternation regex with a `findall` sweep. Any character not covered by the pattern was *skipped silently*, so unknown syntax degraded into a shorter, still-valid expression.
2. `_parse` discarded the parser's token position (`self._parse_expression(tokens, 0)[0]`), so trailing tokens were never checked.
3. The regex cache compiled with `re.compile(pattern, re.IGNORECASE)`, overriding the author's intent and making case-sensitive patterns impossible.
4. `_matches_regex` swallowed `re.error` and returned `False`.
5. The `.matches regex(...)` method-call form used by SV-005 was never part of the language.

**Resolution**

* New tokenizer with explicit token classes (`number`, `string`, `op`, `punct`, `ident`) that **raises `ConditionEvaluationError` on the first unrecognised character**, reporting its position.
* The parser returns its final position and `parse()` rejects any unconsumed token: `"trailing tokens are not allowed"`.
* Regex flags are no longer forced; `(?i)` must be written explicitly (all built-in rules that need case folding now contain it).
* An invalid regex raises `ConditionEvaluationError` at parse/validate time — a malformed rule can no longer masquerade as a non-match. `validate_condition()` compiles every pattern so a rule is rejected when authored, not on first matching telemetry.
* `matches regex` is parsed as an explicit compound operator (`matches` + `regex` tokens) and dispatched before the `BINARY_OPS` lookup.

**Measured after**

| Input | Result |
|---|---|
| `a == 1 trailing junk` | raises `Unexpected token 'trailing' at position 7 (trailing tokens are not allowed)` |
| `a ! b` | raises `Unexpected character '!' at position 2` |
| `a matches regex "("` | raises `Invalid regular expression '(': missing ), unterminated subpattern` |
| `a matches regex "^ABC$"` / `"abc"` | `False` (flags honoured, not forced) |
| `a matches regex "(?i)^ABC$"` / `"abc"` | `True` |

### SW-006 — Incorrect path comparisons

**Measured before**

* `PR-001`, `PR-003` compared a **full file path** against directory strings with `in`: `process_exe not in ["C:\Windows\System32\", "C:\Windows\SysWOW64\"]`. A path is never a list member, so the clause was unconditionally true and the rules fired for every lookalike name, including the genuine `lsass.exe` / `services.exe` in System32.
* `SV-001` used `service_binary_path.startswith("\"")`, a method call the language does not support.
* The agent's `has_suspicious_binary_name` check used `clean_path.lower().startswith(d)` (agent `collectors/service.py`), which treats `C:\Windows_evil\svchost.exe` as being inside `C:\Windows`.
* `SystemRoot + "\\System32".lower()` lower-cased only the suffix, so the comparison depended on the stored case of `SystemRoot`.

**Resolution — new module `detection_rules/windows_path.py`**

Single implementation used by the engine and by the `under` / `not under` operators:

* separators `/` and `\` normalised; case folded for comparison;
* **component boundary enforced**: `C:\Windows10\a.exe` is not under `C:\Windows`; `C:\Windows_evil\x.exe` is not under `C:\Windows`;
* quoting normalised (`"C:\a b\x.exe"` ≡ `C:\a b\x.exe`);
* device prefixes (`\\?\`, `\\.\`) stripped;
* UNC (`\\server\share\dir`) preserved and compared with the same boundary rule;
* `.`/`..` resolved lexically, never above a drive/UNC root;
* `%SystemRoot%`-style variables expanded from the environment, falling back to documented machine-wide defaults so detection is host-independent;
* relative paths (`svchost.exe`, `System32\x.exe`) never match an absolute directory, because the endpoint's working directory is unknown;
* `is_unquoted_path_with_spaces()` implements the real Windows resolution hazard: only a space **inside the directory portion** of an unquoted image path is exploitable. `C:\Windows\system32\svchost.exe -k netsvcs` is no longer flagged; `C:\Program Files\App\svc.exe` is.

**Rules rewritten to use it**

* `PR-001`, `PR-003`: `not (process_exe under "C:\Windows\System32" or process_exe under "C:\Windows\SysWOW64")`.
* `SV-001`: `service_binary_path and service_binary_path_unquoted_with_spaces`, where the flag is derived at ingestion from the reported image path (pure string analysis, no agent dependency).

**Measured after:** verified by `TestWindowsPathSemantics` (14 tests) and by the PR-001/PR-003/SV-001 matrix rows.

> The agent-side `startswith` in `collectors/service.py` is **not** fixed in this phase. It feeds `config_audit.has_suspicious_binary_name`, which no rule consumes. It is listed under remaining risks.

### SW-007 — Static allowlists presented as baseline logic

**Measured before**

| Rule | Condition | Behaviour |
|---|---|---|
| `SV-004` | `service_name not in known_services` | `known_services` is produced by nothing → right operand missing → never fires |
| `PR-010` | `process_name not in [10 hard-coded binaries]` | fires for every process on the host — not a baseline at all |
| `ST-001` | `startup_entry not in ["Windows Defender", "OneDrive", "Teams", "Steam", "Discord"]` | fires for every other startup entry |
| `ST-006` | `service_name not in expected_auto_start_services` | field never produced → never fires |
| `ST-004` | `startup_entry_count > 50` | one global constant for every host |

**Resolution — new module `detection_rules/baseline.py`**

`BaselineStore` keeps, per `(agent_id, source)`, the set of entity identities that have actually been observed on that endpoint:

* **initial observation / seeding** — the first snapshot establishes the baseline. Every entity in it is recorded and reported as *not new*, because on a fresh endpoint the entire process list is new and alerting on it would be a guaranteed storm. The bucket is marked seeded after the batch is recorded.
* **baseline storage** — bounded per bucket (`max_entities_per_bucket`), keyed by stable identity: process = `name|exe path|owner` (a PID is deliberately excluded, or every snapshot would look new); service = name; startup = `source|name|command`.
* **baseline updates** — every observation refreshes the entity's last-seen timestamp; unseen entities are added.
* **change detection** — `observe_batch()` returns the set of keys unseen *before* the batch. `DetectionEngine.evaluate_batch()` observes the **whole snapshot first**, then evaluates, so all records of one snapshot are judged against the same pre-batch state. `annotate_baseline()` is exposed so ingestion can do exactly that.
* **new process / new service / new startup detection** — injected as `is_new_process`, `is_new_service`, `is_new_startup_entry`.
* **expiration / maintenance** — `entity_ttl_seconds` (default 30 days) drops entities not seen recently so a decommissioned binary cannot silence its own reappearance; `prune()` drops whole buckets for endpoints that stopped reporting; `snapshot()`/`save()`/`load()` persist to JSON so a restart does not re-seed every endpoint and burst alerts.

Engine integration: `DetectionEngine(rules, baseline=...)` is optional. **Without a baseline store the baseline-derived fields are absent, they evaluate to UNKNOWN, and the baseline rules stay silent** — the engine no longer falls back to a hard-coded list that pretends to be a baseline. Ingestion wires the process-wide store via `get_baseline_store()`.

**Rules rewritten**

* `SV-004` → `is_new_service`
* `PR-010` → `is_new_process`
* `ST-002` → `is_new_startup_entry`
* `ST-001` → `startup_source in [registry_run, registry_runonce, startup_folder_user, startup_folder_common, scheduled_task] and is_new_startup_entry`
* `ST-006` → `service_start_type == "auto" and is_new_service`
* `ST-004` → `inventory_growth_ratio > 1.5` (observed inventory / baseline size for the same endpoint)
* `PR-009` → `process_name in [system binaries] and (is_new_process or process_username != "SYSTEM")`

### SW-011 — Rules referencing fields that do not exist

Full mapping is in §4. Rules corrected:

| Rule | Field that never existed | Replacement |
|---|---|---|
| SV-001 | `.startswith()` method call | `service_binary_path_unquoted_with_spaces` (derived) |
| SV-002 | `service_binary_permissions in ["WRITE","FULL"]` | `service_binary_writable` (from agent `config_audit.binary_writable_by_user`) |
| SV-003 | `directory_permissions` | `service_directory_writable` |
| SV-004 | `known_services` | `is_new_service` |
| SV-005 | `.matches regex(r"…")` | explicit `matches regex` with an escaped pattern |
| PR-006 | `process_signature.is_signed` (never present; `not` of a missing field was true) | `process_signature.is_signed == false and process_signature_verified` |
| PR-009 | `create_time outside {"min":0,"max":3600}` (operator and dict literal both unsupported) | `is_new_process` / `process_username` |
| PR-010 | static allowlist | `is_new_process` |
| ST-001 | `startup_source == "startup_folder"` (agent enum uses `startup_folder_user` / `startup_folder_common`) | corrected enum values |
| ST-004 | `startup_entry_count`, `baseline_count`, `changes_since_last_collection` | `inventory_growth_ratio`, `observed_entity_count`, `baseline_size` |
| ST-005 | `task_action_executable`, `task_trigger_type` | `task_actions` (agent `scheduled_task` action text) |
| ST-006 | `expected_auto_start_services` | `is_new_service` |

Ingestion now preserves the collector-only fields that have no storage column but are required by rules (process `signature`, service `config_audit`, startup `executable_path` / `task_actions` / `task_triggers` / `task_conditions` / `task_settings`) and hands them to `_record_to_telemetry_dict(..., extras=...)`.

**Type consistency**: canonical text fields are validated in one place. A dict, list or number arriving in a name or path field is normalised to `None` (UNKNOWN) instead of being compared — before this, `process_username != "SYSTEM"` was `True` for a dict-valued username.

### SW-012 — Parser drops trailing tokens

Covered by SW-005: the parser now returns and checks its final position, and the tokenizer rejects unknown characters. `"a in [...] junk"`, `"a == 1)"`, `"(a == 1) garbage"` and `"a == 1 b == 2"` all raise. Empty expressions still return `False` (a rule with no condition detects nothing) rather than raising; `"()"` and `"a in []"` raise as malformed.

### SW-013 — Confidence, risk, evidence

**Measured before**

* `confidence = rule.confidence * telemetry.get("evidence_strength", 0.5)`. **No producer ever sets `evidence_strength`**, so every alert was reported at exactly half its authored confidence (a 70% rule became 35%) for a reason invisible to any operator.
* `risk_score = severity_base * 0.5` — the same hidden constant, so a critical alert could never exceed 45.
* `evidence = telemetry.get("evidence", {})` — no producer sets `evidence`, so **every alert stored an empty evidence dict**.
* `affected_entity = telemetry.get("affected_entity")` — never set, so every alert had no entity and could not be traced back to the process/service it described.

**Resolution**

| Value | Formula | Rationale |
|---|---|---|
| evidence completeness | present required fields ÷ declared required fields (1.0 when none declared) | measured from the record, not supplied by the caller |
| confidence | `rule.confidence × completeness` | no hidden constant; missing evidence can only lower it |
| risk score | `severity_ceiling × confidence/100`, `critical 90 / high 70 / medium 50 / low 30 / info 10` | severity fixes the ceiling, confidence scales inside it, risk never exceeds the analyst-facing severity |
| evidence | the union of `evidence_requirements` and the fields the condition reads, with values copied from the matched record, plus `rule_id`, `rule_name`, `telemetry_source`, `condition`, `agent_id`, `sequence`, `collected_at` | every value is real input telemetry; nothing is synthesised |
| affected entity | first present of `process_name`, `service_name`, `startup_name`, `event_log_source` | traceability |
| description | `"<rule name>: <entity>"` | an alert now names what it is about |

Evidence values longer than 1024 characters are truncated with `...[truncated]`.

Additional correctness fixes found while testing:

* **PR-006 would have fired for every privileged process.** The agent's signature check is a stub (`is_signed=False`, `verification_error="Signature verification not fully implemented"`). "Unsigned" is only a finding when verification actually ran, so the engine now derives `process_signature_verified` and the rule requires it. Against the current agent the rule correctly stays silent; it activates automatically once verification is implemented.
* **`DetectionFramework` returned no alerts**: `alerts.append()` was replaced by `pass`, and suppression/correlation were nested inside `if result.evidence:`. Fixed; evidence flattening now understands the nested `fields` mapping.
* **`DetectionFramework` could not be constructed** (`defaultdict`, `timedelta`, `Tuple` were unimported) — imports restored.
* **Batch-level duplicate findings**: an inventory-level rule (ST-004) evaluated per record produced one alert per startup entry for a single fact. Results within one snapshot now collapse when rule and evidence are identical; per-entity rules (distinct process name, pid, service) are unaffected.

---

## 3. Design decisions

1. **Three-valued logic instead of truthiness.** A missing field or explicit `None` yields UNKNOWN: comparisons involving it are not true, `not UNKNOWN` is UNKNOWN, and a top-level UNKNOWN reports "did not match". This removes the whole class of "absent telemetry looks like a positive finding" (`!=`, `not`, `not in`). Implemented because the brief requires rules reference missing telemetry to be caught and because the SW-013 evidence review showed the false positives were real.
2. **`under` / `not under` as first-class operators** rather than "fix the list membership". Path containment cannot be expressed with the existing operators without substring matching, which the brief forbids.
3. **Case-insensitive `in` for strings.** Windows process/service names are case-insensitive; `"SVCHOST.EXE" in ["svchost.exe"]` was previously false.
4. **Structural errors raise; they are never converted to a verdict.** `ConditionEvaluationError` propagates out of `evaluate()` exactly as Phase 1 established. A malformed rule therefore cannot silently pass *or* silently fail.
5. **Baseline is opt-in.** No baseline ⇒ no baseline claims. This is the explicit separation of "dynamic baselining" from "static allowlist" the brief requires.
6. **`evaluate_all` removed from the engine.** It let a telemetry key make every rule match, and it is why `/rules/{id}/test` always reported success. The rule-test endpoint now dry-runs the real condition, returns 422 for an invalid condition, and honours an optional `expected` assertion. The corresponding frontend payload was changed from `{evaluate_all: true}` to `{telemetry: {}}`.
7. **Two correlation rules stay disabled.** They need cross-event state the single-record evaluator does not have. They are typed `rule_type="correlation"`, `enabled=False`, and the engine skips them explicitly instead of evaluating a placeholder condition.

---

## 4. Telemetry / rule field contract

| Rule field | Produced by | Path to the rule |
|---|---|---|
| `process_name` | agent `ProcessTelemetry.name` | DB `process_telemetry.name` → `process_name` |
| `process_exe` | `ProcessTelemetry.exe` | `process_telemetry.exe` → `process_exe` |
| `process_exe_directory` | derived | `os.path.dirname(process_exe)` |
| `process_cmdline` | `ProcessTelemetry.cmdline` | `process_telemetry.cmdline` (credential-redacted) |
| `process_pid` / `parent_pid` | `pid` / `ppid` | `process_pid` / `parent_pid` |
| `parent_process_name` / `parent_process_exe` | `parent_name` / `parent_exe` | same columns |
| `process_username` | `username` | same column |
| `process_integrity_level` | `integrity_level` | same column |
| `process_signature` | `ProcessSignatureInfo` | collector-only → ingestion extras → `process_signature` |
| `process_signature_verified` | derived | `not process_signature.verification_error` |
| `service_name` / `service_display_name` | `ServiceTelemetry.name` / `display_name` | service columns |
| `service_binary_path` / `service_binary_directory` | `binary_path` | `service_telemetry.binary_path` + `dirname` |
| `service_account` / `service_start_type` / `service_status` | `service_account` / `start_type` / `status` | service columns |
| `service_binary_path_unquoted_with_spaces` | derived | `is_unquoted_path_with_spaces(service_binary_path)` |
| `service_binary_writable`, `service_directory_writable`, `service_path_quoted`, `service_path_exists`, `service_suspicious_name`, `service_suspicious_binary_name`, `service_in_writable_location` | `ServiceConfigInfo` | collector-only → `config_audit` extras → canonical booleans |
| `startup_source` | `StartupTelemetry.source` | `startup_inventory.source` |
| `startup_name` / `startup_entry` | `name` | `startup_inventory.name` |
| `startup_command` | `command` | `startup_inventory.command` |
| `startup_executable_path` | `executable_path` | collector-only extras (fallback `command`) |
| `startup_user_context` | `user_context` | `startup_inventory.user_context` |
| `task_actions` / `task_triggers` / `task_conditions` / `task_settings` | `StartupTelemetry.task_*` | collector-only extras |
| `is_new_process`, `is_new_service`, `is_new_startup_entry` | `BaselineStore` | `DetectionEngine.annotate_baseline()` |
| `baseline_seeded`, `baseline_size`, `observed_entity_count`, `inventory_growth_ratio` | `BaselineStore` batch outcome | same |
| `event_log_event_id`, `event_log_source`, `event_log_message`, `event_*` | `EventLogEntry.event_id` / `source` / `message` / `extracted` | event column + extracted JSON |

Regression guard: `TestFieldContract::test_rule_references_only_fields_with_a_producer` asserts that every active rule references only fields in this table.

---

## 5. Changed files

**New**

| File | Lines | Purpose |
|---|---|---|
| `backend/src/sentinelwatch_backend/detection_rules/windows_path.py` | 245 | Windows path normalisation/containment, unquoted-path analysis |
| `backend/src/sentinelwatch_backend/detection_rules/baseline.py` | 373 | Behavioural baseline store |
| `backend/tests/test_detection_rule_matrix.py` | 1040 | 158-test verification suite + matrix data |

**Modified**

| File | Change |
|---|---|
| `detection_rules/condition_evaluator.py` | Tokenizer, parser, evaluator rewritten; `under` operator; three-valued logic; `validate_condition`, `extract_field_names` |
| `detection_rules/rule_model.py` | `evaluate_batch`/`annotate_baseline`; normalization contract + derived fields; scoring/evidence/entity; framework alert fix; `evaluate_all` removed |
| `detection_rules/process_detections.py` | All 23 rule conditions rewritten onto real fields; correlation rules typed and disabled |
| `detection_rules/__init__.py` | Exports baseline and path helpers |
| `api/v1/agent_communication.py` | Preserves collector-only fields; batch baseline; `evaluate_batch`-equivalent flow |
| `api/v1/rules.py` | Built-in rule dry run made reachable (was dead code after a `raise`); invalid condition → 422; optional `expected` |
| `frontend/src/pages/DetectionRulesPage.tsx` | Rule test sends a real dry-run payload instead of `evaluate_all: true` |

Working-tree diff for the changed files: **7 files, +1439 / −440**. New files: 1658 lines.

---

## 6. Verification

All commands run from the repository root on Windows, Python 3.12.10.

### Backend

```
cd backend && PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 "C:/Program Files/Python312/python" -B -m pytest -q -p no:cacheprovider
```

**Result: `308 passed in 96.21s`, exit status 0.**

Before this phase the same command reported `150 passed`. The 158 new tests are all in `test_detection_rule_matrix.py`.

Targeted run of the detection files:

```
pytest -q tests/test_detection_rule_matrix.py tests/test_condition_evaluator.py tests/test_detection_engine.py tests/test_alert_correctness.py
```
**Result: `211 passed in 6.45s`, exit 0** (before the final two additions; the final full run above includes them).

No existing test assertion was weakened or removed. `test_condition_evaluator.py`, `test_detection_engine.py` and `test_alert_correctness.py` were **not modified in this phase** and pass as they stand — including `test_unsupported_syntax_raises`, `test_invalid_condition_raises_condition_evaluation_error` and `test_non_structural_error_is_contained`, which encode the intended error contract.

### Agent

```
cd agent && ./.venv-win/Scripts/python.exe -B -m pytest -q -p no:cacheprovider
```

**Result: `120 passed in 10.15s`, exit 0.** No agent source file was modified in this phase.

### Frontend

```
cd frontend && npm run typecheck     # tsc --noEmit
```

**Result: exit 0.**

### Rule matrix

Machine-generated by executing `ALL_CASES` from the test suite through the real engine:

```
| Rule | Type | Enabled | Positive | Negative | Missing | Malformed |
|------|------|---------|----------|----------|---------|-----------|
| SV-001 … ST-006 (21 rules) | condition | True | PASS | PASS | PASS | PASS |
```

21 of 21 evaluable rules pass all four cases. Full per-rule detail: `DETECTION_RULE_VERIFICATION_MATRIX.md`.

---

## 7. Remaining risks and limits

1. **No Windows endpoint was exercised.** Every rule was verified against constructed telemetry that matches the documented agent output, not against a live agent. Windows-specific behaviour (`icacls` results, real signature data, `schtasks` text) is represented by its documented field values.
2. **SV-002 / SV-003 are PARTIALLY FUNCTIONAL upstream.** The rules are correct and tested, but the agent computes `binary_writable_by_user` / `directory_writable_by_user` with `stat.st_mode & S_IWOTH` (POSIX others-write). On Windows that bit is effectively never set, so the flags will almost always be `False`. A Windows ACL check is required in the agent; until then these rules will rarely fire.
3. **PR-006 is PARTIALLY FUNCTIONAL upstream.** The agent's `_get_signature_info` is a stub that always returns `is_signed=False` with a `verification_error`. The rule now requires `process_signature_verified`, so it correctly stays silent rather than firing on every privileged process. It will not produce findings until the agent implements Authenticode verification.
4. **ST-005 trigger condition dropped.** The agent records scheduled-task triggers as free text (`task_triggers`) with no normalised enum, so the rule matches on the task action only. Restoring the trigger predicate requires the agent to emit a structured trigger type.
5. **Baseline is process-local.** It is in-memory with optional JSON persistence; it is not shared across backend instances. A horizontally scaled deployment would need a shared store (the interface is isolated in `BaselineStore` for that reason).
6. **Agent-side `startswith` path check not fixed.** `agent/src/sentinelwatch_agent/collectors/service.py` still contains `clean_path.lower().startswith(d)`. It populates `has_suspicious_binary_name`, which no rule consumes, so it has no detection impact today; it is still an unsafe comparison.
7. **Correlation rules remain unimplemented** (CR-001, CR-002). They are disabled and typed, not silently evaluated.
8. **Rule-test endpoint has no automated test.** The fix (unreachable branch + `expected` made optional + 422 for invalid conditions) was verified by the full-suite import/collection and by reading the control flow; no HTTP-level test exists for `/rules/{id}/test`, and the UI test button was not clicked in a browser.
9. **Duplicate `DetectionFramework`** still exists in `framework.py` and `rule_model.py`. `__init__.py` exports the `rule_model.py` one. This was a pre-existing Phase 1 finding and is out of scope here.

---

## 8. Stop point

Phase 3 is complete: SW-005, SW-006, SW-007, SW-011, SW-012 and SW-013 are remediated and verified, the rule matrix is in `DETECTION_RULE_VERIFICATION_MATRIX.md`, and the full backend, agent and frontend checks are green.

Work is **not committed**. Awaiting approval before any further phase.
