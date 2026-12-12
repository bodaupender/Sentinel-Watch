# Detection Rule Verification Matrix

**Project:** SentinelWatch
**Phase:** 3 — Detection engine and rule reliability
**Date:** 2026-11-25
**Rules:** 23 built-in (5 service, 10 process, 6 startup, 2 correlation)

## How this matrix was produced

Every row below was produced by **executing** the rule through the real `DetectionEngine`, not by reading the condition string. The inputs are the `ALL_CASES` table in `backend/tests/test_detection_rule_matrix.py`, and the four case kinds are:

| Case | Meaning | Expected |
|---|---|---|
| **Positive** | telemetry that must match | exactly this rule fires |
| **Negative** | the closest benign look-alike | no rule fires |
| **Missing** | required telemetry absent (`{}`-like record, only `source` present) | no rule fires, no exception |
| **Malformed** | wrong types (dict/list/bytes/number in a text field, non-dict audit block, etc.) | no rule fires, no exception |

Baseline-dependent rules are run with a `BaselineStore` seeded by one prior observation of a known entity, so "new" means genuinely new for that endpoint.

Machine output of the last run (`21` evaluable rules, `4/4` cases each):

```
| Rule   | Positive | Negative | Missing | Malformed |
|--------|----------|----------|---------|-----------|
| SV-001 | PASS     | PASS     | PASS    | PASS      |
| SV-002 | PASS     | PASS     | PASS    | PASS      |
| SV-003 | PASS     | PASS     | PASS    | PASS      |
| SV-004 | PASS     | PASS     | PASS    | PASS      |
| SV-005 | PASS     | PASS     | PASS    | PASS      |
| PR-001 | PASS     | PASS     | PASS    | PASS      |
| PR-002 | PASS     | PASS     | PASS    | PASS      |
| PR-003 | PASS     | PASS     | PASS    | PASS      |
| PR-004 | PASS     | PASS     | PASS    | PASS      |
| PR-005 | PASS     | PASS     | PASS    | PASS      |
| PR-006 | PASS     | PASS     | PASS    | PASS      |
| PR-007 | PASS     | PASS     | PASS    | PASS      |
| PR-008 | PASS     | PASS     | PASS    | PASS      |
| PR-009 | PASS     | PASS     | PASS    | PASS      |
| PR-010 | PASS     | PASS     | PASS    | PASS      |
| ST-001 | PASS     | PASS     | PASS    | PASS      |
| ST-002 | PASS     | PASS     | PASS    | PASS      |
| ST-003 | PASS     | PASS     | PASS    | PASS      |
| ST-004 | PASS     | PASS     | PASS    | PASS      |
| ST-005 | PASS     | PASS     | PASS    | PASS      |
| ST-006 | PASS     | PASS     | PASS    | PASS      |
```

**Status summary:** FUNCTIONAL 17 · PARTIALLY FUNCTIONAL 4 · NON-FUNCTIONAL 2 · NOT TESTED 0 (23 rules; the two NON-FUNCTIONAL are the disabled correlation rules).

`PARTIALLY FUNCTIONAL` is used only where the rule logic is correct and tested but a signal it consumes is itself incomplete in the agent. `NON-FUNCTIONAL` is used only where the rule cannot work in this architecture.

---

## 1. Status summary

| Rule ID | Name | Severity | Required fields | Status |
|---|---|---|---|---|
| SV-001 | Unquoted Service Path Detection | high | `service_binary_path`, `service_name`, `service_display_name` (+ derived `service_binary_path_unquoted_with_spaces`) | FUNCTIONAL |
| SV-002 | Writable Service Binary Detection | medium | `service_binary_path`, `service_binary_writable` | PARTIALLY FUNCTIONAL |
| SV-003 | Writable Service Directory Detection | medium | `service_binary_path`, `service_binary_directory`, `service_directory_writable` | PARTIALLY FUNCTIONAL |
| SV-004 | Unexpected Service Installation | high | `service_name`, `service_display_name`, `service_binary_path`, `service_start_type`, `is_new_service` | FUNCTIONAL |
| SV-005 | Suspicious Service Account Configuration | high | `service_account`, `service_name`, `service_display_name` | FUNCTIONAL |
| PR-001 | Lookalike Process Name Detection | medium | `process_name`, `process_exe`, `process_pid`, `parent_pid` | FUNCTIONAL |
| PR-002 | Office Application Spawning Script Interpreter | high | `process_name`, `parent_process_name`, `process_cmdline`, `process_pid`, `parent_pid` | FUNCTIONAL |
| PR-003 | Unexpected Script Interpreter Execution | medium | `process_name`, `process_exe`, `process_cmdline`, `process_username` | FUNCTIONAL |
| PR-004 | Executable in Unusual Directory | medium | `process_exe`, `process_name`, `process_cmdline`, `process_pid` | FUNCTIONAL |
| PR-005 | Suspicious Temporary Directory Execution | high | `process_exe`, `process_name`, `process_cmdline`, `process_pid` | FUNCTIONAL |
| PR-006 | Unsigned Executable Anomaly | medium | `process_exe`, `process_signature`, `process_signature_verified`, `process_username`, `process_integrity_level` | PARTIALLY FUNCTIONAL |
| PR-007 | Unexpected Privileged Process | high | `process_name`, `process_exe`, `process_integrity_level`, `process_username`, `process_pid` | FUNCTIONAL |
| PR-008 | Suspicious Command Line Patterns | high | `process_cmdline`, `process_name`, `process_pid`, `process_username` | FUNCTIONAL |
| PR-009 | Process Baseline Deviation | medium | `process_name`, `process_username`, `process_exe`, `is_new_process` | FUNCTIONAL |
| PR-010 | Unexpected Process Execution | medium | `process_name`, `process_exe`, `process_cmdline`, `process_username`, `process_pid`, `is_new_process` | FUNCTIONAL |
| ST-001 | Unexpected Startup Entry | high | `startup_source`, `startup_name`, `startup_command`, `startup_user_context`, `is_new_startup_entry` | FUNCTIONAL |
| ST-002 | New Startup Entry Detected | medium | `startup_source`, `startup_name`, `startup_command`, `startup_user_context`, `is_new_startup_entry` | FUNCTIONAL |
| ST-003 | Startup Path Anomaly | medium | `startup_executable_path`, `startup_command`, `startup_source` | FUNCTIONAL |
| ST-004 | Startup Baseline Deviation | medium | `observed_entity_count`, `baseline_size`, `inventory_growth_ratio` | FUNCTIONAL |
| ST-005 | Suspicious Scheduled Task Configuration | high | `startup_name`, `startup_command`, `task_actions`, `startup_source` | PARTIALLY FUNCTIONAL |
| ST-006 | Unusual Automatic-Start Service | medium | `service_name`, `service_display_name`, `service_start_type`, `service_binary_path`, `is_new_service` | FUNCTIONAL |
| CR-001 | Process-Service Correlation | high | (cross-event: `service_install_event`, `process_creation_event`, `time_delta`) | NON-FUNCTIONAL |
| CR-002 | Logon-Process Correlation | medium | (cross-event: `logon_event`, `process_creation_event`, `user_sid`, `time_delta`) | NON-FUNCTIONAL |

---

## 2. Service rules

### SV-001 — Unquoted Service Path Detection

**Condition:** `service_binary_path and service_binary_path_unquoted_with_spaces`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | path `C:\Program Files\My App\svc.exe` (space in a directory component, unquoted) | fires | fires |
| Negative | `"C:\Program Files\My App\svc.exe"` (quoted) | silent | silent |
| Missing | `{source: service, service_name: NoPath}` | silent | silent |
| Malformed | `service_binary_path` is a dict | silent | silent |

Also verified separately: `C:\Windows\system32\svchost.exe -k netsvcs` (space only in arguments) does **not** fire.
**Status:** FUNCTIONAL.

### SV-002 — Writable Service Binary Detection

**Condition:** `service_binary_path and service_binary_writable`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | `config_audit.binary_writable_by_user = true` | fires | fires |
| Negative | `binary_writable_by_user = false` | silent | silent |
| Missing | no `config_audit` at all | silent | silent |
| Malformed | `config_audit` is a string | silent | silent |

**Status:** PARTIALLY FUNCTIONAL — the rule and the contract are correct, but the agent derives this flag with `stat.st_mode & S_IWOTH` (POSIX others-write), which on Windows is effectively never set. A real ACL check (`icacls`) is required in `agent/collectors/service.py` before this rule produces findings.

### SV-003 — Writable Service Directory Detection

**Condition:** `service_binary_directory and service_directory_writable`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | `directory_writable_by_user = true` | fires | fires |
| Negative | `directory_writable_by_user = false` | silent | silent |
| Missing | no `config_audit` | silent | silent |
| Malformed | `service_binary_path = 42`, directory flag true | silent | silent |

**Status:** PARTIALLY FUNCTIONAL — same upstream ACL limitation as SV-002.

### SV-004 — Unexpected Service Installation

**Condition:** `is_new_service`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | baseline knows `Spooler`; batch contains `EvilSvc` | fires | fires |
| Negative | baseline knows `Spooler`; batch contains `Spooler` again | silent | silent |
| Missing | `{source: service}` | silent | silent |
| Malformed | `service_name` is a dict | silent | silent |

**Status:** FUNCTIONAL. Fires on first observation of a service name for an endpoint, and only then.

### SV-005 — Suspicious Service Account Configuration

**Condition:** `service_account and service_account not in ["LocalSystem", "NetworkService", "LocalService", "NT AUTHORITY\SYSTEM", "NT AUTHORITY\LOCAL SERVICE", "NT AUTHORITY\NETWORK SERVICE"] and not service_account matches regex "(?i)^nt service\\"`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | `service_account = CORP\bob` | fires | fires |
| Negative | `service_account = NT SERVICE\EventLog` (virtual account) | silent | silent |
| Missing | no `service_account` | silent | silent |
| Malformed | `service_account` is a list | silent | silent |

**Status:** FUNCTIONAL.

---

## 3. Process rules

### PR-001 — Lookalike Process Name Detection

**Condition:** `process_name in ["sihost.exe", "svch0st.exe", "explore.exe", "csrss.exe", "lsass.exe", "services.exe", "winlogon.exe"] and not (process_exe under "C:\Windows\System32" or process_exe under "C:\Windows\SysWOW64")`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | `svch0st.exe` at `C:\Temp\svch0st.exe` | fires | fires |
| Negative | `lsass.exe` at `C:\Windows\System32\lsass.exe` | silent | silent |
| Missing | no `process_name`/`process_exe` | silent | silent |
| Malformed | `process_exe = 12345` | silent | silent |

Boundary regression: `C:\Windows\System32_evil\lsass.exe` fires (correctly outside System32); `C:\Windows10\lsass.exe` fires. The pre-fix condition fired for the negative case too.
**Status:** FUNCTIONAL.

### PR-002 — Office Application Spawning Script Interpreter

**Condition:** `parent_process_name in ["WINWORD.EXE", "EXCEL.EXE", "POWERPNT.EXE", "OUTLOOK.EXE", "MSACCESS.EXE"] and process_name in ["cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe"]`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | parent `WINWORD.EXE` → `powershell.exe` | fires | fires |
| Negative | parent `explorer.exe` → `powershell.exe` | silent | silent |
| Missing | no parent/child names | silent | silent |
| Malformed | `parent_process_name` is a list | silent | silent |

**Status:** FUNCTIONAL.

### PR-003 — Unexpected Script Interpreter Execution

**Condition:** `process_name in ["powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe"] and not (process_exe under "C:\Windows\System32" or process_exe under "C:\Windows\SysWOW64")`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | `powershell.exe` at `C:\Users\me\AppData\powershell.exe` | fires | fires |
| Negative | `powershell.exe` at `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | silent | silent |
| Missing | `{source: process}` | silent | silent |
| Malformed | `process_exe = None` | silent | silent |

**Status:** FUNCTIONAL.

### PR-004 — Executable in Unusual Directory

**Condition:** `process_exe matches regex "(?i)(temp|tmp|appdata|downloads|programdata|users\\(desktop|documents|pictures|music|videos))"`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | `C:\Users\me\AppData\Local\Temp\a.exe` | fires | fires |
| Negative | `C:\Windows\System32\svchost.exe` | silent | silent |
| Missing | no `process_exe` | silent | silent |
| Malformed | `process_exe = 12` | silent | silent |

**Status:** FUNCTIONAL (heuristic by design — path-substring based, documented as such).

### PR-005 — Suspicious Temporary Directory Execution

**Condition:** `process_exe matches regex "(?i)(temp|tmp)\\" and process_name not in ["installer.exe", "setup.exe", "update.exe"]`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | `C:\Temp\evil.exe` | fires | fires |
| Negative | `C:\Temp\setup.exe` (documented exception) | silent | silent |
| Missing | no `process_exe` | silent | silent |
| Malformed | `process_exe` is bytes | silent | silent |

**Status:** FUNCTIONAL.

### PR-006 — Unsigned Executable Anomaly

**Condition:** `process_signature.is_signed == false and process_signature_verified and (process_username in ["SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"] or process_integrity_level in ["High", "System"])`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | signature `{is_signed: false}` (no verification error), `SYSTEM` / `System` integrity | fires | fires |
| Negative | signature `{is_signed: true}`, `SYSTEM` | silent | silent |
| Missing | no signature data | silent | silent |
| Malformed | `process_signature = "signed?"` | silent | silent |

Additional regression test: signature `{is_signed: false, verification_error: "Signature verification not fully implemented"}` (what the current agent reports) → **silent**.
**Status:** PARTIALLY FUNCTIONAL — the rule is correct and tested, but the agent's `_get_signature_info` is a stub that always reports `is_signed=False` with a `verification_error`. Gating on `process_signature_verified` prevents a false positive on every privileged process; the rule will not produce findings until the agent implements Authenticode verification.

### PR-007 — Unexpected Privileged Process

**Condition:** `process_integrity_level in ["High", "System"] and process_name not in ["svchost.exe", "lsass.exe", "csrss.exe", "wininit.exe", "services.exe", "smss.exe", "winlogon.exe"]`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | `evil.exe`, integrity `High` | fires | fires |
| Negative | `svchost.exe`, integrity `System` | silent | silent |
| Missing | `{source: process, process_pid: 7}` | silent | silent |
| Malformed | `process_integrity_level` is a list | silent | silent |

**Status:** FUNCTIONAL.

### PR-008 — Suspicious Command Line Patterns

**Condition:** `process_cmdline matches regex "(?i)(-enc|--encoded|-nop|--noninteractive|bypass|-w hidden|downloadstring|invoke-expression|iex|frombase64|powershell.*-e|certutil.*-decode|regsvr32.*scrobj|rundll32.*javascript|mshta.*javascript)"`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | `powershell.exe -enc SQBFAFgA` | fires | fires |
| Negative | `notepad.exe C:\notes.txt` | silent | silent |
| Missing | no `process_cmdline` | silent | silent |
| Malformed | `process_cmdline = None` | silent | silent |

**Status:** FUNCTIONAL.

### PR-009 — Process Baseline Deviation

**Condition:** `process_name in ["svchost.exe", "lsass.exe", "csrss.exe", "wininit.exe", "services.exe", "smss.exe", "winlogon.exe"] and (is_new_process or process_username != "SYSTEM")`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | `svchost.exe` at `C:\Temp\svchost.exe` running as `CORP\bob` | fires | fires |
| Negative | `svchost.exe` at `C:\Windows\System32\svchost.exe` as `SYSTEM`, already in baseline | silent | silent |
| Missing | `{source: process}` | silent | silent |
| Malformed | `process_username` is a dict | silent | silent |

**Status:** FUNCTIONAL. The former `create_time outside {"min":0,"max":3600}` clause could not parse at all and has been replaced by the two signals the contract provides.

### PR-010 — Unexpected Process Execution

**Condition:** `is_new_process`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | baseline knows `explorer.exe`; batch has `novel.exe` | fires | fires |
| Negative | baseline knows `explorer.exe`; batch has `explorer.exe` again | silent | silent |
| Missing | `{source: process}` | silent | silent |
| Malformed | `process_name` is a dict | silent | silent |

Batch semantics: one snapshot containing two unseen processes yields two findings (distinct evidence), and re-observing the same process yields none.
**Status:** FUNCTIONAL.

---

## 4. Startup rules

### ST-001 — Unexpected Startup Entry

**Condition:** `startup_source in ["registry_run", "registry_runonce", "startup_folder_user", "startup_folder_common", "scheduled_task"] and is_new_startup_entry`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | baseline knows `OneDrive`; batch has `Persist` (`registry_run`) | fires | fires |
| Negative | baseline knows `OneDrive`; batch has `OneDrive` again | silent | silent |
| Missing | `{source: startup}` | silent | silent |
| Malformed | `startup_name = 5` | silent | silent |

**Status:** FUNCTIONAL. The five-product allowlist is gone; the enum values now match the agent's `StartupSource`.

### ST-002 — New Startup Entry Detected

**Condition:** `is_new_startup_entry`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | `NewTask` not previously observed | fires | fires |
| Negative | `OneDrive` already in baseline | silent | silent |
| Missing | `{source: startup}` | silent | silent |
| Malformed | `startup_name` is a list | silent | silent |

**Status:** FUNCTIONAL.

### ST-003 — Startup Path Anomaly

**Condition:** `startup_executable_path matches regex "(?i)(temp|tmp|appdata|downloads|programdata|recycle)"`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | executable at `C:\Users\me\AppData\Roaming\a.exe` | fires | fires |
| Negative | executable at `C:\Windows\notepad.exe` | silent | silent |
| Missing | no `startup_executable_path` | silent | silent |
| Malformed | `startup_executable_path = 99` | silent | silent |

**Status:** FUNCTIONAL. `startup_executable_path` is now populated from the agent's `executable_path` (previously discarded at ingestion, so this rule could not fire).

### ST-004 — Startup Baseline Deviation

**Condition:** `inventory_growth_ratio > 1.5`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | baseline of 1 entry, then a snapshot of 3 entries (ratio 3.0) | fires once | fires once |
| Negative | same snapshot observed again (ratio 1.0) | silent | silent |
| Missing | `{source: startup}` | silent | silent |
| Malformed | `startup_name = "x"` only | silent | silent |

The three records of the grown snapshot collapse into a single finding because they carry identical evidence; the emitted evidence records `inventory_growth_ratio = 3.0`.
**Status:** FUNCTIONAL.

### ST-005 — Suspicious Scheduled Task Configuration

**Condition:** `startup_source == "scheduled_task" and task_actions matches regex "(?i)(powershell|cmd|wscript|cscript|mshta|regsvr32|rundll32)"`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | task action `C:\Windows\System32\powershell.exe -enc AAAA` | fires | fires |
| Negative | task action `C:\Program Files\App\app.exe /update` | silent | silent |
| Missing | no `task_actions` | silent | silent |
| Malformed | `task_actions` is a dict | silent | silent |

**Status:** PARTIALLY FUNCTIONAL — the action predicate works on the agent's real `task_actions` text. The trigger predicate (`on_idle` / `on_logon` / `at_startup`) was dropped because the agent records triggers as free text with no normalised type; restoring it needs a structured `task_trigger_type` from the agent.

### ST-006 — Unusual Automatic-Start Service

**Condition:** `service_start_type == "auto" and is_new_service`

| Case | Input | Expected | Actual |
|---|---|---|---|
| Positive | new `NewAutoSvc`, start type `auto` | fires | fires |
| Negative | `Spooler` (`auto`), already in baseline | silent | silent |
| Missing | `{source: service}` | silent | silent |
| Malformed | `service_start_type` is a list | silent | silent |

**Status:** FUNCTIONAL.

---

## 5. Correlation rules

### CR-001 — Process-Service Correlation

**Condition:** *(none — `rule_type="correlation"`, `enabled=False`)*

| Case | Expected | Actual |
|---|---|---|
| Positive | n/a — no evaluable single-record condition | never fires |
| Negative | correlated pair of events | not evaluated |
| Missing | any | not evaluated |
| Malformed | any | not evaluated |

**Status:** NON-FUNCTIONAL. Requires cross-event state (a service-install event followed by a process-creation event within a window). The single-record evaluator cannot express it, so the rule is disabled and typed rather than evaluated against a placeholder condition. It is listed here as NOT IMPLEMENTED by design, not as a passing rule.

### CR-002 — Logon-Process Correlation

**Condition:** *(none — `rule_type="correlation"`, `enabled=False`)*

**Status:** NON-FUNCTIONAL — same reason as CR-001. Its former condition also referenced `event_id`, which is exposed as `event_log_event_id`.

---

## 6. Cross-cutting cases verified for every rule

| Check | Method | Result |
|---|---|---|
| Condition is syntactically valid | `validate_condition()` on every rule | 21/21 valid |
| Condition references only contract fields | `test_rule_references_only_fields_with_a_producer` | pass |
| Evidence requirements reference only contract fields | same test | pass |
| Malformed condition raises, never matches | `test_malformed_rule_never_evaluates_true_through_the_engine` | pass |
| Empty condition → no match (no raise) | `test_empty_condition_is_false_not_true` | pass |
| Missing field never satisfies `!=` / `not` / `not in` | `test_missing_field_never_makes_inequality_true` | pass |
| Trailing / unknown tokens rejected | 6+9 parametrised cases | pass |
| Invalid regex rejected | `test_invalid_regex_raises_instead_of_silently_not_matching` | pass |
| Disabled rules never evaluate | `test_disabled_rule_not_evaluated`, `TestCorrelationRulesRemainDisabled` | pass |
| Baseline rules silent without a baseline | `test_no_baseline_means_baseline_rules_stay_silent` | pass |

---

## 7. What is **not** covered

| Item | Reason |
|---|---|
| Live Windows endpoint execution | No Windows agent was run; inputs are constructed from the documented collector output. |
| Agent ACL / Authenticode results | The agent's permission and signature checks are incomplete (see SV-002, SV-003, PR-006). |
| Scheduled-task trigger semantics | No structured trigger type in the contract (see ST-005). |
| Cross-event correlation | Not implemented (CR-001, CR-002). |
| Generated alerts persisted to the database | Verified at engine level; the alert-writing path is covered by the existing ingestion tests, not by a new end-to-end Windows run. |
