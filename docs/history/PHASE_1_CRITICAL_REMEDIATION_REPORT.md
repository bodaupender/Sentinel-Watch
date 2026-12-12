# Phase 1 — Critical Remediation Report

**Project:** SentinelWatch
**Branch / HEAD at start and end:** `main` / `e3cce92d24a7aa4550ffd175d6da959f349b3816`
**Scope:** SW-001, SW-002, SW-003 only
**Status:** Complete — awaiting review before Phase 2
**Date:** 2026-11-24

---

## 1. Summary

Three independently confirmed CRITICAL defects were repaired with small, targeted edits. Five coupled defects discovered *while* implementing the fixes were also corrected because leaving them would have made the repaired code non-functional; each is listed separately in §5 with its justification.

| ID | Defect | Status | Verification |
|----|--------|--------|--------------|
| SW-001 | `NameError` on `DetectionRule` in `condition_evaluator` | Fixed | Import contract tests, 3 new tests |
| SW-002 | `NameError` masking `ConditionEvaluationError` in `rule_model` | Fixed | Detection engine tests, 5 new tests |
| SW-003 | Doubled `/api/v1/agent/v1` agent API path | Fixed | 12 new contract tests + live E2E probe |

**Test totals after remediation**

* Backend suite: **115 passed**, exit 0 (baseline before fixes: 85 collected + 1 collection error, 8 failed / 77 passed).
* Agent suite: **120 passed**, exit 0.
* E2E acceptance probe: **RESULT: PASS** (exit 0).

No test was deleted, skipped, or weakened. No exception is suppressed to make a test pass; where an error is caught, the contract is that it is caught *predictably and by the correct type*.

---

## 2. SW-001 — `DetectionRule` not importable in `condition_evaluator`

### Original defect
`evaluate_rule_condition(rule: DetectionRule, ...)` in
`backend/src/sentinelwatch_backend/detection_rules/condition_evaluator.py`
annotated a parameter with `DetectionRule`, which the module never imported. The
annotation is evaluated at function-definition time, so importing the module raised
`NameError: name 'DetectionRule' is not defined`.

### Root cause
The annotation was written against a type that lives in `rule_model.py`, while
`rule_model.py` imports `ConditionEvaluator` from `condition_evaluator.py`. A naive
runtime import back into `rule_model` therefore closes an import cycle:
`condition_evaluator → rule_model → condition_evaluator`.

### Modified file
* `backend/src/sentinelwatch_backend/detection_rules/condition_evaluator.py`

### Implementation
A type-checker-only import plus a quoted annotation. Neither statement runs at
module import, so no runtime dependency and no cycle is introduced:

```python
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Union

if TYPE_CHECKING:  # pragma: no cover - resolved by type checkers only
    # The rule model imports ConditionEvaluator from this module at evaluation
    # time, so importing it back at runtime would create a cycle. The annotation
    # below is quoted and therefore never evaluated on import.
    from .rule_model import DetectionRule

def evaluate_rule_condition(rule: "DetectionRule", telemetry: Dict[str, Any]) -> bool:
```

### Tests executed
```
python -c "from sentinelwatch_backend.detection_rules import condition_evaluator"
python -c "from sentinelwatch_backend.detection_rules import rule_model, condition_evaluator"
```
Both exit 0 (import order does not matter). New regression tests in
`backend/tests/test_condition_evaluator.py::TestModuleImportContract`:

* `test_module_imports_and_exposes_helper`
* `test_rule_condition_helper_accepts_a_rule_object`
* `test_no_circular_import_between_evaluator_and_rule_model`

### Result
PASS. Module imports cleanly in either order; `evaluate_rule_condition` accepts a
real `DetectionRule` and returns a bool; no `NameError`; no circular import. Existing
evaluator behaviour unchanged (all pre-existing evaluator tests still pass).

---

## 3. SW-002 — `ConditionEvaluationError` raised as `NameError` inside `rule_model`

### Original defect
`DetectionEngine` in `backend/src/sentinelwatch_backend/detection_rules/rule_model.py`
used `except ConditionEvaluationError:` without importing that name. When a rule's
condition failed to parse, Python evaluated the `except` expression, raised
`NameError: name 'ConditionEvaluationError' is not defined`, and that `NameError`
replaced the original error. The user-visible behaviour was a secondary `NameError`
instead of a predictable condition error.

### Root cause
The exception class is defined in `condition_evaluator.py`. `rule_model.py` imported
only `ConditionEvaluator`, never the exception. Because the `NameError` occurred
*while handling* the original exception, it masked the real failure and also escaped
the non-structural-error handler, so one malformed rule could abort an entire
evaluation pass (silent loss of other rules' detections).

### Modified files
* `backend/src/sentinelwatch_backend/detection_rules/rule_model.py`

### Implementation
Module-scope import, bound before any handler can reference it. This is safe:
`condition_evaluator` does **not** import `rule_model` at runtime (see SW-001), so the
edge is one-directional.

```python
# Bound at import time: this name is referenced inside ``except`` clauses, and an
# ``except`` clause whose name is unbound raises NameError while handling the
# original error, masking it. condition_evaluator does not import this module at
# runtime, so this import introduces no cycle.
from .condition_evaluator import ConditionEvaluationError
```

### Tests executed
```
'ConditionEvaluationError' in vars(rule_model)   →  True
```
New regression tests in `backend/tests/test_detection_engine.py::TestConditionErrorContract`:

* `test_condition_evaluation_error_is_importable_from_rule_model`
* `test_valid_rule_evaluates_without_name_error`
* `test_invalid_condition_raises_condition_evaluation_error`
* `test_non_structural_error_is_contained`
* `test_one_broken_rule_does_not_block_valid_rules`

The 8 detection-engine tests that failed at baseline now pass.

### Result
PASS. Valid rules execute; an invalid condition raises `ConditionEvaluationError`
(the documented type) rather than `NameError`; a non-structural error is contained;
one broken rule no longer prevents detection of the others — no silent data loss.

---

## 4. SW-003 — Agent API paths double-prefixed (`/api/v1/agent/v1`)

### Original defect
The agent built every agent-API URL as
`{base_url}{api_prefix}/agent/v1/...` with `api_prefix` defaulting to `/api/v1`,
producing `/api/v1/agent/v1/register` (and the same for heartbeat, telemetry,
config/poll, token/refresh). The backend mounts the agent router at `/agent/v1`
with **no** parent prefix, so every agent call returned 404. Enrollment,
heartbeats, telemetry, config polling and token refresh were all non-functional
against a correctly configured backend.

### Root cause
Two independent sources of the same path segment: the `/agent/v1` literal was
hardcoded into the URL builders *and* present in the router prefix, while
`api_prefix` supplied the dashboard's `/api/v1` root. The agent also could not reach
the `/api/v1` dashboard routes, so its prefix default was simply wrong.

### Modified files
* `agent/src/sentinelwatch_agent/config.py` — default `api_prefix` is now `/agent/v1`
* `agent/src/sentinelwatch_agent/transport/http_client.py` — default `/agent/v1`; the
  duplicated `/agent/v1` literal removed from all **5** URL builders
  (`register`, `heartbeat`, `telemetry`, `config/poll`, `token/refresh`)
* `config/agent.yaml.example` — documented `api_prefix: "/agent/v1"`
* `agent/tests/test_transport_credentials.py` — fixture prefix and 2 URLs updated
* `docs/api.md`, `docs/deployment/WINDOWS_AGENT_GUIDE.md` — 11 path references aligned

Backend route definitions were **not** changed; `/agent/v1` remains canonical.

### Implementation
```python
# config.py
# Root path of the agent-facing API on the backend. The backend mounts its
# agent router at /agent/v1 (not under /api/v1), so this value must not
# include the dashboard's /api/v1 prefix.
api_prefix: str = "/agent/v1"

# http_client.py — one source of truth, e.g.
url = f"{self.config.base_url}{self.config.api_prefix}/token/refresh"
url = f"{self.config.base_url}{self.config.api_prefix}/telemetry"
url = f"{self.config.base_url}{self.config.api_prefix}/heartbeat"
url = f"{self.config.base_url}{self.config.api_prefix}/register"
url = f"{self.config.base_url}{self.config.api_prefix}/config/poll"
```

Confirmed canonical backend routing:
```
backend/src/sentinelwatch_backend/api/v1/agent_communication.py:34:
    router = APIRouter(prefix="/agent/v1", tags=["agent-communication"])
backend/src/sentinelwatch_backend/main.py:155:
    app.include_router(agent_comm_router)      # no parent prefix
```

### Tests executed
New `backend/tests/test_agent_api_contract.py` (3 tests):
* `test_backend_exposes_canonical_agent_paths`
* `test_no_double_prefixed_agent_routes`
* `test_agent_routes_are_not_dashboard_routes`

New `agent/tests/test_api_paths.py` (9 tests): default-prefix assertion, one test
per builder (`heartbeat`, `register`, `config_poll`, `telemetry`, `token_refresh`),
`test_no_url_contains_dashboard_prefix`, `test_custom_backend_url_is_respected`,
`test_refresh_payload_is_json`.

Live end-to-end probe (`C:\Users\lenovo\AppData\Local\Temp\sw_phase1_e2e.py`, throwaway
SQLite DB, real FastAPI app via ASGI transport, real configured-bootstrap enrollment):

```
=== SW-003 ACCEPTANCE PROBE ===
  OLD /api/v1/agent/v1/register: 404
  POST /agent/v1/register: 201
  POST /agent/v1/heartbeat: 200
  POST /agent/v1/telemetry: 200
  POST /agent/v1/config/poll: 200
  POST /agent/v1/token/refresh: 200
  POST /agent/v1/heartbeat (no auth): 401
  POST /agent/v1/does-not-exist: 404
RESULT: PASS
```

### Result
PASS. Registration, heartbeat, telemetry ingest, config polling and token refresh all
succeed on the canonical path; the old doubled path is confirmed dead (404); unknown
paths still 404 (no catch-all masking); authentication is still enforced (401).

---

## 5. Coupled defects fixed (declared, not silent scope creep)

Each of these is in code that the three fixes made reachable, or that directly
blocked the required verification. Leaving them would have meant shipping a fix that
still fails at runtime.

**C1 — Unreachable `matches regex` branch** (`condition_evaluator.py`)
The `matches regex` operator is not a member of `BINARY_OPS` (it takes a pattern, not
an operand), so the `elif op in self.BINARY_OPS:` gate skipped it and the node fell
through to `return node`, returning a truthy tuple. Changed to
`elif op == 'matches regex' or op in self.BINARY_OPS:`. Reachable only once SW-001
allowed the module to import at all.

**C2 — Three structlog-style logger calls** (`rule_model.py`)
`logger.warning("rule_evaluation_error", rule_id=..., error=...)` on a stdlib
`logging.Logger` raises `TypeError: _log() got an unexpected keyword argument`. These
sit *inside* the SW-002 handlers, so any rule error produced a `TypeError` that masked
the intended containment. Converted to `%s` formatting with identical log content.
Two in the handlers, one in `_has_required_evidence`.

**C3 — Naive/aware datetime comparison in token refresh** (`agent_communication.py`)
The rotating refresh-token bulk `UPDATE` used SQLAlchemy's default session
synchronisation, which re-evaluates `expires_at > now` in Python; SQLite returns naive
`DATETIME` values that cannot be compared to the timezone-aware `now`, raising
`TypeError` after the row was already validated. Added
`.execution_options(synchronize_session=False)`. The `WHERE` clause still executes in
SQL and `rowcount != 1` still rolls back, so rotation remains conditional and
single-use — no security weakening. Discovered because the SW-003 probe exercises the
refresh path.

---

## 6. Verification — exact commands and actual output

**Backend suite**
```
cd backend
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 "C:/Program Files/Python312/python" \
  -B -m pytest -q -p no:cacheprovider
```
```
============================= 115 passed in 4.52s =============================
BACKEND_EXIT=0
```

**Agent suite**
```
cd agent
PYTHONDONTWRITEBYTECODE=1 ./.venv-win/Scripts/python.exe -B -m pytest -q -p no:cacheprovider
```
```
============================= 120 passed in 3.84s =============================
AGENT_EXIT=0
```

**E2E acceptance probe**
```
PYTHONDONTWRITEBYTECODE=1 "C:/Program Files/Python312/python" -B \
  "C:/Users/lenovo/AppData/Local/Temp/sw_phase1_e2e.py"
```
`RESULT: PASS`, `E2E_EXIT=0` (full output in §4).

**Baseline for comparison** (from Phase 0): 85 collected + 1 collection error;
8 failed / 77 passed. Collection error is gone, all 8 failures are green, and 30
tests were added.

**Preservation check.** The 11 worktree files with pre-existing user modifications that
Phase 1 did not need to touch were verified untouched by marker grep
(`synchronize_session`, `TYPE_CHECKING`, `ConditionEvaluationError`,
`/api/v1/agent/v1` → no hits) and by object hash:

```
45108176a11b47ef6e56b0f08a71e85ec6471fbd  agent/src/sentinelwatch_agent/transport/batching.py
5a78112d36181326aae90ad9b9c27ae7f05d102c  backend/src/sentinelwatch_backend/detection_rules/process_detections.py
c741436de9d737ded9d28633b39d60e3e2ff4778  backend/src/sentinelwatch_backend/models/agent.py
30d27971dcc5c204f8fb5e68b1e8c1fd155904d2  backend/src/sentinelwatch_backend/models/alert.py
55c8cf11ace148deba51795a71215e8d3103d8af  backend/src/sentinelwatch_backend/models/audit.py
f048b554836a5915af853a11960f03fd9faa580b  backend/src/sentinelwatch_backend/models/detection_rule.py
6a97e9e13d99bd8e74fbf6f018e7b4f3d301ffb1  backend/src/sentinelwatch_backend/models/enrollment_token.py
b6fded7e7dbc3190bdd59c7de337e203f112ff75  backend/src/sentinelwatch_backend/models/suppression.py
9769b7a4c5b7c67b89a19f92977f928a4dc82b8e  backend/src/sentinelwatch_backend/models/telemetry.py
2e7cd33d9d3d9d50a8e1119562b09ebbeef4b0d6  backend/src/sentinelwatch_backend/models/user.py
e2aeab89e34af0e0fab7c62e74a6247132fd8a78  frontend/src/pages/ServiceInvestigationPage.tsx
```
No `__pycache__` or `.pyc` files were created (all runs used `-B` /
`PYTHONDONTWRITEBYTECODE=1`); verified by `find . -name "__pycache__" -newer
PHASE_0_BASELINE_REPORT.md` returning nothing.

---

## 7. Git changes

No commit, reset, clean, restore, checkout or stash was performed. All work is in the
worktree. `HEAD` is unchanged at `e3cce92d`.

Files changed by Phase 1 (11 modified, 2 added):

```
 M agent/src/sentinelwatch_agent/config.py
 M agent/src/sentinelwatch_agent/transport/http_client.py
 M agent/tests/test_transport_credentials.py
 M backend/src/sentinelwatch_backend/api/v1/agent_communication.py
 M backend/src/sentinelwatch_backend/detection_rules/condition_evaluator.py
 M backend/src/sentinelwatch_backend/detection_rules/rule_model.py
 M backend/tests/test_condition_evaluator.py
 M backend/tests/test_detection_engine.py
 M config/agent.yaml.example
 M docs/api.md
 M docs/deployment/WINDOWS_AGENT_GUIDE.md
?? agent/tests/test_api_paths.py
?? backend/tests/test_agent_api_contract.py
```
Plus this report (`?? PHASE_1_CRITICAL_REMEDIATION_REPORT.md`).

Unrelated pre-existing worktree state was left exactly as found: the other 11 modified
files, the `D backend/src/sentinelwatch_backend/models/rule.py` deletion,
`PHASE_0_BASELINE_REPORT.md`, `PHASE_A_REPORT.md`, `test_12_rules.py`,
`test_sqlite_json.py`. `git status --porcelain` went from 18 entries to 29 (30
including this report); every new entry is attributable to the list above.

The 11 Phase 1 source/test/doc edits total roughly +195/−80; the full 23-file diffstat
reads 195 insertions / 217 deletions because it also includes the pre-existing edits,
whose bulk is the untouched `D models/rule.py` (−137).

---

## 8. Remaining limitations and out-of-scope findings

Not fixed — reported for Phase 2 triage, all pre-existing and untouched by this phase:

1. **`expires_at=None` crash** in `_consume_enrollment_token` — a token row with a null
   expiry raises during comparison.
2. **Per-organization enrollment-token path** crashes on SQLite from the same
   naive/aware datetime comparison. The E2E probe therefore uses the configured
   bootstrap enrollment path; the per-org path is still broken on SQLite (on
   PostgreSQL, which returns aware datetimes, it does not reproduce).
3. **`outside {…}` operator unsupported** — affects rules PR-009 and SV-005, which will
   raise `ConditionEvaluationError` (now correctly, as of SW-002).
4. **`verify_ssl` hardcoded `True`** in the agent HTTP client — TLS cannot be disabled
   for lab/self-signed backends; correct for production, inflexible for testing.
5. **Dead `JSON` imports** in `models/enrollment_token.py` and `models/suppression.py`.
6. **Stale doubled path** still present in `docs/development/PHASE_0_BASELINE_AUDIT.md`
   and `docs/phase4-completion-report.md`. Left alone deliberately: these are
   historical audit artifacts describing the state at the time they were written, not
   live API documentation.

Environment limits on this verification:

* **No PostgreSQL was available.** All backend tests and the probe ran against SQLite.
  The `synchronize_session=False` fix (C3) is dialect-agnostic and removes a
  Python-side comparison entirely, but it has not been exercised on PostgreSQL.
* **No live Windows agent runtime test.** The agent was verified by unit tests and the
  backend by an in-process ASGI probe; no real agent service was installed, enrolled
  and left running against a live backend, and DPAPI credential storage was not
  exercised end-to-end.
* **Frontend untouched.** `tsc` and `vite build` were green in Phase 0 and no frontend
  file was modified in Phase 1.
* Verification ran while the host briefly disconnected mid-session. All results in §6
  were re-executed from scratch after reconnection, and the docs edit — which had not
  applied before the disconnect — was verified as absent and then applied once.

---

## STOP

Phase 1 is complete and verified. Per instruction, work stops here. No Phase 2 item has
been started, and no commit has been made. Awaiting review.
