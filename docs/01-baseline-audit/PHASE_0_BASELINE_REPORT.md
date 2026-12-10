# PHASE 0 — SENTINELWATCH REPOSITORY PRESERVATION AND BASELINE INSPECTION

**Report date:** 2026-11-24
**Auditor/operator role:** independent repository auditor and engineering operator
**Scope:** repository identification, work preservation, architecture inventory, audit reconciliation, safe test baseline, Phase 1 plan
**Mode:** READ-ONLY inspection. No source code, configuration, dependency, database or Git history was modified. The only file created is this report.
**Phase gate:** Phase 0 complete — awaiting explicit authorization for Phase 1. No fixes performed.

---

## 1. EXECUTIVE SUMMARY

The repository is intact and no user work was lost. Nothing was deleted, overwritten, reverted or installed during this phase; all 17 working-tree entries still carry the exact content they had at the start (content hashes recorded in §3.3).

**The single most important finding of Phase 0 is a documentary contradiction with direct bearing on remediation planning.** The untracked file `PHASE_A_REPORT.md` declares four CRITICAL findings (R001–R004) "COMPLETE" and asserts "Backend: 104/104, Agent: 111/111, Frontend TypeScript: clean". Measured against the current repository:

| PHASE_A claim | Observed reality |
|---|---|
| R001 duplicate `Rule` model "FIXED", including "`condition_evaluator.py` — Fixed import to use `Rule as DetectionRule`" | `models/rule.py` **is** deleted (claim true), but `condition_evaluator.py` contains **no** `DetectionRule` import and is **unmodified vs HEAD**. The module fails at import with `NameError: name 'DetectionRule' is not defined` (line 293). The claimed import fix was never applied to the file that exists today. |
| R002 JSONB → `with_variant(JSON, "sqlite")` | **Applied** — visible in the worktree diff for 8 model files. |
| R003 "12/25 detection rules non-functional — FIXED" | Condition strings **were** rewritten in `process_detections.py`, but the evaluator cannot even be imported (SW-001), so **no rule can be evaluated at all**. Rewrites also introduce operators (`outside`, `matches regex`) that the evaluator's operator table does not contain. |
| R004 frontend↔backend API mismatches "FIXED" | The `/api/v1/services/{id}` → `/api/v1/telemetry/services/{id}` edit **is** present in `ServiceInvestigationPage.tsx`. |
| "Backend 104/104 tests pass" | Measured: **1 collection error + 8 failed / 77 passed**. Cannot be reproduced. |
| "Agent 111/111 tests pass" | **Reproduced: 111 passed** (in the repo's own `agent/.venv-win`). |

In short: three of the four Phase A remediations were applied to files; the fourth was partially applied — the model was deleted but the import that deletion required was never added, which is precisely finding **SW-001**. The reported test results for the backend do not match the repository and must not be trusted as a baseline.

**Current verified baseline:** backend test collection aborts (SW-001); with the one broken module excluded, 8 tests fail and 77 pass (all 8 failures caused by SW-002); agent suite 111/111 passes; frontend type-check and production build both succeed; the agent↔backend URL contract is still mismatched (SW-003, statically confirmed).

**Verdict carried forward:** NOT READY for submission. The three CRITICAL findings from the prior audit remain live and unfixed.

---

## 2. REPOSITORY IDENTITY

| Attribute | Observed value |
|---|---|
| Project root | `C:\Users\lenovo\Downloads\CYBER SECURITY PROJECTS\Project by Unified Mentor 3\SentinelWatch` |
| Git toplevel | same directory (verified by `git rev-parse --abbrev-ref HEAD` executing inside it) |
| Remote | `origin` → `https://github.com/bodaupender/SentinelWatch.git` (fetch and push) |
| Branch | `main` |
| Upstream | `main...origin/main` (no ahead/behind markers printed) |
| HEAD commit | `e3cce92d24a7aa4550ffd175d6da959f349b3816` |
| HEAD subject | `Merge remote-tracking branch 'origin/main'` |
| HEAD author / date | UPENDER BODA `<boda_2022bmme082@nitsri.ac.in>`, 2026-11-20 20:58:24 +0530 |
| Stash entries | none (`git stash list` empty) |
| Working-tree entries | **17** (13 ` M`, 1 ` D`, 3 `??`) |
| Ignored entries reported by Git | 26 |

The count of 17 is confirmed for the third consecutive phase. The earlier "18" figure was an arithmetic error (13 modified, not 14).

### 2.1 Top-level layout

```
SentinelWatch/
├── agent/            Windows endpoint agent (Python 3.12, pywin32/psutil)
├── backend/          FastAPI backend + SQLAlchemy models + Alembic migrations
├── frontend/         React 18 + TypeScript + Vite SOC dashboard
├── config/           agent.yaml.example, frontend.env.example
├── detection_rules/  standalone rule artifacts at repo root (framework.py, rule_model.py, process_detections.py, __init__.py)
├── docs/             architecture, api, threat-model, security-design, phase reports, deployment/operations/development
├── scripts/          dev-start/stop, start/stop.ps1, test-all.sh, lint-all.sh
├── .github/workflows/release.yml
├── install.ps1, .env.example, .gitignore, LICENSE, README.md
└── 15 audit/report markdown files at repo root (PROJECT_AUDIT.md, BASELINE_TEST_REPORT.md, DETECTION_AUDIT.md,
    FEATURE_IMPLEMENTATION_MATRIX.md, FINAL_COMPLETION_AUDIT.md, FINAL_SECURITY_REVIEW.md, PROJECT_COMPLETION_ROADMAP.md,
    REMEDIATION_REPORT.md, SECURITY_TEST_RESULTS.md, TECHNICAL_DEBT.md, TELEMETRY_AUDIT.md, TOKEN_SECURITY_ARCHITECTURE.md,
    DETECTION_REMEDIATION_PLAN.md, PHASE_A_REPORT.md)
```

Note on `detection_rules/` at the repository root: it duplicates module names that also exist under `backend/src/sentinelwatch_backend/detection_rules/`. It is tracked but is not on the backend import path; it is a second potential "duplicate model" hazard of the same class as the deleted `models/rule.py`.

---

## 3. GIT WORKING-TREE INVENTORY

### 3.1 Modified files (13)

| Path | Lines changed (diffstat) | Nature of change | Assessment |
|---|---|---|---|
| `agent/src/sentinelwatch_agent/transport/batching.py` | +3/−1 | adds `TypeVar` import and `T = TypeVar("T", bound=TelemetryBase)` | Intentional; incomplete — `T` is declared but not yet used generically at this revision. Harmless. |
| `backend/src/sentinelwatch_backend/detection_rules/process_detections.py` | 28 lines | rewrites 12 rule condition strings; disables CR-001/CR-002 (`enabled=False`) | Intentional (Phase A "R003"). **Risk:** introduces `outside` and `matches regex(r"...")` syntax the evaluator does not support. |
| `backend/src/sentinelwatch_backend/models/agent.py` | +6/−6 | 4 JSONB columns → `JSONB().with_variant(JSON, "sqlite")` | Intentional (Phase A "R002"). Correct direction. |
| `backend/src/sentinelwatch_backend/models/alert.py` | +8/−8 | 6 JSONB columns → `with_variant` | Intentional, same. |
| `backend/src/sentinelwatch_backend/models/audit.py` | +2/−2 | 1 JSONB column → `with_variant` | Intentional, same. |
| `backend/src/sentinelwatch_backend/models/detection_rule.py` | +4/−4 | 3 JSONB columns → `with_variant` | Intentional, same. |
| `backend/src/sentinelwatch_backend/models/enrollment_token.py` | +2/−2 | imports `JSON` (no JSONB column in this model) | Intentional but **dead import** — harmless, lint-visible. |
| `backend/src/sentinelwatch_backend/models/suppression.py` | +2/−2 | imports `JSON` (no JSONB column) | Same — dead import. |
| `backend/src/sentinelwatch_backend/models/telemetry.py` | +4/−4 | 3 JSONB columns → `with_variant` | Intentional, same. |
| `backend/src/sentinelwatch_backend/models/user.py` | +4/−4 | 4 JSONB columns → `with_variant` | Intentional, same. |
| `backend/tests/test_condition_evaluator.py` | 4 lines | import line adjusted (Phase A "R001") | **Cannot import** at present because the module itself raises `NameError`. |
| `backend/tests/test_detection_engine.py` | 2 lines | test expectations updated | Fails for SW-002 reasons, not because of this edit. |
| `frontend/src/pages/ServiceInvestigationPage.tsx` | 2 lines | `/api/v1/services/${id}` → `/api/v1/telemetry/services/${id}` | Intentional (Phase A "R004"); matches the live backend route. |

### 3.2 Deleted file (1)

| Path | Status | Assessment |
|---|---|---|
| `backend/src/sentinelwatch_backend/models/rule.py` | ` D` (unstaged deletion) | **Intentional and safe.** At HEAD it defines a second SQLAlchemy `Rule` class with `__tablename__ = "rules"`, colliding with the live `models/detection_rule.py`. Verified: no tracked file imports `models.rule` or `..models.rule` (grep over `backend/src` and `backend/tests` returned no matches). Blob still exists in Git: `2547b983449eed4d8957d929ec4b5a2bf6dfad80`, 5184 bytes, recoverable with `git show HEAD:backend/src/sentinelwatch_backend/models/rule.py` — no restore required. |

### 3.3 Untracked files (3) — with preservation hashes

| Path | Size | SHA-1 (content hash) | Assessment |
|---|---|---|---|
| `PHASE_A_REPORT.md` | 9219 B | `1386b2ed921f659802dfed8b90853278d4aece38` | AI-generated Phase A remediation report. **Contains demonstrably false claims** (§1). Relevant as documentation debt; keep for now, must be corrected or superseded before submission. |
| `test_12_rules.py` | 9970 B | `32793cc5c2467822cd19027c248851f86c39d532` | Ad-hoc verification script for the 12 rewritten rules. **Cannot run** (see §6.6): hard-codes a WSL path `/mnt/c/...` and imports the SW-001-broken module. |
| `test_sqlite_json.py` | 1324 B | `1fc2b3406996bec1aaf1997ee6b52723a2f3834d` | Ad-hoc SQLite JSON round-trip probe for the R002 fix. Read-only against an in-memory DB; safe, ran previously. |

Content hashes for all modified files (worktree content as preserved):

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
0c78f11d8a206388e9c8f5e8953d41be872fc4a0  backend/tests/test_condition_evaluator.py
a5bfdf690142c96cabcd8fbc8a4b490e445b0cf6  backend/tests/test_detection_engine.py
e2aeab89e34af0e0fab7c62e74a6247132fd8a78  frontend/src/pages/ServiceInvestigationPage.tsx
```

These hashes are the verification key for "no user work was lost": after any Phase 1 edit, `git hash-object <path>` must still match for every file that Phase 1 does not deliberately change.

### 3.4 Ignored files that matter to development (26 entries)

| Entry | Why it matters |
|---|---|
| `backend/data/sentinelwatch.db` (630 784 B), `sentinelwatch_test.db` (622 592 B), `sentinelwatch_backup_before_password_reset_20261120_122236.db` (630 784 B) | The live dev database and a manual backup. **Git does not protect these.** Any `db-reset`, `migrate`, or schema drop is irreversible from Git's perspective. |
| `backend/logs/backend.log` (6 182 965 B), `backend/logs/audit.log` (0 B) | Runtime history; 6 MB of prior execution evidence. |
| `backend/.venv/`, `backend/.venv-win/`, `backend/.venv-wsl/`, `agent/.venv-win/` | Pre-existing environments. `backend/.venv-wsl` is a Linux layout (unusable from Git Bash). `agent/.venv-win` holds `psutil 7.2.2` and is the **only** interpreter that can run the agent suite here. |
| `backend/src/sentinelwatch_backend/api/v1/agent_communication.py.broken_backup` (41 568 B, 2026-11-20 18:43) | Earlier copy of the agent communication router, ignored by `*.broken_backup`. Untracked and unprotected. Possibly holds pre-Phase-A logic. Must not be overwritten. |
| `backend/src/sentinelwatch_backend/db_init.py.investigation-backup` (7 723 B) | Ignored by `*.investigation-backup`. Untracked and unprotected. |
| `frontend/node_modules/`, `frontend/dist/`, `frontend/package-lock.json` (tracked) | Toolchain present; build output ignored. |
| `.claude/`, `.freebuff/`, `.git-worktree-pointer-backup`, `.git-worktree-pointer-old` | Local agent/tool state and stale worktree pointers. Leave untouched. |

The three `*.broken_backup` / `*.investigation-backup` files and the three `.db` files are the highest-risk items in the repository: they are real work product that **no git command can restore**, because `.gitignore` matches them.

---

## 4. PRESERVATION STRATEGY

Objective: make every one of the 17 entries and 26 ignored items recoverable **without** touching the user's work.

### 4.1 Guarantees established in this phase
1. Nothing was written except this report. `git status --porcelain` before and after Phase 0 both return 17 entries, identical.
2. No `git reset`, `clean`, `checkout`, `restore`, `stash`, `switch`, `rebase`, `push`, `commit` or force operation was run.
3. No dependency was installed or upgraded; no database command was executed against a persistent database (`alembic heads`/`history` only, which read configuration and the version graph).
4. Test runs were invoked with `-B` + `PYTHONDONTWRITEBYTECODE=1` + `-p no:cacheprovider`, so no `__pycache__`/`.pyc`/`.pytest_cache` was created. The frontend production build was redirected to `%TEMP%\sw_phase0_build` so `frontend/dist` was not overwritten.

### 4.2 Recovery paths that already exist (no action needed)
| Item | Recovery method |
|---|---|
| Deleted `models/rule.py` | `git show HEAD:backend/src/sentinelwatch_backend/models/rule.py` (blob `2547b98`, 5184 B) |
| All 13 modified files' original content | `git show HEAD:<path>` (committed versions intact) |
| All 3 untracked files | currently on disk; hashes in §3.3 |

### 4.3 Recommended (NOT executed — requires explicit approval)
```bash
# 1. Snapshot the working tree as a patch outside the repo (additive, non-destructive)
git diff --binary > "%TEMP%/sw_phase0_worktree.patch"
git status --porcelain > "%TEMP%/sw_phase0_status.txt"

# 2. Copy untracked + ignored-but-valuable items to a timestamped folder outside the repo
#    (PHASE_A_REPORT.md, test_12_rules.py, test_sqlite_json.py,
#     backend/data/*.db, *.broken_backup, *.investigation-backup, backend/logs/*.log)

# 3. Verify the hash manifest in §3.3 still matches before starting Phase 1
```
Rationale for not doing it now: it writes files the phase did not ask for, and the recovery paths in §4.2 already cover every tracked item.

### 4.4 Conflict risk with future remediation

| Preserved change | Conflict risk |
|---|---|
| `process_detections.py` condition rewrites | **High.** These are the changes Phase 1 must revisit; the rewritten operators are not supported by the evaluator. Any evaluator change must be checked against these exact strings. |
| `models/*.py` `with_variant(JSON, "sqlite")` | **Low.** Self-contained and correct; must be preserved through any model refactor. |
| `models/rule.py` deletion | **Medium.** Deleting was correct, but the *reason* it broke the build (missing import in `condition_evaluator.py`) is unfixed. Phase 1 must complete this change, not revert it. |
| `test_condition_evaluator.py` / `test_detection_engine.py` edits | **Medium.** These tests are the ground truth for SW-001/SW-002; their current expectations encode the intended behaviour. Do not weaken them to make the suite green. |
| `ServiceInvestigationPage.tsx` path fix | **Low.** Correct; keep. |
| `PHASE_A_REPORT.md` | **High (documentary).** Must be corrected/superseded; its claims will otherwise be submitted as evidence of completion. |
| `test_12_rules.py`, `test_sqlite_json.py` | **Low.** Ad-hoc; the first cannot run as written. |

---

## 5. ARCHITECTURE INVENTORY

### 5.1 Backend (`backend/`, package `sentinelwatch_backend`, FastAPI 0.165 + SQLAlchemy 2.1 async)

- **Entry point:** `main.py::create_app()`; lifespan calls `initialize_database_safe()` then `verify_database_schema()`.
- **Middleware order (added):** `RateLimitMiddleware` → CORS → security headers → request-ID → global exception handler.
- **Routers:** 11 mounted under `prefix="/api/v1"` (auth, agents, telemetry, alerts, rules, reports, audit, suppression, enrollment-tokens, organizations, events) plus `ai_investigation_router` and `ai_status_router`; `health_router` at root; `agent_comm_router` mounted **without a prefix** because the router itself declares `prefix="/agent/v1"`.
- **Modules:** `api/deps.py` (auth dependencies), `auth/` (jwt, password), `detection_rules/` (condition_evaluator, process_detections, rule_model, framework), `models/` (14 model modules), `security/` (config_signing, rate_limit), `realtime.py` (SSE), `db_init.py`, `logging.py`, `health.py`, `config.py`, `cli.py`.
- **Configuration:** `BackendConfig(BaseSettings)` with `SW_BACKEND_` prefix and `__` nested delimiter; YAML then env precedence; default DB `sqlite+aiosqlite:///./data/sentinelwatch.db`; production guard rejects the placeholder JWT secret.
- **Observability:** structlog JSON logging to `logs/backend.log`; audit log; Prometheus ASGI app mounted at `/metrics`.

### 5.2 API surface (measured from `app.openapi()["paths"]`)

**72 paths total** = 62 under `/api/v1`, 7 under `/agent/v1`, 3 other (`/health`, `/metrics`, and the root/docs surface).

`/agent/v1` endpoints (7, all present and correct on the backend side):

| Path | Methods |
|---|---|
| `/agent/v1/register` | POST |
| `/agent/v1/telemetry` | POST |
| `/agent/v1/health` | GET |
| `/agent/v1/heartbeat` | POST |
| `/agent/v1/re-enroll` | POST |
| `/agent/v1/token/refresh` | POST |
| `/agent/v1/config/poll` | POST |

**There is no `/api/v1/agent/v1/...` route anywhere in the OpenAPI schema.** This is the structural basis of SW-003.

### 5.3 Frontend (`frontend/`, React 18 + TS 5.5 + Vite 5 + Tailwind + Radix + TanStack Query/Table + Zustand + Recharts)

- 19 pages (Dashboard, Alerts, AlertInvestigation, AIInvestigation, Processes, ProcessExplorer, Services, ServiceInvestigation, WindowsEvents, Agents, DetectionRules, Rules, EnrollmentTokens, Audit, Reports, Settings, Login, EndpointManagement, plus routing in `App.tsx`).
- 25 UI primitives under `components/ui/`; layout shell (`Header`, `Sidebar`, `Layout`); `LiveUpdatesBridge.tsx` for SSE invalidation.
- `lib/api.ts`: axios instance, `baseURL = VITE_API_URL || ''` (same-origin), `withCredentials`, bearer-token + `X-Organization-ID` injection, single-flight 401 refresh with queued retries, redirect to `/login` on refresh failure.
- Auth state in `hooks/useAuthStore.ts` (Zustand); theme in `useThemeStore.ts`.

### 5.4 Windows agent (`agent/`, package `sentinelwatch_agent`)

- Collectors: `process.py`, `service.py`, `startup.py`, `eventlog.py` (all on `base.py`); Windows-specific via pywin32/psutil.
- Identity + crypto: `identity.py` (fingerprint), `crypto/certificates.py`, `transport/mtls.py`.
- Transport: `transport/http_client.py` (retry/backoff, mTLS, credential rotation), `transport/batching.py` (single + multi-type batchers, bounded pending records).
- Service host: `windows_service.py`; CLI entry `main.py`; config `config.py` (`SW_AGENT_` prefix, `backend.api_prefix` default `/api/v1`).
- **URL construction:** `backend.url` + `backend.api_prefix` + agent path segments. With the shipped defaults this yields `/api/v1/agent/v1/...` — a path the backend does not serve (SW-003).

### 5.5 Detection engine

- `condition_evaluator.py` — hand-written CEL-subset parser/evaluator. `BINARY_OPS` contains only `== != < <= > >= in "not in" and or`; `UNARY_OPS` only `not`. No `outside`, no `matches regex`/`matches`.
- `rule_model.py` — `DetectionRule` (Pydantic-style rule definition) and `DetectionEngine.evaluate()`; condition rules lazily `from .condition_evaluator import ConditionEvaluator` inside the method.
- `process_detections.py` — the built-in rule catalogue (23 rules referenced by the prior matrix, spanning service/process/startup/eventlog/correlation).
- Two import-time defects make the engine unusable end-to-end: SW-001 (`DetectionRule` annotation without import in the evaluator) and SW-002 (`ConditionEvaluationError` referenced in two `except` clauses without import in `rule_model.py`).

### 5.6 Authentication / authorization

JWT access+refresh (`auth/jwt.py`), Argon2id hashing (`auth/password.py`), TOTP MFA endpoints, `api/deps.py` dependencies (`get_current_analyst`, `get_current_organization`, agent-token dependency), organization scoping via `X-Organization-ID`, agent credential generations with rotation, HMAC config signing (`security/config_signing.py`), token-bucket rate limiting (`security/rate_limit.py`, process-local by design and documented as such).

### 5.7 Database models and migrations

- Models: `base`, `organization`, `user`, `role`, `agent`, `agent_credential`, `enrollment_token`, `telemetry`, `alert` (+`Evidence`), `detection_rule`, `suppression`, `audit`, `health`. `models/__init__.py` exports the live `Rule` from `detection_rule.py`.
- Alembic: 13 revision files, single linear head **`c9150d71fe32`** ("Persist process status and runtime counts"), base `d159a22c9f6a`. No migration was applied in Phase 0.
- JSONB columns now carry `with_variant(JSON, "sqlite")` (preserved user change); the Alembic migration still declares PostgreSQL `postgresql.JSONB` types (prior audit finding) — SQLite schema creation therefore works via `Base.metadata.create_all` but is not proven equal to the migration path.

### 5.8 AI / Ollama integration

`api/v1/ai_investigation.py`: `GET /api/v1/ai/status` (unauthenticated — prior audit finding) probes `{SW_BACKEND_AI__OLLAMA_URL}/api/tags` and `/api/ps` with a 3 s timeout; `POST /api/v1/alerts/{alert_id}/investigate` builds a read-only evidence-grounded prompt from telemetry within 30 minutes of the alert and returns a structured `InvestigationReport` (summary, findings, timeline, evidence_ids, confidence, recommended_steps, limitations). Local Ollama only; provider other than `ollama` returns `available: false`.

### 5.9 Logging / monitoring

structlog JSON + rotating file handler (`logs/backend.log`, `logs/audit.log`), request IDs, audit-log table, Prometheus `/metrics`, `health.py` router (liveness/readiness), agent self-reported health with thresholds.

### 5.10 Configuration and deployment

`config/agent.yaml.example`, `config/frontend.env.example`, `frontend/.env.example`, `.env.example`, `SW_BACKEND_*`/`SW_AGENT_*` env contracts; `install.ps1` (creates venvs, generates JWT key into ignored `.env`, starts backend+dashboard+agent); `scripts/*.ps1` start/stop; `scripts/dev-start.sh`, `dev-stop.sh`, `test-all.sh`, `lint-all.sh`; `.github/workflows/release.yml` (release packaging only — no test/CI gate).

### 5.11 Existing test suites and documentation

- Backend: 20 test modules, 86 tests total (85 collectable today).
- Agent: 9 test modules, 111 tests.
- Frontend: **no test files exist** (`vitest` is configured in `package.json` but nothing matches `*.test.tsx`).
- Docs: `docs/architecture.md`, `api.md`, `data-flow.md`, `threat-model.md`, `security-design.md`, `acceptance-matrix.md`, `development-plan.md`, `deployment/`, `operations/`, `development/`, four phase reports.
- Root-level reports: 15 files, several of which assert completion (§1 shows at least one is inaccurate).

---

## 6. BASELINE TEST INVENTORY

All commands were run from the repository on Windows, Git Bash, with bytecode and pytest cache disabled.

### 6.1 Toolchain actually available

| Tool | Version | Notes |
|---|---|---|
| Python (global) | 3.12.10 (`C:\Program Files\Python312\python.exe`) | has fastapi 0.165.0, sqlalchemy 2.1.9, alembic 1.20.1, httpx 0.28.1, pytest 9.2.0, aiosqlite 0.22.1, pytest-asyncio 1.5.0, argon2-cffi, python-jose, prometheus_client, **no psutil, no asyncpg, no pywin32** |
| Python (agent venv) | 3.12.10 (`agent/.venv-win/Scripts/python.exe`) | `psutil 7.2.2` present → agent suite runnable |
| Node / npm | v26.13.0 / 11.20.0 | `frontend/node_modules` present |
| Database | SQLite files in `backend/data/` | no PostgreSQL server; no `asyncpg` |

### 6.2 Results

| Check | Command | Result | Exit |
|---|---|---|---|
| Backend collection | `pytest --collect-only -q -p no:cacheprovider` | **85 collected, 1 ERROR** at `tests/test_condition_evaluator.py` → `condition_evaluator.py:293 NameError: name 'DetectionRule' is not defined`. Collection aborted. | 2 |
| Backend suite (broken module excluded) | `pytest -q --ignore=tests/test_condition_evaluator.py` | **8 failed, 77 passed** in 3.71 s | 1 |
| Detection-engine module alone | `pytest -q tests/test_detection_engine.py` | **8 failed, 9 passed** in 1.20 s | 1 |
| Agent suite (global python) | `pytest -q` in `agent/` | conftest ImportError: `No module named 'psutil'` | 4 |
| Agent suite (`agent/.venv-win`) | `PYTHONPATH=src .venv-win/Scripts/python.exe -B -m pytest -q` | **111 passed** in 11.08 s | 0 |
| Frontend type-check | `npx tsc --noEmit` | clean, no output | 0 |
| Frontend production build | `npx vite build --outDir %TEMP%/sw_phase0_build --emptyOutDir` | built in 16.93 s; `index.html` 1.31 kB, CSS 35.84 kB, largest JS chunk 485.42 kB (gzip 129.33 kB); one warning: `useAuthStore.ts` both dynamically and statically imported | 0 |
| Frontend unit tests | `vitest run` | **no test files exist** | n/a |
| Alembic graph | `alembic heads` / `alembic history` | head `c9150d71fe32`; 13 linear revisions | 0 |
| Database migration apply | not run | Phase 0 forbids DB mutation | n/a |
| PostgreSQL compatibility | not testable | no server, no asyncpg | n/a |

### 6.3 The 8 backend failures (all one cause)

`test_detection_engine.py`: `test_lookalike_process_detects_sandwich`, `test_office_spawning_script`, `test_unusual_executable_directory`, `test_empty_telemetry_no_trigger`, `test_different_pids_same_rule_no_cross_suppress`, `test_missing_required_field_skips_rule`, `test_ok_conditions_still_work`, `test_normal_telemetry_no_crash`.

Every failure traces to `rule_model.py:360 / :463 → NameError: name 'ConditionEvaluationError' is not defined` (SW-002). Because the lazy import at `rule_model.py:457` never completes, the `NameError` escapes even the success path, so **every** condition-rule evaluation fails, not just error cases.

### 6.4 Reproduction of the two import defects (one-line each)

```bash
cd backend
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 "C:/Program Files/Python312/python" -B \
  -c "import sentinelwatch_backend.detection_rules.condition_evaluator"
# → NameError: name 'DetectionRule' is not defined  (line 293)                [SW-001]

PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 "C:/Program Files/Python312/python" -B \
  -c "import sentinelwatch_backend.detection_rules.rule_model as m; print('ConditionEvaluationError' in vars(m))"
# → False  (symbol only referenced inside two except clauses)                 [SW-002]
```

### 6.5 SW-003 static confirmation

Backend serves only `/agent/v1/*` (§5.2). Agent default `backend.api_prefix = "/api/v1"`, and `transport/http_client.py` appends `/agent/v1/...`; the resulting `/api/v1/agent/v1/*` matches no route. Agent tests pass because they mock the transport and assert on constructed URLs, not against a live server. This is a static finding in Phase 0; the in-process ASGI 404/422 reproduction was performed in the prior verification pass.

### 6.6 Untracked verification script cannot run

```
$ PYTHONPATH=backend/src python -B test_12_rules.py
NameError: name 'DetectionRule' is not defined   (condition_evaluator.py:293)   exit 1
```
It also hard-codes `/mnt/c/Users/...` (WSL path), so it is unusable from Git Bash even after SW-001 is fixed.

### 6.7 Evaluator operator gap (new observation this phase)

`ConditionEvaluator.BINARY_OPS` = `['!=' , '<', '<=', '==', '>', '>=', 'and', 'in', 'not in', 'or']`. The Phase A rewrites in `process_detections.py` introduce:

- `create_time outside {"min": 0, "max": 3600}` (PR-009),
- `service_account.matches regex(r"...")` (SV-005).

Neither `outside` nor `matches`/`matches regex` exists in the operator table or the parser, and `condition_evaluator.py` is **unmodified vs HEAD**, contradicting `PHASE_A_REPORT.md`'s claim of a 133-line evaluator change. Consequence: even with SW-001/SW-002 fixed, at least SV-005 and PR-009 remain non-evaluable and would fail or mis-evaluate. This must be treated as unsettled work under the "12 rules fixed" claim, not as completed remediation.

---

## 7. ORIGINAL 27-FINDING RECONCILIATION

### 7.1 Ledger totals (from the prior audit, unchanged)

| Severity | Count |
|---|---|
| CRITICAL | 3 |
| HIGH | 7 |
| MEDIUM | 8 |
| LOW | 5 |
| INFO | 4 |
| **Total** | **27** |

Verification split at the end of the prior audit: 26 CONFIRMED, 1 POTENTIAL (SW-015). The second pass independently re-verified only SW-001, SW-002, SW-003 and expressly did not recompute the other 24. Phase 0 does not recompute them either.

### 7.2 Reconciliation table

| ID | Original severity | Verification state | Phase-0 status | Notes |
|---|---|---|---|---|
| SW-001 | CRITICAL | CONFIRMED | **STILL PRESENT, independently re-observed** | `condition_evaluator.py:293` annotates `rule: DetectionRule`; no import of `DetectionRule`, no `from __future__ import annotations`; module cannot be imported. File unmodified vs HEAD (`1d84cf45…`). `PHASE_A_REPORT.md` claims this exact import was fixed — false. |
| SW-002 | CRITICAL | CONFIRMED | **STILL PRESENT, independently re-observed** | `rule_model.py:360` and `:463` use `except ConditionEvaluationError`; name never bound (`'ConditionEvaluationError' in vars(rule_model)` → `False`); both `except Exception` fallbacks unreachable. Reproduced via 8 failing tests. File unmodified vs HEAD. |
| SW-003 | CRITICAL | CONFIRMED | **STILL PRESENT, statically confirmed** | Backend routes `/agent/v1/*` only (OpenAPI, 72 paths); agent builds `/api/v1/agent/v1/*`; no route matches. No ASGI re-run in Phase 0 (prior pass did it). |
| SW-004 … SW-014 (11 findings) | recorded in Pass 1: HIGH band | CONFIRMED in Pass 1 | **NOT RE-VERIFIED IN PHASE 0** | Per-ID severity and subject lines are not reconstructable from this session's retained context. Carrier files established earlier: `backend/src/sentinelwatch_backend/api/deps.py`, `api/v1/auth.py`, `api/v1/rules.py`, `backend/alembic/versions/20261114_1743_d159a22c9f6a_fresh_init.py`, `frontend/src/pages/ServiceInvestigationPage.tsx`, plus `PHASE_A_REPORT.md` as documentary evidence. **Phase 1 action: re-derive each ID from the code and restore a per-ID table.** |
| SW-015 | recorded in Pass 1 | **POTENTIAL** (the only unconfirmed finding) | **NOT RE-VERIFIED IN PHASE 0** | Unverified at the end of Pass 1; must be either confirmed or formally withdrawn in Phase 1. |
| SW-016 … SW-027 (12 findings) | recorded in Pass 1: MEDIUM/LOW/INFO bands | CONFIRMED in Pass 1 | **NOT RE-VERIFIED IN PHASE 0** | Same constraint as above; same Phase 1 action. |

**Reconciliation verdict:** 3 of 27 findings are fully re-verified and all three are still live. 24 of 27 are carried forward exactly as the prior audit left them — no finding is claimed fixed, and no finding is claimed regressed. The band totals (3/7/8/5/4) are preserved; the per-ID severity mapping for SW-004…SW-027 must be rebuilt in Phase 1 rather than guessed now.

**Documentation to correct:** `PHASE_A_REPORT.md` must not be submitted as-is. Its R001 and R003 rows and its "104/104 backend tests" row are contradicted by the current repository. `BASELINE_TEST_REPORT.md`, `REMEDIATION_REPORT.md`, `FINAL_COMPLETION_AUDIT.md` and `SECURITY_TEST_RESULTS.md` make similar completion claims and were already flagged in Pass 1; treat them as unverified until re-checked.

---

## 8. ENVIRONMENT LIMITATIONS

1. **Operating system:** Windows 11 host, Git Bash. Several project scripts target PowerShell (`install.ps1`, `scripts/start.ps1`, `stop.ps1`); `scripts/*.sh` assume a POSIX layout.
2. **`backend/.venv-wsl`** is a Linux virtualenv and is not executable from this shell. The global Python 3.12.10 is the practical backend interpreter.
3. **`backend/.venv` and `backend/.venv-win`** exist but were not used for the baseline; the global interpreter has the backend dependency set, so the numbers in §6.2 reflect the global environment.
4. **Agent suite requires `agent/.venv-win`** (psutil 7.2.2). Running it under the global interpreter fails at conftest import. This is an environment split, not a code defect.
5. **No PostgreSQL server and no `asyncpg`.** PostgreSQL behaviour, migration parity and JSONB semantics are UNVERIFIED. The application's default and tested path is SQLite via `aiosqlite`.
6. **No `pywin32` in any interpreter reachable here**, so Windows-specific collectors (event log, service manager, WMI) cannot be executed; only their mocked tests run.
7. **Windows live-runtime verification was not performed in Phase 0** — no backend server or agent was started (both would touch `backend/data/*.db` and write logs).
8. **No CI test gate:** `.github/workflows/release.yml` builds a release; it does not run the suites. Nothing enforces the backend tests anywhere.

---

## 9. DEPENDENCY LIMITATIONS

| Component | Declared | Present | Consequence |
|---|---|---|---|
| Backend runtime | fastapi, uvicorn, pydantic, sqlalchemy, alembic, jose, passlib/argon2, httpx, structlog, prometheus-client, tenacity, ruamel.yaml | all present except `structlog`, `tenacity`, `ruamel.yaml` were not confirmed in the truncated `pip list` | App creation and the whole test suite work, so the required subset is present. Not independently confirmed: `structlog`, `tenacity`. |
| Backend `postgres` extra | `asyncpg>=0.29` | **absent** | No PostgreSQL path |
| Backend `dev` extra | pytest, pytest-asyncio, pytest-cov, pytest-mock, ruff, mypy, bandit | pytest, pytest-asyncio, pytest-cov present; ruff/mypy/bandit/mypy not confirmed/absent | Lint and type gates cannot be run (see §9.1) |
| Agent | psutil, pywin32, pydantic, requests, cryptography, structlog, tenacity | psutil 7.2.2 in `agent/.venv-win`; pywin32 not confirmed | Agent suite runs; live Windows collection does not |
| Frontend | 26 runtime + 21 dev dependencies | installed in `frontend/node_modules` | type-check and build reproducible |

### 9.1 Gates that cannot currently be run
`ruff`, `mypy`, `bandit` (declared, not verified as installed) and `eslint`/`prettier` (configured in `package.json`; `npm run lint` was not executed in Phase 0). No dependency was installed, per the operating rules. If Phase 1 is authorized to install, these are the first additions to request — `ruff`/`mypy`/`bandit` for the Python side, and nothing new for the frontend.

### 9.2 Two dead imports introduced by the preserved JSONB change
`models/enrollment_token.py` and `models/suppression.py` import `JSON` without using it. Harmless at runtime; would be flagged by ruff (`F401`) once the linter is available.

---

## 10. RISKS BEFORE REMEDIATION

| # | Risk | Severity | Mitigation |
|---|---|---|---|
| R-1 | **Trusting `PHASE_A_REPORT.md`** and treating R001/R003/backend tests as done. The claimed import fix does not exist; the claimed 104/104 backend pass is unreproducible. | CRITICAL | Treat every root-level report as an unverified claim. Baseline is §6.2 only. |
| R-2 | **Losing unprotected work**: 3 SQLite databases, 2 backup copies of source files, 6 MB of logs. No git command can restore them. | HIGH | §4.3 snapshot before Phase 1; never run `db-reset`, `db-fresh`, `migrate` or `--force` without a copy. |
| R-3 | **Reverting a correct change to "fix" the build**: restoring `models/rule.py` would recreate the duplicate-`Rule` collision. | HIGH | Fix forward: add the missing import; keep the deletion. |
| R-4 | **Weakening tests to get green**: the two modified test modules encode intended behaviour and currently fail for a real defect. | HIGH | Never relax assertions or add `filterwarnings`/`try/except` to pass SW-002. |
| R-5 | **Fixing SW-001/SW-002 and declaring detection "working"** without checking the operator gap (`outside`, `matches regex`) and the disabled correlation rules CR-001/CR-002. | HIGH | Re-run the 23-rule matrix after Phase 1 fixes; keep CR-001/CR-002 documented as disabled, not "fixed". |
| R-6 | **Fixing SW-003 on one side only** (agent or backend), leaving the contract broken for the deployed combination. | HIGH | Decide a single canonical path, change both sides plus `config/agent.yaml.example` and `docs/api.md`, and verify with a live loopback call. |
| R-7 | **Schema drift**: models were changed (JSONB variants) but no migration was regenerated; SQLite schema is created by `create_all` while Alembic head is `c9150d71fe32`. | MEDIUM | Verify `alembic upgrade head` on a *copy* of the DB; check autogenerate diff is empty before submission. |
| R-8 | **Duplicate rule trees**: root `detection_rules/` shadows nothing at runtime today but duplicates backend modules; a future import-path change could resurrect the duplicate-model class of bug. | MEDIUM | Decide to keep as reference or remove (requires approval). |
| R-9 | **No frontend tests and no CI test gate** — regressions are invisible. | MEDIUM | Out of Phase 1 scope unless authorized; at minimum record it as an acceptance-matrix gap. |
| R-10 | **Ollama absence** makes `/api/v1/ai/status` report unavailable; reviewers may read this as a broken feature. | LOW | Document the requirement and the graceful degradation; do not add a cloud fallback. |
| R-11 | **Process-local rate limiting and SSE** break under multiple workers. | LOW | Document single-worker deployment, or add the shared store later. |

---

## 11. RECOMMENDED EXECUTION ORDER FOR PHASE 1

Ordering principle: preserve → unblock imports → restore measurement → fix contracts → close the remaining ledger → verify under Windows → correct documentation → package. Each step ends with a re-run of the specific check it affects.

**Step 0 — Preservation (before any edit, requires approval)**
Execute §4.3: export the worktree patch, copy untracked/ignored valuables outside the repo, and record the hash manifest as the acceptance baseline.
*Exit criterion:* nothing listed in §3 is unrecoverable.

**Step 1 — SW-001 (one-line defect, highest leverage)**
Add the missing `DetectionRule` import in `condition_evaluator.py` (import the Pydantic `DetectionRule` from `rule_model`, or use a `TYPE_CHECKING`/string annotation — choose deliberately to avoid a circular import, since `rule_model` imports the evaluator lazily for exactly that reason).
*Exit criterion:* `python -c "import ...condition_evaluator"` exits 0; backend collection reaches 86 tests with 0 errors.

**Step 2 — SW-002**
Import `ConditionEvaluationError` in `rule_model.py` (from `condition_evaluator`), which makes both `except` clauses reachable and lets the success path return normally.
*Exit criterion:* `tests/test_detection_engine.py` — the 8 currently failing tests pass without any assertion being changed.

**Step 3 — Regression checkpoint**
Full backend suite, agent suite (`agent/.venv-win`), `tsc --noEmit`, `vite build`. Record real numbers; do not carry forward the "104/104" claim.
*Exit criterion:* 86 passed / 0 failed backend, 111 passed agent, type-check clean, build clean.

**Step 4 — SW-003 (contract fix, both sides)**
Pick one canonical agent base path (recommend keeping the backend's existing `/agent/v1` and making the agent prefix configurable to it, or mounting the backend router under `/api/v1/agent` — decide once, then align agent config default, `config/agent.yaml.example`, `docs/api.md`, and any frontend references). Verify with two real loopback calls (register, telemetry) against a running backend on `127.0.0.1`, using a copy of the DB.
*Exit criterion:* agent-default URL returns a 2xx/4xx application response, never 404; no `/api/v1/agent/v1` string remains in the agent.

**Step 5 — Detection truthfulness (R003 residual)**
Re-derive the 23-rule matrix. Add the `outside` and `matches regex` operators (or rewrite SV-005/PR-009 conditions to supported syntax), then re-measure. Keep CR-001/CR-002 explicitly disabled and documented rather than silently placeholdered.
*Exit criterion:* every enabled rule is classified VERIFIED FUNCTIONAL / PARTIALLY FUNCTIONAL / DISABLED-BY-DESIGN with evidence; no rule is claimed functional without an executed evaluation.

**Step 6 — Reconcile the remaining 24 findings**
Rebuild the per-ID table (SW-004…SW-027) from the current code, since per-ID severity and subjects are not available in retained context. Confirm or withdraw SW-015.
*Exit criterion:* 27 rows, each with file, line, evidence, and status; no row marked "assumed".

**Step 7 — Database and migration verification**
On a **copy** of `backend/data/sentinelwatch.db`: `alembic upgrade head`, `alembic check`/autogenerate diff, then `db-verify`. PostgreSQL stays UNVERIFIED unless a server and `asyncpg` are authorized.
*Exit criterion:* migration reaches `c9150d71fe32` with no pending diff; original DB untouched.

**Step 8 — Windows runtime verification**
Start backend on `127.0.0.1` + agent + dashboard against the copied DB; exercise login → enroll → telemetry → alert → triage → investigation; confirm SSE reconnect and rate-limit headers.
*Exit criterion:* one full workflow demonstrated with logs, and screenshots where appropriate.

**Step 9 — Documentation correction**
Rewrite/retire `PHASE_A_REPORT.md` and the other completion-claiming reports so every statement matches measured evidence; update `docs/api.md`, `docs/acceptance-matrix.md`, README quick-start, and record the disabled correlation rules and the Ollama prerequisite.
*Exit criterion:* no report claims a passing count or a fixed finding that cannot be reproduced by a quoted command.

**Step 10 — Quality gates and submission packaging**
Install/run `ruff`, `mypy`, `bandit` (requires authorization to install), `npm run lint`, and a clean build; then package for Unified Mentor with the corrected reports.
*Exit criterion:* every gate in the acceptance matrix has a recorded command and result.

**Explicitly out of scope for Phase 1 unless separately authorized:** adding frontend test infrastructure, CI test gates, new features, PostgreSQL support, or dependency upgrades beyond the lint/type/security tools in Step 10.

---

## COMPLETION CRITERIA — SELF-CHECK

| Criterion | State |
|---|---|
| All existing modifications accounted for | **Met** — 17 entries enumerated with hashes; 26 ignored entries with significance |
| No user work lost | **Met** — nothing written/deleted; hashes recorded; deleted file recoverable from Git blob `2547b98` |
| Repository structure understood | **Met** — §5, including measured 72-path API surface and the two detection-rule trees |
| Original audit findings mapped | **Met in part** — 3/27 fully re-verified and still live; 24/27 carried forward unverified, per-ID reconstruction assigned to Phase 1 (Step 6) rather than guessed |
| Baseline environment and test limitations documented | **Met** — §6, §8, §9 |
| Safe remediation plan provided | **Met** — §11, ten ordered steps with exit criteria |

---

## DECLARATION

No source file, test, configuration, dependency, database or Git object was modified, added to the index, committed or removed in Phase 0. `git status --porcelain` returned the same 17 entries before and after all inspection, and HEAD remains `e3cce92d24a7aa4550ffd175d6da959f349b3816` on branch `main`. The only filesystem change is this report.

**PHASE 0 COMPLETE. AWAITING EXPLICIT AUTHORIZATION TO BEGIN PHASE 1.**
