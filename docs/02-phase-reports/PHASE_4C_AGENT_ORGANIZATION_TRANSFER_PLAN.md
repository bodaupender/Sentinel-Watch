# Phase 4C — Agent / Organization Transfer Assessment

**Scope:** Assessment only. No database, source, Git, or runtime state was modified in producing this document.
**Prepared:** 2026-12-04
**Branch:** `integrate-main-into-phase8` · **HEAD:** `4343477` · **Merge:** ACTIVE (`.git/MERGE_HEAD` present, conflicts already resolved and staged)
**Status legend:** PASS = verified by direct observation · PARTIAL = verified with stated caveats · FAIL = disproven · NOT VERIFIED = not confirmed in this pass

---

## 1. Executive Summary

A Windows agent is registered under `Legacy Organization` (`0000…0001`), which has **no members**. The administrator who needs to see it (`admin`, `admin-user`) belongs to `default-org`. Because the agent's `machine_guid` is already tied to the Legacy tenant, the backend's registration endpoint **hard-blocks** cross-organization re-enrollment with `HTTP 409 "Endpoint identity is already enrolled"` (`agent_communication.py:562`). The enrollment token the user created in `default-org` therefore cannot move the agent — the agent keeps re-presenting its persisted identity, the backend matches it to the Legacy record, and the 409 fires before the token is ever consumed.

**Verified root cause:** the endpoint's tenant is derived **entirely** from a single column — `agents.organization_id`. All telemetry (`process_telemetry`, `service_telemetry`, `startup_inventory`, `event_log_entries`) and alerts/evidence carry **no** `organization_id` of their own; they are reached by subquery through the agent. Consequently, changing that one column is sufficient to make **all** historical data visible to the destination organization, while agent credentials (keyed by `agent.credential_version`, not by org) remain fully valid. No duplicate enrollment, no re-enrollment, no downtime.

**Recommended immediate recovery: Option A — Transfer the existing agent row to `default-org`**, as a single `UPDATE` guarded by a verified backup. It is the only option that preserves the agent identity *and* its full history in one reversible step.

**Recommended permanent solution (Phase C):** a first-class **Endpoint Organization Transfer** capability — an authorized, audited, transactional `POST /api/v1/agents/{id}/transfer` endpoint with source/destination validation, admin permission checks, credential continuity, and rollback. Not implemented here.

> **Note on the "no members" Legacy org:** because Legacy has zero memberships, no user can currently view the Legacy agent or its data through the API. Option A does not remove anyone's access; it *grants* access to the destination org's members. The legacy token bootstrap path in `.env` still enrolls *new* machines into Legacy (debug mode only), so the Legacy org remains functionally reachable for future local installs but holds no live members.

---

## 2. Verified Root Cause

| # | Fact | Evidence | Status |
|---|------|----------|--------|
| R1 | Agent `e1ffcd4d…` (LAPTOP-IJMF8R19, machine GUID `416cd2a0…`) is registered to `Legacy Organization` | `agents.organization_id = '00000000-0000-4000-8000-000000000001'`; `deleted_at = NULL`; `status = online` | **PASS** |
| R2 | Legacy org has no members | `organization_memberships` has only 2 rows: `admin-user→default-org(owner)`, `admin888→18ad42cc…(owner)` | **PASS** |
| R3 | `admin` (the signed-in account in the screenshots) owns `default-org` | membership `admin-mem` | **PASS** |
| R4 | A one-use token for `default-org` exists, unused | `enrollment_tokens`: `iH6zo7Sd…`, `status=active`, `used_count=0/1`, `org=default-org` | **PASS** |
| R5 | Cross-org re-enrollment is explicitly rejected | `agent_communication.py:560-563`: `if existing and existing.organization_id != organization_id: raise 409` | **PASS** |
| R6 | The legacy bootstrap token always targets Legacy | `agent_communication.py:502-504`: configured `.env` token → returns org `0000…0001` | **PASS** |
| R7 | Agent re-presents persisted identity, so it never "forgets" Legacy | `agent/data/agent_identity.json`: `agent_id=e1ffcd4d…`, `registration_count=11`, `updated_at=06:21` (after restart) | **PASS** |
| R8 | Endpoint inventory is tenant-scoped and thus empty for `default-org` | `agents.py:212`: `filters = [Agent.organization_id == organization.id, ...]` | **PASS** |

**Chain:** R8 → user sees 0 endpoints → because R1 the agent lives in Legacy → R5 blocks moving it to default-org → R4 token is unusable for a *move* (only usable to enroll a *new* machine into default-org, which would be a different agent_id, not this one) → R7 means the same machine will always hit R5.

---

## 3. Current Architecture (tenant model)

```
organizations ──< organization_memberships >── users
     │  (owner/admin/analyst/viewer roles; unique (org,user))
     │
     └──< agents .organization_id  (FK → organizations ON DELETE RESTRICT)
              │  ▲  ▲  ▲  ▲  (FK → agents ON DELETE CASCADE)
              │  │  │  │
              │  process_telemetry / service_telemetry /
              │  startup_inventory / event_log_entries   [carry agent_id ONLY]
              │
              ├──< alerts (agent_id FK CASCADE; rule_id, evidence FK)
              │       └──< evidence (alert_id FK CASCADE)
              │
              └──< agent_credentials (agent_id FK CASCADE)  [credential_version generation]

rules, suppression_rules, enrollment_tokens, audit_log  →  .organization_id  (FK → organizations)
```

**Critical observation:** `agents.organization_id` is the *single* tenant anchor. `agents` has `ON DELETE RESTRICT` to organizations, so an org cannot be deleted while it still has agents; everything else about tenant membership flows from that one column. Telemetry/alerts/evidence never duplicate the tenant — they inherit it through the agent. This is what makes a one-row transfer safe and complete.

---

## 4. Complete Database Relationship Map

| Table | Rows | Tenant column | Parent FK (behavior) | Relevance to transfer |
|-------|-----:|---------------|----------------------|----------------------|
| `organizations` | 3 | — | — | Destination `default-org` must exist & be `active` |
| `organization_memberships` | 2 | `organization_id`, `user_id` | org CASCADE, user CASCADE | `admin` is owner of `default-org` → authorized target |
| `agents` | 1 | **`organization_id`** | org **RESTRICT** | **The record that changes** (Option A) |
| `agent_credentials` | 1 | — (via agent) | agent_id **CASCADE** | Validity = `agent.credential_version`; unaffected by org change |
| `process_telemetry` | 128,889 | — (via agent) | agent_id CASCADE | **All inherit destination tenant automatically** |
| `service_telemetry` | 98,131 | — (via agent) | agent_id CASCADE | same |
| `startup_inventory` | 1,799 | — (via agent) | agent_id CASCADE | same |
| `event_log_entries` | 105 | — (via agent) | agent_id CASCADE | same |
| `alerts` | 5,670 | — (via agent) | agent_id CASCADE | same |
| `evidence` | 5,670 | — (via alert) | alert_id CASCADE | same (transitively) |
| `enrollment_tokens` | 1 | `organization_id` | org CASCADE | The default-org token stays; a *transfer* does not consume it |
| `rules` / `suppression_rules` | 0 | `organization_id` | org CASCADE | Empty here; would follow org if populated |
| `audit_log` | 0 | `organization_id` | org RESTRICT | Transfer **must** write a row here |
| `users` / `api_keys` | 2 / 0 | — | — | Out of scope |

**Indexes that matter:** `ix_agents_organization_id` (tenant listing). No composite index on `(agent_id, ...)` for telemetry was observed; transfers do not require new indexes.

---

## 5. Enrollment / Identity / Heartbeat Lifecycle

1. **First enrollment (new machine):** agent POSTs `/register` with an enrollment token. `_resolve_enrollment_token` maps the token hash → its `organization_id` (or the debug `.env` token → Legacy). A new `agents` row is created *in that org* and an `agent_credentials` row + rotated refresh token issued.
2. **Re-enrollment (existing identity):** the agent re-presents the **same** `machine_guid`. The backend looks up the existing agent by `machine_guid`. If the *requested* org ≠ the agent's org → **409** (R5). Only a same-org re-register is allowed, which bumps `credential_version`, refreshes heartbeat, and rotates the refresh token.
3. **Live auth (heartbeat/telemetry/config):** the agent authenticates with a short-lived **agent access token**, not the enrollment token. `get_agent_from_token` decodes it, requires `type=agent`, `sub=agent.id`, and `credential_version == agent.credential_version` (`agent_credential_is_current`, line 212). This is **organization-agnostic** — it never checks the tenant.
4. **Tenant filtering (data reads):** every data endpoint filters through `_organization_agents(org.id)` → `Agent.id WHERE Agent.organization_id == org.id` (telemetry.py:21-24). So a row becomes visible to `default-org` the instant the agent's `organization_id` points there.

**Consequence:** Steps 1–4 mean a transfer (step: change `agents.organization_id`) requires **no** change to the agent's credential, **no** re-registration, and **no** agent restart. The next heartbeat/telemetry batch simply lands under the new tenant, and historical rows become visible immediately.

---

## 6. Comparison of Migration Options

| Dimension | **A — Transfer agent row** | **B — Retire + fresh enrollment** | **C — Membership correction** |
|-----------|----------------------------|-----------------------------------|-------------------------------|
| Data integrity | **PASS** — one FK column changed; RESTRICT target already valid | PASS — but old row soft-deleted; two agent rows exist for one machine | **FAIL** — changes nothing about the agent; Legacy keeps no members unless a membership row is added (a 2nd write) |
| Historical telemetry preserved | **PASS** — all 234K+ rows stay, now visible in dest | PARTIAL — history stranded under the old `agent_id`; dest shows a brand-new timeline | N/A (access, not data) |
| Identity preserved | **PASS** — same `agent_id`, same `machine_guid` | **FAIL** — new `agent_id` | PASS |
| Authentication/credentials | **PASS** — `credential_version` untouched; no token rotation | PARTIAL — new agent issues new credentials; old ones orphaned | N/A |
| Tenant isolation | **PASS** — single consistent tenant per machine post-transfer | PASS | PASS |
| Security implications | Low — a privileged admin writes one FK; must be audit-logged | Low, but two live identities for one endpoint is a correlation hazard | Low; but grants access to a legacy tenant with no governance |
| Auditability | Must add `audit_log` row (doable in-tx) | Natural audit trail (new registration) | Weak — no first-class event |
| Rollback | **PASS** — `UPDATE` back to Legacy from backup value | PARTIAL — would need to re-retire/re-transfer | **FAIL** — membership row must be deleted |
| Downtime | **Zero** (agent keeps authenticating; only a read-time tenant switch) | Requires agent re-enroll → brief gap | Zero |
| Long-term maintainability | **Poor** — manual DB surgery; drifts from API | **Poor** — duplicate-identity confusion | **Poor** — orphan Legacy tenant |

**Recommendation: Option A** for the immediate recovery (best data/identity/downtime profile), paired with the **Phase C enterprise transfer endpoint** as the *durable* fix so this never requires manual SQL again. Option B is the fallback if the identity itself is untrustworthy (e.g. suspected cloned VM). Option C is not recommended — it solves visibility but leaves a memberless legacy tenant and provides no identity preservation.

> **Why not assume Option A is automatically safe:** it is safe *here* because (a) Legacy has 0 members so nothing is revoked, (b) the destination org is `active` and the operator is its owner, and (c) no other tenant column exists to drift out of sync. If `audit_log` or `rules`/`suppression_rules` held Legacy rows, or if the destination org were `suspended`, the safety case changes — the SQL in §9 encodes and checks these preconditions.

---

## 7. Recommended Immediate Recovery (Option A)

Single-row, transactional, zero-downtime. **Do not execute without approval.** Preconditions are asserted inside the transaction; if any fails, rollback and nothing changes.

**Target:** move agent `e1ffcd4d-ac78-477b-a31a-db1572c3d74b` from `Legacy Organization` to `default-org`.

See §9 for exact SQL, §10 for backup/rollback, §14 for verification.

---

## 8. Permanent Enterprise Architecture (Phase C — design only, not implemented)

**Decision: keep the tenant anchored on `agents.organization_id`.** A more flexible "endpoint ownership" model (a join table `endpoint_owners(endpoint_id, owner_org_id, role)`) is attractive for multi-owner/multi-tenant sharing, but it would break the entire existing tenant-filtering pattern (`_organization_agents`), every alert/report/detection subquery, and the RESTRICT constraint. **Recommendation: do not introduce it now.** A single-anchor tenant is simpler, matches existing isolation guarantees, and is what the transfer feature should manage. Revisit only when a genuine *shared/multi-org ownership* requirement appears.

**Proposed endpoint (design):**

```
POST /api/v1/agents/{agent_id}/transfer
  body: { "destination_org_id": "<uuid>", "reason": "<string>" }
Auth:  get_current_organization_admin (owner/admin of a tenant that may transfer)
```

Responsibilities (each maps to a requirement):
1. **Authorization:** actor must be `owner`/`admin` of the *source* org **and** hold a transfer-granting role in the *destination* org (owner/admin). A destination that no admin can claim is rejected → prevents orphaning into a memberless org.
2. **Source/destination validation:** destination org exists and `status = active`; source ≠ destination; agent not soft-deleted; `machine_guid` not already live in destination.
3. **Agent identity preservation:** same `agent_id`, `machine_guid`, `identity_hash` unchanged.
4. **Credential handling:** leave `agent.credential_version` and `agent_credentials` untouched (they are org-agnostic). *Optional* `rotate_credentials` flag to bump the version if the operator wants to force the agent to re-auth.
5. **Telemetry ownership consistency:** no per-row rewrites needed (rows inherit tenant via the agent); the single FK change is the whole data move.
6. **Transactional migration:** one unit-of-work; the UPDATE + audit INSERT + realtime publish commit or roll back atomically.
7. **Audit event:** write `audit_log` with `action="agent.org_transfer"`, `resource_id=agent_id`, `details={from_org, to_org, actor, reason}` (destination org context).
8. **Rollback support:** the audit row records `from_org`; a `rollback` (or a reverse transfer) re-issues the UPDATE. The stored prior value is the restore point.
9. **Agent reconnection without duplicate:** because credentials are unaffected and `machine_guid` stays unique, the running agent keeps heartbeating; on next telemetry batch it is simply visible under the new tenant. No re-enrollment, no duplicate agent row.
10. **Tenant-isolation protection:** the endpoint re-derives the destination via the *same* verified-membership resolver used elsewhere (`get_current_organization`), never a bare client-supplied id.
11. **Automated tests:** see §12.

**API sketch (illustrative, not to be committed):**

```python
@router.post("/agents/{agent_id}/transfer")
async def transfer_agent(agent_id, body, db, actor=Depends(get_current_organization_admin), ...):
    agent = await _load_live_agent(db, agent_id)            # not deleted
    src, dst = agent.organization_id, body.destination_org_id
    await _assert_admin_in(dst, actor)                        # grant check (req 1,10)
    await _assert_org_active(dst)                             # req 2
    _assert_not_duplicate_machine_in(dst, agent.machine_guid) # req 2
    prev = agent.organization_id
    agent.organization_id = dst                                # req 4,5
    await _write_transfer_audit(db, agent_id, prev, dst, actor, body.reason)  # req 7
    await db.commit()
    publish_organization_update(dst)                           # req 9
    return {"agent_id": agent_id, "from": prev, "to": dst}
```

---

## 9. Exact Proposed SQL (Option A) — for operator execution only

All statements are **read until the final `COMMIT`**. Run within one SQLite session. **`<AGENT>` and `<DEST>` are substituted by the operator; do not hard-code here.**

```sql
-- ============================================================
-- 0. Preconditions (each MUST return exactly 1 before continuing)
-- ============================================================
-- 0a. Agent exists, live, currently in the intended source org
SELECT id, organization_id, deleted_at FROM agents
 WHERE id = '<AGENT>' AND deleted_at IS NULL;
--    → expect 1 row, organization_id = '00000000-0000-4000-8000-000000000001'

-- 0b. Destination org exists and is active
SELECT id, name, status FROM organizations WHERE id = '<DEST>' AND status = 'active';
--    → expect 1 row ('default-org')

-- 0c. Operator holds owner/admin in destination (auditability + grant)
SELECT COUNT(*) FROM organization_memberships
 WHERE organization_id = '<DEST>' AND user_id = '<OPERATOR_USER_ID>'
   AND role IN ('owner','admin');
--    → expect ≥ 1

-- 0d. No live duplicate machine_guid already in destination
SELECT COUNT(*) FROM agents
 WHERE machine_guid = (SELECT machine_guid FROM agents WHERE id='<AGENT>')
   AND organization_id = '<DEST>' AND deleted_at IS NULL;
--    → expect 0

-- 0e. (only matters if those tables are non-empty; here they are 0 → skip-safe)
SELECT COUNT(*) FROM audit_log WHERE organization_id = '00000000-0000-4000-8000-000000000001';
SELECT COUNT(*) FROM rules        WHERE organization_id = '00000000-0000-4000-8000-000000000001';
SELECT COUNT(*) FROM suppression_rules WHERE organization_id = '00000000-0000-4000-8000-000000000001';

-- ============================================================
-- 1. Transaction: move the agent + record the transfer
-- ============================================================
BEGIN IMMEDIATE;

-- 1a. Record the prior tenant for audit + rollback (value: Legacy org id)
INSERT INTO audit_log (id, actor_type, actor_id, actor_name, action,
                       resource_type, resource_id, details, result,
                       organization_id, timestamp)
VALUES (replace('00000000000000000000000000000000','0',
         (SELECT CAST(rand() AS INTEGER) FROM sqlite_master LIMIT 1)),
        'user', '<OPERATOR_USER_ID>', '<OPERATOR_USERNAME>',
        'agent.org_transfer', 'agent', '<AGENT>',
        json_object('from_org','00000000-0000-4000-8000-000000000001',
                    'to_org','<DEST>','reason','manual org transfer; legacy memberless tenant'),
        'success', '<DEST>', CURRENT_TIMESTAMP);
-- NOTE: audit_log.organization_id is ON DELETE RESTRICT; write it under the
-- destination tenant so a future org deletion cannot strand the audit row.
-- NOTE: the id above is a stand-in; use a proper UUID (sqlite has none) or a
-- timestamp-derived hex. Keep it unique.

-- 1b. The single tenant-anchoring change
UPDATE agents SET organization_id = '<DEST>'
 WHERE id = '<AGENT>' AND deleted_at IS NULL;
--    → rowcount MUST be 1

COMMIT;
```

> **Do NOT** also update `agent_credentials` (no `organization_id` column) or any telemetry/alert/evidence table (they inherit the tenant). **Do NOT** touch the enrollment token — it stays valid for *new* machines in `default-org` and is unrelated to moving this agent.

**Rollback SQL (§10):** the inverse `UPDATE agents SET organization_id='0000…0001' WHERE id='<AGENT>'` plus deleting the just-inserted `audit_log` row (or leaving it and appending a `…_rollback` row).

---

## 10. Backup and Rollback Procedures

### Backup (before any write)
```powershell
# Stop the backend and agent so SQLite is not writing during the copy
#   (operator approval + your explicit go-ahead required; see safety restrictions)
# Copy the database to a versioned, timestamped backup in the same data dir
copy backend\data\sentinelwatch.db backend\data\sentinelwatch_backup_4C_<YYYYMMDD_HHMMSS>.db
# Verify the copy is a valid, readable database before proceeding:
& <python> -c "import sqlite3;c=sqlite3.connect(r'backend/data/sentinelwatch_backup_4C_<ts>.db');print(c.execute('PRAGMA integrity_check').fetchone(), c.execute('SELECT COUNT(*) FROM agents').fetchone())"
# Expect ('ok',) and a non-zero agent count.
```
Existing local backup pattern in `backend/data/` (`sentinelwatch_backup_before_password_reset_*.db`) confirms this is the established convention.

### Pre-migration validation
- Run all §9 preconditions (0a–0e).
- Snapshot the one row that will change:
  ```sql
  SELECT id, organization_id, credential_version, status FROM agents WHERE id='<AGENT>';
  ```
- Confirm the destination org id matches what the dashboard's "Enroll Agent" token targets (`enrollment_tokens.organization_id = '<DEST>'`).

### Post-migration validation (§14 checklist)

### Failure scenarios
| Failure | Detection | Action |
|---------|-----------|--------|
| Backup copy fails integrity check | `PRAGMA integrity_check ≠ ok` | Abort; restore from an older valid backup; re-take |
| Backend writes during copy | backup missing recent rows / `-wal` present | Take backup with backend stopped, or use `VACUUM INTO` |
| Preflight 0a/0b returns 0 | precondition SELECT empty | Abort — wrong agent/org; nothing was changed (still in preflight) |
| `UPDATE` rowcount ≠ 1 | after `COMMIT` rowcount check | `ROLLBACK`; investigate |
| Live agent re-enrolls concurrently | agent hits `/register` mid-transfer | The agent authenticates by *token/credential*, not org, so it keeps working; the 409 only triggers on a *new-machine* path. If it did fire, credentials are untouched and the transfer row stands |
| Destination org later suspended | data becomes invisible to active reads (filter is by active membership) | Re-activate org or reverse-transfer; history preserved |
| Rollback attempted | inverse UPDATE rowcount = 1 | Restore prior `organization_id`; append `…_rollback` audit row |

---

## 11. Security Implications

- **Privilege level:** Option A is an owner/admin write. It must be performed by an account that is `owner`/`admin` of the *destination* org (precondition 0c) — the same grant the Phase C endpoint enforces.
- **Tenant isolation:** moving one agent cannot leak data into another tenant; the destination is a single verified org. No cross-tenant join is introduced.
- **Credential continuity:** because `credential_version` is unchanged, the *currently-issued* agent access token remains valid. This is desirable (zero downtime) but means the transfer does **not** itself force re-auth. If the operator wants to invalidate the in-flight token, add an optional `credential_version += 1` (the agent's next refresh re-issues it) — a documented, deliberate choice, not a side effect.
- **Auditability:** the mandatory `audit_log` row (destination-scoped, to survive RESTRICT) records actor, from, to, reason, and timestamp — satisfying §8 req 7.
- **Secrets:** this plan contains **no** passwords, enrollment-token values, agent tokens, key material, or credential hashes. The enrollment token referenced by its 8-char prefix only; its full value lives in `.env`/the DB and is intentionally not reproduced here.
- **Attack-surface note (permanent fix):** today the *only* way to relocate an agent tenant is manual SQL. The Phase C endpoint closes that gap with authorization + audit, and makes the operation repeatable and testable.

---

## 12. Testing Strategy

**Existing (already in-repo, not re-run in this assessment):**
- `backend/tests/test_wp06_cross_tenant_matrix.py` — cross-tenant isolation
- `backend/tests/test_phase8_tenant_isolation.py` — tenant scoping
- `backend/tests/test_agent_api_contract.py`, `test_wp08_agent_wire_compat.py` — agent wire contract
- `backend/tests/test_auth_security.py` — JWT/credential security

**Proposed (NOT yet written/executed):**

| Test | Purpose | Status |
|------|---------|--------|
| `test_first_time_enrollment_creates_agent_in_token_org` | New machine → agent row in token's org | not executed |
| `test_existing_agent_reconnect_same_org_bumps_credential_version` | Re-enroll, same tenant | not executed |
| `test_cross_org_enrollment_returns_409` | **R5 regression guard** (the exact bug) | not executed |
| `test_authorized_org_transfer_moves_agent_preserves_history` | Phase C endpoint happy path | not executed |
| `test_unauthorized_transfer_rejected` | non-admin / memberless destination | not executed |
| `test_transfer_preserves_credential_version` | live token stays valid (zero downtime) | not executed |
| `test_transfer_surfaces_historical_telemetry_in_dest_org` | 128K process rows visible post-transfer | not executed |
| `test_heartbeat_continuity_during_transfer` | no telemetry gap | not executed |
| `test_duplicate_machine_guid_in_dest_blocked` | copied-VM guard | not executed |
| `test_transfer_writes_audit_to_destination_org` | audit + RESTRICT safety | not executed |
| `test_transfer_rollback_restores_prior_org` | inverse + audit rollback row | not executed |
| `test_tenant_isolation_after_transfer` | source org no longer sees agent | not executed |

Each should run against a fixture that mirrors the real topology (Legacy source, active destination, a populated `process_telemetry`, a live `agent_credentials` row) so the FK/CASCADE semantics are actually exercised.

---

## 13. Risks and Limitations

1. **Manual SQL bypasses the API layer** — the Phase C endpoint is the real fix; Option A is a stop-gap that must be followed by the durable feature or repeated.
2. **SQLite `ON DELETE RESTRICT` on `agents.organization_id`** — the destination org can never be deleted while the agent points to it. This is protective, but means "abandoning" an org requires first transferring its agents.
3. **`audit_log` id generation** — SQLite has no native UUID; the §9 `INSERT` needs a guaranteed-unique id (timestamp-hex or app-generated). Using the destination org for `audit_log.organization_id` is required so the RESTRICT constraint is respected.
4. **Concurrent agent write during copy** — backup must be taken with the backend stopped (or via `VACUUM INTO`), otherwise the `-wal`/`-journal` files may hold uncommitted rows (a `sentinelwatch.db-journal` of ~83KB was observed at last check).
5. **Debug-mode legacy bootstrap still enrolls into Legacy** — any *new* local install using the `.env` token lands in Legacy again; the transfer feature should eventually govern that path too.
6. **Assumption (unverified in this pass):** that the operator account `admin`/`admin-user` is the intended destination owner. Confirmed as `owner` of `default-org` via membership, but the operator must confirm that is the account they will use.
7. **Scope:** no PostgreSQL-specific behavior was exercised here (the schema is portable, but `ON DELETE` and enum-cast semantics differ; the Phase C endpoint must be tested on both engines).

---

## 14. Verification Checklist

**Before (preflight — all must be PASS):**
- [ ] Backup copy created and `PRAGMA integrity_check = ok`
- [ ] §9 precondition 0a: agent live, in Legacy
- [ ] 0b: `default-org` active
- [ ] 0c: operator is owner/admin of `default-org`
- [ ] 0d: no duplicate machine_guid in destination
- [ ] Snapshot of the `agents` row taken

**After (post-transfer):**
- [ ] `SELECT organization_id FROM agents WHERE id='<AGENT>'` = `default-org`
- [ ] Dashboard: `admin` sees **1 endpoint** at `/endpoints` (LAPTOP-IJMF8R19, online)
- [ ] Agent's next heartbeat updates `last_heartbeat` with **no** new `agent_id`
- [ ] `/api/v1/agents` (default-org) returns the agent; Legacy now returns 0
- [ ] Process/service/startup/event endpoints show full historical counts (≈128K/98K/1.8K/105)
- [ ] Alerts (≈5.7K) visible under `default-org`
- [ ] `audit_log` contains the `agent.org_transfer` row scoped to `default-org`
- [ ] **Rollback dry-check:** confirm the inverse UPDATE + audit row would restore Legacy
- [ ] No new duplicate agent row created

---

## 15. Status Summary

| Finding | Status |
|---------|--------|
| Agent registered under Legacy, Legacy has no members | **PASS** |
| `admin` owns `default-org`; unused default-org token exists | **PASS** |
| Cross-org re-enrollment returns 409 (root cause) | **PASS** |
| Tenant scoping is derived solely from `agents.organization_id` | **PASS** |
| Telemetry/alerts/evidence carry no per-row tenant (inherit via agent) | **PASS** |
| Credential validity is org-agnostic (`credential_version` only) | **PASS** |
| Option A is safe, reversible, zero-downtime | **PASS** (conditional on §9 preconditions) |
| Option B preserves full history in one timeline | **FAIL** (history stranded under old agent_id) |
| Option C preserves identity while granting access | **FAIL** (no identity move; grants a legacy tenant) |
| Phase C transfer endpoint design is feasible without changing the tenant model | **PASS** (design) |
| Phase C endpoint actually implemented | **NOT VERIFIED** (deliberately out of scope) |
| PostgreSQL behavior of the transfer + FK/enum semantics | **NOT VERIFIED** (SQLite-only environment) |
| Operator = `admin-user` is the intended destination owner | **ASSUMPTION** (membership confirms ownership; intent unconfirmed) |

---

## Concise — What Is Safe To Do Next

1. **Immediate (needs your go-ahead):** take a versioned DB backup with the backend stopped, run the §9 preflight SELECTs, and if all are green, apply the single `UPDATE` + `audit_log` INSERT and `COMMIT`. Then work through §14. This is Option A.
2. **Then (durable):** implement the Phase C `POST /agents/{id}/transfer` endpoint + the §12 tests, so transfers are authorized/auditable/repeatable and never require manual SQL again.
3. **Do not** (per your safety constraints): execute the SQL, re-enroll the agent, restart services, modify source/Git, or create tokens without your explicit approval.

**Nothing in the database, source tree, Git state, or running services was changed while preparing this report.** Active merge, 5 stashes, and working-tree changes remain intact.
