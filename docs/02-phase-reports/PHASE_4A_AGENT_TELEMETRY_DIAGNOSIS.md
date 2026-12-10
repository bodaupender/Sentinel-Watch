# SentinelWatch Phase 4A — Agent Enrollment and Telemetry Diagnosis

**Date:** 2026-12-04  
**Scope:** Read-only diagnosis. No source code, database, identity, service, or pre-existing Git state was changed. This report itself is a new untracked file. The index, merge, branch, remotes, and stashes were not changed. The report is based on static source inspection and a read-only query of the repository-local SQLite database. Runtime process inspection was unavailable in this session.

## Executive finding

**CONFIRMED:** The repository-local database contains one registered, online agent; the local agent identity file’s populated agent identifier matches that agent; and process, service, and startup telemetry rows are stored and linked to it. The agent belongs to an organization with **zero organization memberships**. The admin888 account has one organization membership, and it is **not** the agent’s organization.

The endpoint inventory API scopes results to the organization selected from the signed-in user’s memberships. The frontend sends the selected organization in X-Organization-ID. Therefore, an empty endpoint inventory for admin888 is consistent with tenant isolation: the agent belongs to a tenant the account cannot access. Telemetry acknowledgements are not the problem, and telemetry is not missing from this database.

**CONFIRMED, separate instrumentation issue:** health metrics are collected with the default empty agent_id, because the health loop calls HealthMonitor.collect() without passing the known agent identifier. This explains empty IDs in health metric logs; it does not explain the empty dashboard inventory.

## Repository and safety state at inspection

- Git root: C:/Users/lenovo/Downloads/CYBER SECURITY PROJECTS/Project by Unified Mentor 3/SentinelWatch
- Branch: integrate-main-into-phase8
- HEAD: 434347728a27a91cb4eae8114f1fda7ba05c6358
- MERGE_HEAD: cc4b222aab3c4bcbe6927233d413ea2fd85b9e7b
- Git status snapshot: 38 staged paths, 85 unstaged paths, 82 untracked paths, 5 stashes, 0 unresolved index conflicts.
- No Git operation was performed. All five stashes and the active merge remain untouched.

## Runtime process mapping

**NOT VERIFIED in this session.**

- No listener was visible on local ports 8001 or 3000 when checked.
- PIDs 27456 and 30508 were not present in the process list available to this session.
- Windows CIM process inspection was denied by the environment, so executable paths, working directories, process environments, and application factories could not be mapped.
- Consequently, this session cannot prove which backend process received the user-reported batches or prove that the repository-local database queried below is the database used by a currently listening backend.
- The user-provided process IDs and telemetry acknowledgements are treated as supplied evidence, not independently reproduced here.

## Agent identity and enrollment

**CONFIRMED for the repository-local identity/database pair:**

- agent/data/agent_identity.json exists.
- Its agent ID is populated and matches the single non-deleted agent row in the queried database. The identifier itself is intentionally not reproduced.
- The identity has registration metadata (registration count 3 and a last-registration value).
- The enrollment-token hash is present; the plaintext enrollment token is absent.
- Protected agent-token, refresh-token, and private-key fields are present. Their values were not read or printed.
- The database has one agent credential row associated with the registered agent.
- The enrollment-token table currently has zero rows, consistent with a one-time token having been consumed, though this does not establish which organization issued it.

**NOT VERIFIED:** whether the running Windows agent process uses this exact identity file. Its working directory and data directory depend on runtime configuration and could not be inspected.

## Read-only database findings

The database was opened in SQLite read-only mode with query_only enabled. No records were modified.

Database inspected: backend/data/sentinelwatch.db (repository-local file; not proven to be the live server's database).

- Users: 2
- Organizations: 3
- Organization memberships: 2
- Active agent rows: 1; status online
- Agent credential rows: 1
- Enrollment-token rows: 0
- Process telemetry: 41,077 rows; all 41,077 join to the active agent
- Service telemetry: 24,860 rows; all 24,860 join to the active agent
- Startup inventory: 601 rows; all 601 join to the active agent
- Stored heartbeat timestamp: 2026-12-04 04:47:28.805346 (database value)
- Latest process telemetry timestamp: 2026-12-04 04:47:15.770601
- Latest service telemetry timestamp: 2026-12-04 04:47:28.615885
- admin888: one organization membership
- Agent organization: zero organization memberships
- Agent organization matches admin888 membership: no

No email addresses, tokens, credential values, agent IDs, or organization IDs are included in this report.

## API and frontend trace

**CONFIRMED from source:**

1. Agent enrollment resolves the organization associated with the enrollment token and assigns that organization to the agent row in backend/src/sentinelwatch_backend/api/v1/agent_communication.py.
2. The endpoint inventory route is GET /api/v1/agents in backend/src/sentinelwatch_backend/api/v1/agents.py.
3. list_agents filters by Agent.organization_id == organization.id and excludes soft-deleted agents.
4. get_current_organization in backend/src/sentinelwatch_backend/api/deps.py resolves the organization from the authenticated user’s memberships and validates any selected X-Organization-ID.
5. The frontend endpoint page requests /api/v1/agents; the API client attaches X-Organization-ID from the selected organization in the authenticated session store.
6. Thus, the agent is correctly hidden from a user whose selected/authorized organization differs from the agent’s organization. This is expected tenant isolation behavior, not a frontend pagination defect.

The repository’s Vite development proxy defaults to http://127.0.0.1:8001, while the API client uses a relative base URL unless VITE_API_URL is set. Actual runtime environment overrides and the live frontend-to-backend connection were not verified.

## Health metrics and collector warning

### Empty health metric agent ID

**CONFIRMED code-path issue:**

- HealthMetrics.agent_id defaults to an empty string in agent/src/sentinelwatch_agent/health.py.
- HealthMonitor.collect(agent_id: str = "") accepts an agent ID.
- Agent._health_collection_loop calls self.health_monitor.collect() without supplying it, then logs the resulting metrics.
- This can produce empty agent_id in health metric logs even though agent initialization restores the ID from identity and telemetry is stored against the registered agent.

This should be fixed in a separately approved remediation by passing the restored self.config.agent.id into health collection and adding a regression test. No fix was made in this diagnostic phase.

### WaaSMedicSvc metadata lookup

**LIKELY recoverable per-service failure:** service collection wraps each service lookup independently, records an error as recoverable, and continues iterating. _collect_service_info catches lookup failures and returns no record for that service. The warning can therefore omit a single service snapshot without stopping all process/service collection. The exact warning and Windows service API failure could not be reproduced in this session.

## Root cause and ranked hypotheses

1. **CONFIRMED — tenant association mismatch:** the agent is stored under an organization with no memberships, while admin888 is a member of a different organization. The dashboard API filters by selected organization, so it cannot return this agent.
2. **LIKELY — enrollment was performed using a token associated with the wrong organization, or the agent organization's memberships were later removed.** Agent registration uses the enrollment token’s organization. The consumed token is no longer present, so its original organization cannot be verified from the current database.
3. **NOT VERIFIED — runtime process/database mismatch:** two backend PIDs were reported by the user, but neither was visible here. The database inspected may or may not be the instance serving port 8001.
4. **CONFIRMED separate issue — health metric instrumentation omits agent_id when collecting/logging health metrics.** This does not cause the dashboard inventory problem.

## Minimal remediation plan — not performed

1. Do not modify database rows manually, delete identity files, reinstall the agent, or create duplicate users, organizations, or endpoints.
2. Use the supported organization-administration workflow to establish which organization should own this endpoint. Either restore an authorized membership for the appropriate administrator in the agent’s existing organization, or use a supported endpoint transfer/re-enrollment workflow for the intended organization. Confirm authorization before changing tenancy.
3. After an approved correction, verify that the signed-in account’s selected organization equals the endpoint organization, then recheck GET /api/v1/agents, endpoint inventory, heartbeat, and telemetry views.
4. In a separately approved code change, pass the restored agent ID to health collection and add tests for identity restoration, health metric IDs, tenant-scoped endpoint lists, and enrollment organization assignment.

## Regression tests recommended

- Agent registration persists the organization associated with the enrollment token.
- An organization member sees only agents from that organization.
- A user with no membership in the agent organization receives no endpoint from the scoped list.
- Restored identity supplies the agent ID to health metrics even when the initial config ID is empty.
- Telemetry rows are linked to the registered agent and remain tenant-scoped in API results.
- Frontend organization selection sends the authorized organization header and renders the API response/error state correctly.

These tests were not run as part of this read-only diagnosis.

## Remaining limitations

- Live backend/frontend process ownership, runtime environment, and running database URL could not be verified because no relevant listeners/processes were visible and CIM access was blocked.
- Enrollment-token provenance is unavailable because the token table is empty.
- The service lookup warning was not reproduced.
- No code, configuration, identity, database, Windows service, Git index, merge, branch, stash, or remote changes were made as part of the diagnosis. This report is the only requested deliverable and is untracked.

