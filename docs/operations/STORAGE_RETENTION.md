# History, evidence holds and storage

Read this policy before enrolling endpoints. Each deployment has its own accounts, data, retention and available capacity. Nothing here copies data between installations. Hosted history normally becomes eligible after 72 hours. It can be shorter if configured, and identical complete snapshots may be condensed earlier. Preserve material needed for investigations before expiration. Queues, protected alerts, active investigations and the latest verified state can outlive history. A scheduled cutoff is not a guaranteed time of physical erasure.

## Configuration and safe rollout

The release adds migration d63d00000001 after c2d3e4f5a6b7. The backend can migrate on startup. Do not start a new build against a real database until you have authorized the migration, tested restore and reviewed index-build capacity. Use a separate migrated disposable database first. Confirm the exact database, role and revision without printing a connection string. Do not inherit deployment flags from old configuration by accident.

Use the retention section of backend/config/backend.yaml.example or prefix the uppercase setting name with SW_BACKEND_RETENTION__. These are operator environment values for the hosted profile during review.

~~~text
SW_BACKEND_RETENTION__HOSTED=true
SW_BACKEND_RETENTION__ENABLED=false
SW_BACKEND_RETENTION__DRY_RUN=true
SW_BACKEND_RETENTION__AUDIT_DELETION_APPROVED=false
SW_BACKEND_RETENTION__BUDGET_GB=45
SW_BACKEND_RETENTION__RESERVE_GB=25
SW_BACKEND_RETENTION__INTERVAL_SECONDS=900
SW_BACKEND_RETENTION__BATCH_SIZE=500
SW_BACKEND_RETENTION__MAX_BATCHES_PER_RUN=200
SW_BACKEND_RETENTION__TIME_LIMIT_SECONDS=45
SW_BACKEND_NOTIFICATIONS__ALERT_EMAIL_DELIVERY_ENABLED=false
SW_BACKEND_NOTIFICATIONS__DIGEST_ENABLED=false
~~~

From backend in the project environment, run the following against the explicitly approved, already migrated database.

~~~powershell
python -m alembic current
python -m sentinelwatch_backend.main db-retention --dry-run
~~~

Check all table summaries for errors. Dry runs sample up to the smaller of 10,000 keys and the per-table batch budget. A full sample is a lower bound. Review holds, disk measurements, stale snapshots, backup recovery and eligibility totals. With operator approval set enabled true and leave dry_run true for the first scheduled review. Only after separate approval set dry_run false. This also permits snapshot compaction. Disable writes again with dry_run true. An already committed deletion cannot be undone by changing the flag. Keep audit deletion off unless a distinct policy has been approved.

Self-hosted systems default to hosted false, scheduler off, no storage thresholds and no workflow cleanup. Existing explicit settings override defaults. Legacy day windows for process, service, startup, events, alerts and evidence are 30, 90, 365, 365, 365 and 365. A zero day setting disables that category outside hosted mode. Hosted mode caps positive values at three days and enables workflow cleanup. The self-hosted interval_hours fallback is 24. The worker performs bounded catch-up on start and after truncated batches. Only one worker should write to a given SQLite file on a single host. PostgreSQL needs a connection supporting session advisory locks plus capacity for a separate cleanup session. Avoid transaction-mode connection pooling for this job.

## Data classes

| Tables | Rule |
|---|---|
| process_telemetry, service_telemetry | Expire past the UTC collection or server receipt window. Preserve one most recent verified complete collection per endpoint and type. |
| event_log_entries, startup_inventory | Use collection or receipt time, also original event time for event logs. The detection baseline is separate from startup history. |
| alerts, evidence | Expire together after creation and last observation age out and no young evidence remains. Investigating, pinned and unknown statuses are protected. Assignment or reopening as new alone is not a hold. |
| notifications | Age from creation. Read status does not extend the window. |
| notification_outbox | Sent, suppressed or failed only, once updated_at and any sent_at and delivered_at are older than the window. Never expire pending, processing or retry rows through retention. The worker reclaims stale claims and bounds attempts. Deduplication keys expire with the rows. |
| email_challenges, one_time_tokens, enrollment_tokens, organization_invitations, api_keys | Require actual expiration plus 72 hours. Revocation, use, inactivity or rejection alone is insufficient. Entries without expiry remain protected. |
| audit_log | Append-only application API. Automatic deletion requires explicit approval and a positive audit_logs_days value. Proposed hosted window 30 days, legacy 2555. File audit rotation and backups are separate. |
| users, agents, agent_credentials, organizations, organization_memberships, permissions, roles, role_permissions, rules, suppression_rules, notification_policies, notification_preferences, alembic_version | Never selected by the worker. Embedded credentials, MFA and refresh controls remain with their normal security lifecycle. |
| All other tables | No deletion rule. |

Cutoffs are strict, so a row exactly at the cutoff remains. Identical process and service snapshots are compared after detection and only when compaction is enabled. Updated agents send a common completion timestamp, total size and slot. A unique slot index and consistent row count prevent promotion of split or incomplete batches. Older agents without markers retain the approximate 15-second window until verified snapshots exist. Confirm a coordinated backend-first upgrade. Downgrading an agent without planning can leave its last verified view stale. A completely empty scan sends no batch, so it cannot explicitly clear the prior view. Rows older than five minutes are excluded from current listings.

## Pressure and visibility

All byte thresholds use decimal GB. Use the most restrictive condition. For custom budgets the percentage thresholds are 50%, 75%, 90% and 100%. Free-space triggers are the configured reserve plus 10, 5 and 0 GB.

| State | Hosted used / free | Response |
|---|---|---|
| Normal | Below 22.5 GB and free above 35 GB | Regular expiration and ingestion budgets |
| Monitoring | At least 22.5 GB | Faster monitoring and cleanup |
| Active | At least 33.75 GB or free at most 35 GB | Half normal ingestion allowance |
| Critical | At least 40.5 GB or free at most 30 GB | Pause process, service and startup ingestion. Event logs have a reduced allowance. |
| Emergency | At least 45 GB or free at most 25 GB | Pause all telemetry. Investigate and intervene. |

Recovery margins are three percentage points of budget and 2 GB of free space. Missing required measurements trigger at least active protection. Do not interpret null as zero. Routine checks are cached. Each backend process admits up to endpoint_rows_per_minute (12,000) and tenant_rows_per_minute (120,000) in fixed windows. Use one backend worker for these ceilings or coordinate rate limiting upstream. These are row limits, not hard byte quotas. Clients must retain unacknowledged batches and honor retry responses. HTTP 429 and 503 include Retry-After. A long outage can exhaust the bounded encrypted spool and drop older data. Authentication and heartbeat routes stay outside this gate but still require database capacity.

Only on a verified local loopback PostgreSQL deployment, configure local_data_directory to the actual data directory if already accessible. Do not grant elevated permissions for monitoring. Otherwise use provider_metrics_file, a trusted operator-owned JSON file updated atomically by a separate provider or host monitor. It must contain timestamp in Unix seconds no more than 120 seconds old and may include nonnegative integer byte fields free, provider_used, data_directory, wal and temporary. Use the database volume. Never substitute the remote backend host volume. Cluster totals can include other databases. External tablespaces and separate WAL mounts require separate monitoring. SQLite uses its database file and companion WAL. Log-file sizes cover the configured current application and audit files only.

- GET /api/v1/storage/policy exposes policy to authenticated users.
- PUT /api/v1/storage/holds/{alert_id}?pinned=true requires selected-organization owner or admin. Use pinned=false to release with an audit entry. Default pin_limit is 500 per organization. An active investigation remains protected independently.
- GET /api/v1/storage/status additionally requires an explicitly allowlisted storage operator user ID in operator_ids. This global operational view includes aggregate sizes and recent endpoint and tenant row counts. Never grant it to ordinary tenant administrators. Last-run statistics are process-local.

Allow room for indexes, WAL, maintenance, temporary files, logs, backups and other applications. PostgreSQL DELETE generally leaves space available for reuse. Track autovacuum progress, dead tuples, long transactions and WAL retention. Avoid blocking table rewrites or index rebuilds during a space emergency. Preserve protected records. Add capacity or move data only under an approved recovery plan. A dedicated monitored volume can isolate the cluster, but the application cannot guarantee a hard physical quota.

