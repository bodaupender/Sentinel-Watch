import axios from 'axios'
import { useQuery } from '@tanstack/react-query'
import { Database, HardDrive, Lock, ShieldCheck } from 'lucide-react'
import api from '@lib/api'
import { formatBytes, formatDateTime, formatRelative, getApiError, isRecord } from '@lib/api-contracts'
import { Badge } from '@components/ui/badge'
import { Button } from '@components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@components/ui/card'
import { ErrorState, LoadingState } from '@components/ui/states'

interface StoragePolicy {
  hosted?: boolean
  scheduled?: boolean
  dry_run?: boolean
  days?: Record<string, number>
  audit_deletion?: boolean
  exceptions?: string[]
}

interface StorageStatus {
  state?: string
  bytes_and_counters?: Record<string, number | null>
  sample_age_seconds?: number | null
  budget_gb?: number | null
  reserve_gb?: number | null
  protected_alerts?: number
  protected_tuple_bytes_estimate?: number | null
  growth_bytes_per_second?: number | null
  last_success?: string | null
  last_failure?: string | null
  last_run?: Record<string, unknown> | null
  manual_intervention?: boolean
  recent_rows?: Array<{ scope: string; id: string; rows: number }>
}

const STATE_CLASS: Record<string, string> = {
  normal: 'badge-success',
  monitoring: 'badge-info',
  active: 'badge-medium',
  critical: 'badge-high',
  emergency: 'badge-critical',
}

function stateClass(state: string | undefined) {
  return (state && STATE_CLASS[state]) || 'badge-stale'
}

function isForbidden(error: unknown): boolean {
  return axios.isAxiosError(error) && error.response?.status === 403
}

function Metric({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className="rounded-md border p-3">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="mt-1 text-lg font-semibold">{value}</p>
      {hint && <p className="mt-1 text-[11px] text-muted-foreground">{hint}</p>}
    </div>
  )
}

export function StoragePanel({ isAdmin, compact = false }: { isAdmin: boolean; compact?: boolean }) {
  const policyQuery = useQuery<StoragePolicy>({
    queryKey: ['storage', 'policy'],
    queryFn: async () => (await api.get<StoragePolicy>('/api/v1/storage/policy')).data,
    staleTime: 60_000,
    retry: false,
  })

  const statusQuery = useQuery<StorageStatus>({
    queryKey: ['storage', 'status'],
    queryFn: async () => (await api.get<StorageStatus>('/api/v1/storage/status')).data,
    enabled: isAdmin,
    staleTime: 30_000,
    retry: false,
  })

  const policy = policyQuery.data
  const status = statusQuery.data
  const metrics = isRecord(status?.bytes_and_counters) ? status.bytes_and_counters : {}
  const databaseBytes = metrics.database
  const utilization =
    typeof databaseBytes === 'number' && typeof status?.budget_gb === 'number' && status.budget_gb > 0
      ? (databaseBytes / (status.budget_gb * 1_000_000_000)) * 100
      : null
  const forbidden = isAdmin && statusQuery.isError && isForbidden(statusQuery.error)
  const days = Object.entries(policy?.days ?? {})

  if (compact) {
    return (
      <div className="space-y-3">
        <div className="rounded-md border p-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-sm font-medium">Storage pressure</span>
            {policyQuery.isLoading ? (
              <span className="text-xs text-muted-foreground">Loading…</span>
            ) : policyQuery.isError ? (
              <Badge className="badge-stale">Policy unavailable</Badge>
            ) : !isAdmin ? (
              <Badge className="badge-stale">Operator only</Badge>
            ) : statusQuery.isLoading ? (
              <span className="text-xs text-muted-foreground">Loading…</span>
            ) : statusQuery.isError ? (
              <Badge className="badge-stale">{forbidden ? 'Operator only' : 'Unavailable'}</Badge>
            ) : (
              <Badge className={stateClass(status?.state)}>{status?.state ?? 'unknown'}</Badge>
            )}
          </div>
          <p className="mt-1.5 text-xs text-muted-foreground">
            {policy
              ? `Retention ${policy.scheduled ? 'scheduled' : 'disabled'} · ${policy.hosted ? 'hosted mode' : 'local mode'} · audit-log deletion ${policy.audit_deletion ? 'enabled' : 'disabled'}`
              : policyQuery.isError
                ? getApiError(policyQuery.error)
                : 'Loading retention policy…'}
          </p>
          {isAdmin && statusQuery.isError && !forbidden && (
            <p className="mt-1 text-xs text-destructive">{getApiError(statusQuery.error)}</p>
          )}
        </div>
      </div>
    )
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheck className="h-4 w-4 text-primary" /> Retention policy
          </CardTitle>
          <CardDescription>
            Effective data-retention settings reported by this backend. Audit-log deletion stays disabled unless approved for the deployment.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {policyQuery.isLoading ? (
            <LoadingState label="Loading retention policy…" />
          ) : policyQuery.isError ? (
            <ErrorState message={getApiError(policyQuery.error)} onRetry={() => void policyQuery.refetch()} />
          ) : !policy ? null : (
            <div className="space-y-4">
              <div className="flex flex-wrap gap-2">
                <Badge className={policy.scheduled ? 'badge-success' : 'badge-stale'}>
                  Scheduled cleanup {policy.scheduled ? 'enabled' : 'disabled'}
                </Badge>
                <Badge className={policy.dry_run ? 'badge-medium' : 'badge-info'}>
                  {policy.dry_run ? 'Dry run (no deletion)' : 'Deletion active'}
                </Badge>
                <Badge variant="outline">{policy.hosted ? 'Hosted mode' : 'Local mode'}</Badge>
                <Badge className={policy.audit_deletion ? 'badge-critical' : 'badge-success'}>
                  Audit-log deletion {policy.audit_deletion ? 'enabled' : 'disabled'}
                </Badge>
              </div>
              <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-5">
                {days.map(([key, value]) => (
                  <div key={key} className="rounded-md border p-2">
                    <p className="text-[11px] uppercase tracking-wide text-muted-foreground">
                      {key.replace(/_days$/, '').replace(/_/g, ' ')}
                    </p>
                    <p className="text-sm font-semibold">{value} days</p>
                  </div>
                ))}
              </div>
              {policy.exceptions && policy.exceptions.length > 0 && (
                <p className="text-xs text-muted-foreground">
                  Protected from automatic deletion: {policy.exceptions.join(', ')}.
                </p>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Database className="h-4 w-4 text-primary" /> Storage status
          </CardTitle>
          <CardDescription>
            Operator-only measurements. Physical host disk data is shown only to configured platform storage operators.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {!isAdmin ? (
            <p className="text-sm text-muted-foreground">Organization administrator access is required to view this panel.</p>
          ) : statusQuery.isLoading ? (
            <LoadingState label="Loading storage measurements…" />
          ) : forbidden ? (
            <div className="flex items-start gap-3 rounded-md border bg-muted/40 p-4 text-sm">
              <Lock className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
              <div>
                <p className="font-medium">Platform storage operator access required</p>
                <p className="mt-1 text-muted-foreground">
                  Your organization administrator role does not grant access to host disk capacity, the PostgreSQL data directory,
                  or other tenants&apos; storage measurements.
                </p>
              </div>
            </div>
          ) : statusQuery.isError ? (
            <ErrorState message={getApiError(statusQuery.error)} onRetry={() => void statusQuery.refetch()} />
          ) : !status ? null : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                <Badge className={stateClass(status.state)}>Pressure: {status.state ?? 'unknown'}</Badge>
                {status.manual_intervention && <Badge className="badge-high">Manual intervention required</Badge>}
                {typeof status.sample_age_seconds === 'number' && (
                  <span className="text-xs text-muted-foreground">
                    Last sample {formatRelative(new Date(Date.now() - status.sample_age_seconds * 1000))}
                  </span>
                )}
                <Button variant="ghost" size="sm" onClick={() => void statusQuery.refetch()} disabled={statusQuery.isFetching}>
                  Refresh measurements
                </Button>
              </div>

              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <Metric
                  label="Application database size"
                  value={formatBytes(databaseBytes)}
                  hint="pg_database_size for this database"
                />
                <Metric
                  label="PostgreSQL data-directory size"
                  value={formatBytes(metrics.data_directory)}
                  hint="All databases and WAL on the host directory"
                />
                <Metric
                  label="Physical disk free space"
                  value={formatBytes(metrics.free)}
                  hint={status.reserve_gb != null ? `Minimum reserve ${status.reserve_gb} GB` : 'Host filesystem free space'}
                />
                <Metric
                  label="Database budget utilization"
                  value={utilization === null ? '—' : `${utilization.toFixed(2)}%`}
                  hint={
                    status.budget_gb != null
                      ? `Of the ${status.budget_gb} GB operating budget; this is a policy threshold, not a hard physical PostgreSQL disk limit`
                      : 'No operating budget configured'
                  }
                />
                <Metric
                  label="Operating budget"
                  value={status.budget_gb != null ? `${status.budget_gb} GB` : 'Not configured'}
                  hint="Hosted operating budget"
                />
                <Metric
                  label="Physical disk reserve"
                  value={status.reserve_gb != null ? `${status.reserve_gb} GB` : 'Not configured'}
                  hint="Minimum free space kept on the database host"
                />
                <Metric
                  label="Protected alerts"
                  value={status.protected_alerts != null ? String(status.protected_alerts) : '—'}
                  hint={
                    status.protected_tuple_bytes_estimate != null
                      ? `Estimated tuple bytes ${formatBytes(status.protected_tuple_bytes_estimate)} (includes pinned and investigating alerts)`
                      : 'Includes pinned and investigating alerts'
                  }
                />
                <Metric
                  label="Growth rate"
                  value={
                    typeof status.growth_bytes_per_second === 'number'
                      ? `${formatBytes(status.growth_bytes_per_second)}/s`
                      : '—'
                  }
                  hint="Change between the last two database measurements"
                />
              </div>

              <div className="grid gap-3 sm:grid-cols-3">
                <Metric label="Relations size" value={formatBytes(metrics.relations)} />
                <Metric label="Indexes size" value={formatBytes(metrics.indexes)} />
                <Metric label="WAL size" value={formatBytes(metrics.wal)} />
                <Metric label="Dead tuples" value={metrics.dead_tuples != null ? String(metrics.dead_tuples) : '—'} />
                <Metric label="Temporary files" value={formatBytes(metrics.temporary)} />
                <Metric label="Log files" value={formatBytes(metrics.log_files)} />
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="rounded-md border p-3 text-sm">
                  <p className="font-medium">Last successful cleanup</p>
                  <p className="mt-1 text-xs text-muted-foreground">
                    {status.last_success ? formatDateTime(status.last_success) : 'Not reported since backend start'}
                  </p>
                  <p className="mt-2 font-medium">Last cleanup failure</p>
                  <p className="mt-1 text-xs text-muted-foreground">
                    {status.last_failure ? formatDateTime(status.last_failure) : 'None reported'}
                  </p>
                </div>
                <div className="rounded-md border p-3 text-sm">
                  <p className="font-medium">Last cleanup report</p>
                  {status.last_run && Object.keys(status.last_run).length > 0 ? (
                    <pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap text-xs text-muted-foreground">
                      {JSON.stringify(status.last_run, null, 2)}
                    </pre>
                  ) : (
                    <p className="mt-1 text-xs text-muted-foreground">No cleanup has run since backend start.</p>
                  )}
                </div>
              </div>

              <p className="flex items-start gap-1.5 text-xs text-muted-foreground">
                <HardDrive className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                Database size and data-directory size are different measurements. Usage figures shown here come from the backend host.
                A hosted deployment on another provider reports that provider&apos;s disk capacity, not the physical capacity of this machine.
              </p>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

export default StoragePanel
