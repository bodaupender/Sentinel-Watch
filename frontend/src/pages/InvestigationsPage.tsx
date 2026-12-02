import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { AlertTriangle, CheckCircle2, Clock, FilterX, Search, ShieldAlert, UserCheck } from 'lucide-react'
import { useQuery } from '@tanstack/react-query'
import api from '@lib/api'
import { asArray, formatNumber, formatRelative, getApiError } from '@lib/api-contracts'
import { Card, CardContent, CardHeader, CardTitle } from '@components/ui/card'
import { Input } from '@components/ui/input'
import { Button } from '@components/ui/button'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@components/ui/table'
import { PageHeader } from '@components/PageHeader'
import { AlertStatusBadge, SeverityBadge } from '@components/StatusBadge'
import { EmptyState, ErrorState, LoadingState } from '@components/ui/states'

interface Alert {
  id: string
  summary: string
  description: string | null
  severity: string
  status: string
  agent_id: string
  agent_hostname: string | null
  rule_name: string | null
  assignee: string | null
  finding_count: number
  created_at: string
  updated_at: string
  triaged_at: string | null
  resolved_at: string | null
}

const ACTIVE_STATUSES = new Set(['new', 'investigating'])

function hoursBetween(from: string, to: string | null): number {
  const end = to ? new Date(to).getTime() : Date.now()
  return Math.max(0, (end - new Date(from).getTime()) / 3_600_000)
}

function formatAge(hours: number): string {
  if (hours < 1) return `${Math.max(1, Math.round(hours * 60))}m`
  if (hours < 48) return `${Math.round(hours)}h`
  return `${Math.round(hours / 24)}d`
}

export function InvestigationsPage() {
  const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState('all')
  const [status, setStatus] = useState('active')

  const alertsQuery = useQuery({
    queryKey: ['investigations', 'alerts'],
    queryFn: async () => asArray<Alert>((await api.get('/api/v1/alerts?limit=500&sort=created_at&order=desc')).data),
    refetchInterval: 30_000,
  })

  const allAlerts = useMemo(() => alertsQuery.data ?? [], [alertsQuery.data])

  const metrics = useMemo(() => {
    const active = allAlerts.filter((alert) => ACTIVE_STATUSES.has(alert.status))
    const unassigned = active.filter((alert) => !alert.assignee)
    const criticalActive = active.filter((alert) => alert.severity === 'critical')
    const resolved = allAlerts.filter((alert) => alert.resolved_at)
    const averageHours =
      resolved.length === 0
        ? null
        : resolved.reduce((total, alert) => total + hoursBetween(alert.created_at, alert.resolved_at), 0) / resolved.length
    return {
      active: active.length,
      investigating: allAlerts.filter((alert) => alert.status === 'investigating').length,
      unassigned: unassigned.length,
      criticalActive: criticalActive.length,
      averageHours,
    }
  }, [allAlerts])

  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase()
    return allAlerts.filter((alert) => {
      if (status === 'active' && !ACTIVE_STATUSES.has(alert.status)) return false
      if (status === 'resolved' && alert.status !== 'resolved') return false
      if (status !== 'active' && status !== 'all' && status !== 'resolved' && alert.status !== status) return false
      if (severity !== 'all' && alert.severity !== severity) return false
      if (!term) return true
      return (
        alert.summary.toLowerCase().includes(term) ||
        (alert.agent_hostname ?? '').toLowerCase().includes(term) ||
        (alert.rule_name ?? '').toLowerCase().includes(term) ||
        (alert.assignee ?? '').toLowerCase().includes(term)
      )
    })
  }, [allAlerts, search, severity, status])

  const cards = [
    { label: 'Active investigations', value: metrics.active, icon: ShieldAlert, tone: 'text-primary' },
    { label: 'In progress', value: metrics.investigating, icon: Clock, tone: 'text-amber-500' },
    { label: 'Unassigned', value: metrics.unassigned, icon: UserCheck, tone: 'text-orange-500' },
    { label: 'Critical active', value: metrics.criticalActive, icon: AlertTriangle, tone: 'text-red-500' },
  ]

  return (
    <div>
      <PageHeader
        title="Investigations"
        description="Active incident workspaces derived from alerts that require analyst attention."
        meta={
          <>
            <span>Source: alert lifecycle records</span>
            <span aria-hidden="true">·</span>
            <span>Refreshes every 30 seconds</span>
            {metrics.averageHours !== null && (
              <>
                <span aria-hidden="true">·</span>
                <span>Mean time to resolve {formatAge(metrics.averageHours)}</span>
              </>
            )}
          </>
        }
      />

      <div className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {cards.map((card) => (
          <Card key={card.label}>
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium text-muted-foreground">{card.label}</CardTitle>
              <card.icon className={`h-4 w-4 ${card.tone}`} aria-hidden="true" />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-semibold">{formatNumber(card.value)}</div>
            </CardContent>
          </Card>
        ))}
      </div>

      <Card>
        <CardHeader>
          <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
            <CardTitle className="text-base">Investigation queue</CardTitle>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-full sm:w-64">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  aria-label="Search investigations"
                  placeholder="Search summary, endpoint, rule…"
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                  className="pl-9"
                />
              </div>
              <Select value={status} onValueChange={setStatus}>
                <SelectTrigger className="w-40" aria-label="Filter by status">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="active">Active</SelectItem>
                  <SelectItem value="all">All statuses</SelectItem>
                  <SelectItem value="new">New</SelectItem>
                  <SelectItem value="investigating">Investigating</SelectItem>
                  <SelectItem value="resolved">Resolved</SelectItem>
                  <SelectItem value="suppressed">Suppressed</SelectItem>
                </SelectContent>
              </Select>
              <Select value={severity} onValueChange={setSeverity}>
                <SelectTrigger className="w-36" aria-label="Filter by severity">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All severities</SelectItem>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="low">Low</SelectItem>
                  <SelectItem value="info">Info</SelectItem>
                </SelectContent>
              </Select>
              {(search || severity !== 'all' || status !== 'active') && (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setSearch('')
                    setSeverity('all')
                    setStatus('active')
                  }}
                >
                  <FilterX className="mr-2 h-4 w-4" /> Reset
                </Button>
              )}
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {alertsQuery.isLoading ? (
            <LoadingState label="Loading investigation queue…" />
          ) : alertsQuery.isError ? (
            <ErrorState message={getApiError(alertsQuery.error)} onRetry={() => void alertsQuery.refetch()} />
          ) : filtered.length === 0 ? (
            <EmptyState
              icon={<CheckCircle2 className="h-10 w-10 text-emerald-500" />}
              title={status === 'active' && allAlerts.length > 0 ? 'No active investigations' : 'No investigations found'}
              description={
                allAlerts.length === 0
                  ? 'No alerts have been generated yet. Investigations become available when detection rules match endpoint telemetry.'
                  : 'No alerts match the current filters.'
              }
            />
          ) : (
            <div className="table-container">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Alert</TableHead>
                    <TableHead>Endpoint</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Assignee</TableHead>
                    <TableHead>Age</TableHead>
                    <TableHead className="text-right">Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filtered.map((alert) => (
                    <TableRow key={alert.id}>
                      <TableCell className="max-w-md">
                        <Link to={`/alert/${alert.id}`} className="font-medium hover:text-primary hover:underline">
                          {alert.summary}
                        </Link>
                        <p className="truncate text-xs text-muted-foreground">{alert.rule_name ?? 'Unknown detection rule'}</p>
                      </TableCell>
                      <TableCell className="font-mono text-xs">{alert.agent_hostname ?? alert.agent_id}</TableCell>
                      <TableCell>
                        <SeverityBadge severity={alert.severity} />
                      </TableCell>
                      <TableCell>
                        <AlertStatusBadge status={alert.status} />
                      </TableCell>
                      <TableCell className="text-sm">
                        {alert.assignee ?? <span className="text-muted-foreground">Unassigned</span>}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-sm text-muted-foreground">
                        {formatAge(hoursBetween(alert.created_at, alert.resolved_at))}
                        <span className="block text-xs">updated {formatRelative(alert.updated_at)}</span>
                      </TableCell>
                      <TableCell className="text-right">
                        <Button asChild variant="outline" size="sm">
                          <Link to={`/alert/${alert.id}`}>Open workspace</Link>
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
          {!alertsQuery.isLoading && !alertsQuery.isError && filtered.length > 0 && (
            <p className="mt-4 text-xs text-muted-foreground">
              Showing {filtered.length} of {allAlerts.length} alerts. A dedicated incident case-management API is not available in this backend;
              each workspace is backed by the alert lifecycle, evidence, notes and history endpoints.
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  )
}