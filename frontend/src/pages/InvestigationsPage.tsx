import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { AlertTriangle, CheckCircle2, Clock, FilterX, Search, ShieldAlert, UserCheck } from 'lucide-react'
import { useQuery } from '@tanstack/react-query'
import api from '@lib/api'
import { formatNumber, formatRelative, getApiError } from '@lib/api-contracts'
import { Card, CardContent, CardHeader, CardTitle } from '@components/ui/card'
import { Input } from '@components/ui/input'
import { Button } from '@components/ui/button'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@components/ui/table'
import { PageHeader } from '@components/PageHeader'
import { AlertStatusBadge, SeverityBadge } from '@components/StatusBadge'
import { EmptyState, ErrorState, LoadingState } from '@components/ui/states'

interface InvestigationWorkspace {
  id: string
  occurrence_count?: number
  confidence?: number | null
  first_seen?: string | null
  last_seen?: string | null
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

interface InvestigationListResponse {
  data: InvestigationWorkspace[]
  total: number
  page: number
  page_size: number
  total_pages: number
  evidence_note?: string
}

interface InvestigationStats {
  total: number
  active: number
  new: number
  investigating: number
  unassigned: number
  critical_active: number
  resolved: number
  suppressed: number
  mean_time_to_resolve_hours: number | null
  resolved_sample_size: number
  evidence_note?: string
}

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
  const [page, setPage] = useState(1)
  const pageSize = 25

  useEffect(() => {
    setPage(1)
  }, [search, severity, status])

  const statsQuery = useQuery<InvestigationStats>({
    queryKey: ['investigations', 'stats'],
    queryFn: async () => (await api.get('/api/v1/investigations/stats')).data,
    refetchInterval: 30_000,
  })

  const listQuery = useQuery<InvestigationListResponse>({
    queryKey: ['investigations', 'list', page, pageSize, search.trim(), severity, status],
    queryFn: async () => {
      const params = new URLSearchParams({
        page: String(page),
        limit: String(pageSize),
        sort: 'created_at',
        order: 'desc',
      })
      if (status !== 'all') params.set('status', status)
      if (severity !== 'all') params.set('severity', severity)
      if (search.trim()) params.set('search', search.trim())
      return (await api.get(`/api/v1/investigations?${params.toString()}`)).data
    },
    placeholderData: (previous) => previous,
    refetchInterval: 30_000,
  })

  const stats = statsQuery.data
  const workspaces = listQuery.data?.data ?? []
  const total = listQuery.data?.total ?? 0
  const totalPages = Math.max(1, listQuery.data?.total_pages ?? 1)
  const averageHours = stats?.mean_time_to_resolve_hours ?? null

  const cards = [
    { label: 'Active workspaces', value: stats?.active ?? 0, icon: ShieldAlert, tone: 'text-primary' },
    { label: 'In progress', value: stats?.investigating ?? 0, icon: Clock, tone: 'text-amber-500' },
    { label: 'Unassigned active', value: stats?.unassigned ?? 0, icon: UserCheck, tone: 'text-orange-500' },
    { label: 'Critical active', value: stats?.critical_active ?? 0, icon: AlertTriangle, tone: 'text-red-500' },
  ]

  const resetFilters = () => {
    setSearch('')
    setSeverity('all')
    setStatus('active')
  }

  return (
    <div>
      <PageHeader
        title="Investigations"
        description="Alert-backed investigation workspaces. Each workspace maps to one alert record; there is no separate case record."
        meta={
          <>
            <span>Source: alert lifecycle records (one workspace per alert)</span>
            <span aria-hidden="true">·</span>
            <span>Server-side filters and pagination</span>
            <span aria-hidden="true">·</span>
            <span>Refreshes every 30 seconds</span>
            {averageHours !== null && (
              <>
                <span aria-hidden="true">·</span>
                <span>Mean time to resolve {formatAge(averageHours)}</span>
              </>
            )}
          </>
        }
      />

      {statsQuery.isError ? (
        <div className="mb-6">
          <ErrorState message={getApiError(statsQuery.error)} onRetry={() => void statsQuery.refetch()} />
        </div>
      ) : (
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
      )}

      <Card>
        <CardHeader>
          <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
            <CardTitle className="text-base">Alert-backed investigation queue</CardTitle>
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
                <Button variant="ghost" size="sm" onClick={resetFilters}>
                  <FilterX className="mr-2 h-4 w-4" /> Reset
                </Button>
              )}
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {listQuery.isLoading ? (
            <LoadingState label="Loading investigation queue…" />
          ) : listQuery.isError ? (
            <ErrorState message={getApiError(listQuery.error)} onRetry={() => void listQuery.refetch()} />
          ) : workspaces.length === 0 ? (
            <EmptyState
              icon={<CheckCircle2 className="h-10 w-10 text-emerald-500" />}
              title={status === 'active' && total > 0 ? 'No active investigations' : 'No investigations found'}
              description={
                total === 0
                  ? 'No alerts match the current filters. This page lists alert-backed workspaces only; it does not create separate case files.'
                  : 'No alert-backed workspaces match the current filters.'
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
                  {workspaces.map((alert) => (
                    <TableRow key={alert.id}>
                      <TableCell className="max-w-md">
                        <Link to={`/alert/${alert.id}`} className="font-medium hover:text-primary hover:underline">
                          {alert.summary}
                          {alert.occurrence_count && alert.occurrence_count > 1 ? (
                            <span className="ml-2 text-xs text-muted-foreground">×{alert.occurrence_count}</span>
                          ) : null}
                        </Link>
                        <div className="text-xs text-muted-foreground">
                            {alert.confidence != null && <span>Confidence {alert.confidence}% </span>}
                            {alert.first_seen && <time dateTime={alert.first_seen}>First {new Date(alert.first_seen).toLocaleString()} </time>}
                            {alert.last_seen && <time dateTime={alert.last_seen}>Last {new Date(alert.last_seen).toLocaleString()}</time>}
                          </div>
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
          {!listQuery.isLoading && !listQuery.isError && total > 0 && (
            <div className="mt-4 flex flex-col gap-3 text-xs text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
              <p>
                Page {page} of {totalPages} · {formatNumber(total)} alert-backed workspaces in total.
                Each workspace is one alert record with its evidence, notes and lifecycle history.
              </p>
              <div className="flex items-center gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  disabled={page <= 1}
                  onClick={() => setPage((current) => Math.max(1, current - 1))}
                >
                  Previous
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={page >= totalPages}
                  onClick={() => setPage((current) => Math.min(totalPages, current + 1))}
                >
                  Next
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
