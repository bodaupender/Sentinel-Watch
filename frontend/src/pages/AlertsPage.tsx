import { useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { AlertTriangle, ArrowDown, ArrowUp, ArrowUpDown, CheckCircle2, ChevronLeft, ChevronRight, Flag, Search, Shield, XCircle } from 'lucide-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import api from '@lib/api'
import { asArray, formatNumber, formatRelative, getApiError, toPageResult } from '@lib/api-contracts'
import { Card, CardContent, CardHeader, CardTitle } from '@components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@components/ui/table'
import { Input } from '@components/ui/input'
import { Button } from '@components/ui/button'
import { Checkbox } from '@components/ui/checkbox'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@components/ui/select'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@components/ui/dropdown-menu'
import { PageHeader } from '@components/PageHeader'
import { AlertStatusBadge, SeverityBadge } from '@components/StatusBadge'
import { EmptyState, LoadingState } from '@components/ui/states'
import { ApiErrorState, ApiPendingState } from '@components/ApiState'
import { isQueryPaused } from '@lib/queryState'
import { MoreHorizontal } from 'lucide-react'

interface Alert {
  id: string
  agent_id: string
  agent_hostname: string | null
  rule_id: string | null
  rule_name: string | null
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  status: string
  mitre_techniques: string[] | null
  finding_count: number
  occurrence_count?: number
  confidence?: number | null
  first_seen?: string | null
  last_seen?: string | null
  summary: string
  description: string | null
  assignee: string | null
  escalation?: { severity?: string; confidence?: number; seen?: string } | null
  created_at: string
  updated_at: string
  resolved_at?: string | null
  resolution?: string | null
}

interface AlertSummaryStats {
  total?: number
  unique_alerts?: number
  total_occurrences?: number
  unassigned_active?: number
  by_status?: Record<string, number>
  by_severity?: Record<string, number>
}

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const
const STATUSES = ['new', 'investigating', 'true_positive', 'false_positive', 'benign', 'resolved', 'suppressed'] as const
type SortKey = 'created_at' | 'severity' | 'status'

export function AlertsPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const [page, setPage] = useState(1)
  const [search, setSearch] = useState(searchParams.get('search') ?? '')
  const [severityFilter, setSeverityFilter] = useState('all')
  const [statusFilter, setStatusFilter] = useState(searchParams.get('status') ?? 'all')
  const [agentFilter, setAgentFilter] = useState(searchParams.get('agent_id') ?? 'all')
  const [sort, setSort] = useState<SortKey>('created_at')
  const [order, setOrder] = useState<'asc' | 'desc'>('desc')
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const pageSize = 50
  const queryClient = useQueryClient()

  useEffect(() => {
    const timer = window.setTimeout(() => {
      const next = new URLSearchParams()
      if (search.trim()) next.set('search', search.trim())
      if (statusFilter !== 'all') next.set('status', statusFilter)
      if (agentFilter !== 'all') next.set('agent_id', agentFilter)
      setSearchParams(next, { replace: true })
    }, 300)
    return () => window.clearTimeout(timer)
  }, [search, statusFilter, agentFilter, setSearchParams])

  useEffect(() => setPage(1), [search, severityFilter, statusFilter, agentFilter, sort, order])
  useEffect(() => setSelected(new Set()), [page, search, severityFilter, statusFilter, agentFilter])

  const alertsQuery = useQuery({
    queryKey: ['alerts', 'list', page, pageSize, search.trim(), severityFilter, statusFilter, agentFilter, sort, order],
    queryFn: async () => {
      const params = new URLSearchParams({
        page: String(page),
        limit: String(pageSize),
        sort,
        order,
      })
      if (search.trim()) params.set('search', search.trim())
      if (severityFilter !== 'all') params.set('severity', severityFilter)
      if (statusFilter !== 'all') params.set('status_filter', statusFilter)
      if (agentFilter !== 'all') params.set('agent_id', agentFilter)
      const payload = (await api.get(`/api/v1/alerts?${params.toString()}`)).data
      if (payload === undefined) throw new Error('Unexpected alerts response')
      if (payload === null) return null
      return toPageResult<Alert>(payload, page, pageSize)
    },
    placeholderData: (previous) => previous,
    refetchInterval: 30_000,
  })

  // Summary counts come from the organization-wide aggregate, not from the
  // current page of the alert list.
  const summaryQuery = useQuery<AlertSummaryStats>({
    queryKey: ['alerts', 'summary'],
    queryFn: async () => (await api.get<AlertSummaryStats>('/api/v1/alerts/stats/summary')).data,
    refetchInterval: 30_000,
  })

  const agentsQuery = useQuery({
    queryKey: ['agents', 'alert-filter'],
    queryFn: async () => asArray<{ id: string; hostname: string }>((await api.get('/api/v1/agents?limit=200&sort=hostname&order=asc')).data),
    staleTime: 60_000,
  })

  const triageMutation = useMutation({
    mutationFn: async ({ id, status, assignee, notes }: { id: string; status: string; assignee?: string; notes?: string }) =>
      (await api.post(`/api/v1/alerts/${id}/triage`, { status, assignee, notes })).data,
    onSuccess: (_data, variables) => {
      void queryClient.invalidateQueries({ queryKey: ['alerts'] })
      toast.success(`Alert marked ${variables.status.replace(/_/g, ' ')}`)
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const resolveMutation = useMutation({
    mutationFn: async ({ id, resolution, notes }: { id: string; resolution: string; notes?: string }) =>
      (await api.post(`/api/v1/alerts/${id}/resolve`, { resolution, notes })).data,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['alerts'] })
      toast.success('Alert resolved')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const bulkTriageMutation = useMutation({
    mutationFn: async (status: string) =>
      (await api.post('/api/v1/alerts/bulk/triage', { alert_ids: Array.from(selected), status })).data,
    onSuccess: (_data, status) => {
      void queryClient.invalidateQueries({ queryKey: ['alerts'] })
      toast.success(`${selected.size} alert${selected.size === 1 ? '' : 's'} marked ${status.replace(/_/g, ' ')}`)
      setSelected(new Set())
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const reopenMutation = useMutation({
    mutationFn: async (id: string) => (await api.post(`/api/v1/alerts/${id}/reopen`)).data,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['alerts'] })
      toast.success('Alert reopened')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const alerts = useMemo(() => alertsQuery.data?.data ?? [], [alertsQuery.data])
  const totalAlerts = alertsQuery.data?.total ?? null
  const totalPages = alertsQuery.data?.totalPages ?? null
  const hasNextPage = alertsQuery.data?.hasNextPage ?? false
  const summary = summaryQuery.data
  const summaryUnavailable = summaryQuery.isError
  const summaryCards = [
    { label: 'Unique alerts (retained)', value: summaryUnavailable ? null : summary?.unique_alerts ?? summary?.total ?? null },
    { label: 'Correlated occurrences', value: summaryUnavailable ? null : summary?.total_occurrences ?? null },
    {
      label: 'Active (new + investigating)',
      value: summaryUnavailable ? null : summary?.by_status ? (summary.by_status.new ?? 0) + (summary.by_status.investigating ?? 0) : null,
    },
    { label: 'Unassigned active', value: summaryUnavailable ? null : summary?.unassigned_active ?? null },
    { label: 'Critical (retained)', value: summaryUnavailable ? null : summary?.by_severity?.critical ?? null },
  ]
  const allOnPageSelected = alerts.length > 0 && alerts.every((alert) => selected.has(alert.id))

  const handleSort = (column: SortKey) => {
    if (sort === column) setOrder((current) => (current === 'asc' ? 'desc' : 'asc'))
    else {
      setSort(column)
      setOrder('desc')
    }
  }

  const toggleAll = () => {
    setSelected((current) => {
      const next = new Set(current)
      if (allOnPageSelected) alerts.forEach((alert) => next.delete(alert.id))
      else alerts.forEach((alert) => next.add(alert.id))
      return next
    })
  }

  const toggleOne = (id: string) => {
    setSelected((current) => {
      const next = new Set(current)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const sortIcon = (column: SortKey) =>
    sort === column ? (
      order === 'asc' ? <ArrowUp className="h-3.5 w-3.5" /> : <ArrowDown className="h-3.5 w-3.5" />
    ) : (
      <ArrowUpDown className="h-3.5 w-3.5 opacity-40" />
    )

  return (
    <div>
      <PageHeader
        title="Alerts"
        description="Triage detections, assign investigation work and record dispositions."
        meta={
          <>
            <span>Newest first by default</span>
            <span aria-hidden="true">·</span>
            <span>Refreshes every 30 seconds</span>
          </>
        }
      />

      <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        {summaryCards.map((card) => (
          <Card key={card.label}>
            <CardContent className="pt-4">
              <p className="text-xs text-muted-foreground">{card.label}</p>
              <p className="mt-1 text-2xl font-semibold">{formatNumber(card.value)}</p>
            </CardContent>
          </Card>
        ))}
      </div>
      {summaryUnavailable && (
        <p className="mb-4 text-xs text-destructive">
          Alert summary is unavailable: {getApiError(summaryQuery.error)}. Counts are not shown as zero.
        </p>
      )}

      <Card>
        <CardHeader>
          <div className="flex flex-col gap-4 xl:flex-row xl:items-center xl:justify-between">
            <CardTitle className="text-base">
              Alert queue
              {alertsQuery.isSuccess && (
                <span className="ml-2 font-normal text-muted-foreground">
                  ({formatNumber(totalAlerts ?? alerts.length)} matching · {alerts.length} on this page)
                </span>
              )}
            </CardTitle>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-full sm:w-64">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  aria-label="Search alerts"
                  placeholder="Search summary, description, rule…"
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                  className="pl-9"
                />
              </div>
              <Select value={severityFilter} onValueChange={setSeverityFilter}>
                <SelectTrigger className="w-36" aria-label="Filter by severity">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All severities</SelectItem>
                  {SEVERITIES.map((severity) => (
                    <SelectItem key={severity} value={severity} className="capitalize">
                      {severity}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select value={statusFilter} onValueChange={setStatusFilter}>
                <SelectTrigger className="w-40" aria-label="Filter by status">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All statuses</SelectItem>
                  {STATUSES.map((status) => (
                    <SelectItem key={status} value={status}>
                      {status.replace(/_/g, ' ')}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select value={agentFilter} onValueChange={setAgentFilter}>
                <SelectTrigger className="w-44" aria-label="Filter by endpoint">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All endpoints</SelectItem>
                  {(agentsQuery.data ?? []).map((agent) => (
                    <SelectItem key={agent.id} value={agent.id}>
                      {agent.hostname}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
          {selected.size > 0 && (
            <div className="mt-4 flex flex-wrap items-center gap-2 rounded-md border bg-muted/40 p-3">
              <span className="text-sm font-medium">{selected.size} selected</span>
              <Button size="sm" variant="outline" onClick={() => bulkTriageMutation.mutate('investigating')} disabled={bulkTriageMutation.isPending}>
                <Flag className="mr-2 h-3.5 w-3.5" /> Mark investigating
              </Button>
              <Button size="sm" variant="outline" onClick={() => bulkTriageMutation.mutate('false_positive')} disabled={bulkTriageMutation.isPending}>
                <XCircle className="mr-2 h-3.5 w-3.5" /> Mark false positive
              </Button>
              <Button size="sm" variant="outline" onClick={() => bulkTriageMutation.mutate('benign')} disabled={bulkTriageMutation.isPending}>
                <CheckCircle2 className="mr-2 h-3.5 w-3.5" /> Mark benign
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
                Clear
              </Button>
              <span className="text-xs text-muted-foreground">Resolve with a disposition from an alert&apos;s actions menu.</span>
            </div>
          )}
        </CardHeader>
        <CardContent>
          {alertsQuery.data === null || isQueryPaused({ data: alertsQuery.data, fetchStatus: alertsQuery.fetchStatus }) ? (
            <ApiPendingState resource="alerts" onRetry={() => void alertsQuery.refetch()} />
          ) : alertsQuery.isLoading ? (
            <LoadingState label="Loading alerts…" />
          ) : alertsQuery.isError ? (
            <ApiErrorState error={alertsQuery.error} resource="alerts" onRetry={() => void alertsQuery.refetch()} />
          ) : alerts.length === 0 ? (
            <EmptyState
              icon={<CheckCircle2 className="h-10 w-10 text-emerald-500" />}
              title={search || severityFilter !== 'all' || statusFilter !== 'all' || agentFilter !== 'all' ? 'No alerts match these filters' : 'No alerts yet'}
              description={
                search || severityFilter !== 'all' || statusFilter !== 'all' || agentFilter !== 'all'
                  ? 'Adjust the filters or clear the search to see more of the alert queue.'
                  : 'Alerts are generated automatically when endpoint telemetry matches an active detection rule.'
              }
            />
          ) : (
            <>
              <div className="table-container">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-10">
                        <Checkbox checked={allOnPageSelected} onCheckedChange={toggleAll} aria-label="Select all alerts on this page" />
                      </TableHead>
                      <TableHead>
                        <button type="button" className="inline-flex items-center gap-1" onClick={() => handleSort('created_at')}>
                          Time {sortIcon('created_at')}
                        </button>
                      </TableHead>
                      <TableHead>Alert</TableHead>
                      <TableHead>Endpoint</TableHead>
                      <TableHead>MITRE</TableHead>
                      <TableHead>
                        <button type="button" className="inline-flex items-center gap-1" onClick={() => handleSort('severity')}>
                          Severity {sortIcon('severity')}
                        </button>
                      </TableHead>
                      <TableHead>
                        <button type="button" className="inline-flex items-center gap-1" onClick={() => handleSort('status')}>
                          Status {sortIcon('status')}
                        </button>
                      </TableHead>
                      <TableHead className="text-right">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {alerts.map((alert) => (
                      <TableRow key={alert.id} data-state={selected.has(alert.id) ? 'selected' : undefined}>
                        <TableCell>
                          <Checkbox
                            checked={selected.has(alert.id)}
                            onCheckedChange={() => toggleOne(alert.id)}
                            aria-label={`Select alert ${alert.summary}`}
                          />
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-xs text-muted-foreground" title={new Date(alert.created_at).toLocaleString()}>
                          {formatRelative(alert.created_at)}
                        </TableCell>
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
                            {alert.occurrence_count && alert.occurrence_count > 1 && (
                              <span className="ml-1">· {alert.occurrence_count} correlated occurrences</span>
                            )}
                          </div>
                          <p className="truncate text-xs text-muted-foreground">{alert.rule_name ?? alert.rule_id ?? 'Unknown detection rule'}</p>
                          {alert.escalation?.severity && (
                            <span className="mt-1 inline-block text-xs text-orange-500">
                              Escalated to {alert.escalation.severity}
                              {alert.escalation.seen ? ` · ${formatRelative(alert.escalation.seen)}` : ''}
                            </span>
                          )}
                        </TableCell>
                        <TableCell className="font-mono text-xs">{alert.agent_hostname ?? alert.agent_id.slice(0, 8)}</TableCell>
                        <TableCell>
                          <code className="text-xs text-muted-foreground">{alert.mitre_techniques?.join(', ') || '—'}</code>
                        </TableCell>
                        <TableCell>
                          <SeverityBadge severity={alert.severity} />
                        </TableCell>
                        <TableCell>
                          <AlertStatusBadge status={alert.status} />
                        </TableCell>
                        <TableCell className="text-right">
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button variant="ghost" size="icon" className="h-8 w-8" aria-label={`Actions for ${alert.summary}`}>
                                <MoreHorizontal className="h-4 w-4" />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              <DropdownMenuItem asChild>
                                <Link to={`/alert/${alert.id}`}>
                                  <Search className="mr-2 h-4 w-4" /> Open investigation
                                </Link>
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              <DropdownMenuItem
                                onClick={() => triageMutation.mutate({ id: alert.id, status: 'investigating', notes: 'Investigation started from alert queue' })}
                                disabled={triageMutation.isPending}
                              >
                                <Flag className="mr-2 h-4 w-4" /> Mark investigating
                              </DropdownMenuItem>
                              <DropdownMenuItem
                                onClick={() => triageMutation.mutate({ id: alert.id, status: 'true_positive' })}
                                disabled={triageMutation.isPending}
                              >
                                <CheckCircle2 className="mr-2 h-4 w-4" /> Mark true positive
                              </DropdownMenuItem>
                              <DropdownMenuItem
                                onClick={() => triageMutation.mutate({ id: alert.id, status: 'false_positive' })}
                                disabled={triageMutation.isPending}
                              >
                                <XCircle className="mr-2 h-4 w-4" /> Mark false positive
                              </DropdownMenuItem>
                              <DropdownMenuItem
                                onClick={() => triageMutation.mutate({ id: alert.id, status: 'suppressed' })}
                                disabled={triageMutation.isPending}
                              >
                                <Shield className="mr-2 h-4 w-4" /> Suppress
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              {(alert.status !== 'new' || alert.resolution) && (
                                <DropdownMenuItem
                                  onClick={() => reopenMutation.mutate(alert.id)}
                                  disabled={reopenMutation.isPending}
                                >
                                  Reopen alert
                                </DropdownMenuItem>
                              )}
                              <DropdownMenuItem
                                onClick={() => resolveMutation.mutate({ id: alert.id, resolution: 'true_positive' })}
                                disabled={resolveMutation.isPending}
                              >
                                Resolve as true positive
                              </DropdownMenuItem>
                              <DropdownMenuItem
                                onClick={() => resolveMutation.mutate({ id: alert.id, resolution: 'false_positive' })}
                                disabled={resolveMutation.isPending}
                              >
                                Resolve as false positive
                              </DropdownMenuItem>
                              <DropdownMenuItem
                                onClick={() => resolveMutation.mutate({ id: alert.id, resolution: 'benign' })}
                                disabled={resolveMutation.isPending}
                              >
                                Resolve as benign
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>

              <div className="mt-4 flex flex-col gap-3 text-sm text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
                <p>
                  Page {page}{totalPages ? ` of ${totalPages}` : ''} · {formatNumber(totalAlerts ?? alerts.length)} matching alert
                  {(totalAlerts ?? alerts.length) === 1 ? '' : 's'} · {alerts.length} on this page
                  {alertsQuery.isFetching && ' · refreshing…'}
                </p>
                <div className="flex items-center gap-2">
                  <Button variant="outline" size="sm" onClick={() => setPage((value) => Math.max(1, value - 1))} disabled={page === 1 || alertsQuery.isFetching}>
                    <ChevronLeft className="mr-1 h-4 w-4" /> Previous
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => setPage((value) => value + 1)}
                    disabled={!hasNextPage || alertsQuery.isFetching}
                  >
                    Next <ChevronRight className="ml-1 h-4 w-4" />
                  </Button>
                </div>
              </div>
              <p className="mt-3 flex items-start gap-1.5 text-xs text-muted-foreground">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                Total matching alerts come from the server response. Recurring detections increment the correlated occurrence count on the same
                alert record; they do not create a new unique alert.
              </p>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

export default AlertsPage