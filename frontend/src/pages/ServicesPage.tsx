import { useEffect, useMemo, useState } from 'react'
import { serviceLink } from '@lib/serviceLink'
import { Link, useSearchParams } from 'react-router-dom'
import { ArrowDown, ArrowUp, ArrowUpDown, Download, FilterX, Search, ServerCog, ShieldAlert } from 'lucide-react'
import { useQuery } from '@tanstack/react-query'
import { toast } from 'sonner'
import api from '@lib/api'
import { downloadApiFile } from '@lib/download'
import { asArray, formatDate, formatRelative, getApiError } from '@lib/api-contracts'
import { Card, CardContent, CardHeader, CardTitle } from '@components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@components/ui/table'
import { Input } from '@components/ui/input'
import { Badge } from '@components/ui/badge'
import { Button } from '@components/ui/button'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@components/ui/select'
import { PageHeader } from '@components/PageHeader'
import { ServiceStatusBadge } from '@components/StatusBadge'
import { EmptyState, LoadingState, StaleBanner } from '@components/ui/states'
import { ApiErrorState, ApiPendingState } from '@components/ApiState'
import { isQueryPaused } from '@lib/queryState'

interface ServiceTelemetry {
  id: string
  agent_id: string
  agent_hostname: string | null
  collected_at: string
  changed_at?: string | null
  sequence: number
  name: string
  display_name: string | null
  description: string | null
  status: string
  start_type: string
  pid: number | null
  binary_path: string | null
  service_type: string | null
  dependencies: string[] | null
  account: string | null
  exe_sha256: string | null
}

interface ServiceListResponse {
  data: ServiceTelemetry[]
  total: number
  page: number
  page_size: number
  total_pages: number
  snapshot_at?: string | null
  is_stale?: boolean
  reporting_agents?: number
  stale_agents?: number
}

type SortKey = 'changed_at' | 'collected_at' | 'name' | 'status' | 'start_type'

const WRITABLE_PATH_PATTERN = /\\(users|temp|tmp|appdata|public|downloads|programdata)\\/i

function securityIndicators(service: ServiceTelemetry): string[] {
  const indicators: string[] = []
  const path = service.binary_path?.toLowerCase() ?? ''
  if (path && WRITABLE_PATH_PATTERN.test(path)) indicators.push('Executable in a user-writable location')
  if (path && /\\users\\public\\/.test(path)) indicators.push('Executable in a public profile path')
  if (service.account && /localsystem/i.test(service.account) && path && WRITABLE_PATH_PATTERN.test(path)) {
    indicators.push('LocalSystem service with user-writable executable')
  }
  if (service.binary_path && /^"?[a-z]:\//i.test(service.binary_path.trim())) indicators.push('Non-standard forward-slash executable path')
  return indicators
}

export function ServicesPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const [sort, setSort] = useState<SortKey>('changed_at')
  const [order, setOrder] = useState<'asc' | 'desc'>('desc')
  const [agentId, setAgentId] = useState(searchParams.get('agent_id') ?? 'all')
  const [status, setStatus] = useState('all')
  const [startType, setStartType] = useState('all')
  const pageSize = 50

  useEffect(() => {
    const next = new URLSearchParams()
    if (agentId !== 'all') next.set('agent_id', agentId)
    setSearchParams(next, { replace: true })
  }, [agentId, setSearchParams])

  useEffect(() => setPage(1), [search, agentId, status, startType, sort, order])

  const servicesQuery = useQuery<ServiceListResponse>({
    queryKey: ['services', 'list', page, pageSize, sort, order, agentId, status, startType, search.trim()],
    queryFn: async () => {
      const params = new URLSearchParams({
        page: String(page),
        limit: String(pageSize),
        sort,
        order,
      })
      if (agentId !== 'all') params.set('agent_id', agentId)
      if (status !== 'all') params.set('status', status)
      if (startType !== 'all') params.set('start_type', startType)
      if (search.trim()) params.set('name', search.trim())
      return (await api.get(`/api/v1/telemetry/services?${params.toString()}`)).data
    },
    placeholderData: (previous) => previous,
    refetchInterval: 30_000,
  })

  const agentsQuery = useQuery({
    queryKey: ['agents', 'service-filter'],
    queryFn: async () => asArray<{ id: string; hostname: string; status: string }>((await api.get('/api/v1/agents?limit=200&sort=hostname&order=asc')).data),
    staleTime: 60_000,
  })

  const result = servicesQuery.data
  const services = useMemo(() => result?.data ?? [], [result])

  const handleSort = (column: SortKey) => {
    if (sort === column) setOrder((current) => (current === 'asc' ? 'desc' : 'asc'))
    else {
      setSort(column)
      setOrder(column === 'changed_at' || column === 'collected_at' ? 'desc' : 'asc')
    }
  }

  const sortIcon = (column: SortKey) =>
    sort === column ? (
      order === 'asc' ? <ArrowUp className="h-3.5 w-3.5" /> : <ArrowDown className="h-3.5 w-3.5" />
    ) : (
      <ArrowUpDown className="h-3.5 w-3.5 opacity-40" />
    )

  const handleExport = async () => {
    try {
      await downloadApiFile('/api/v1/telemetry/services/export', 'sentinelwatch-services.csv')
      toast.success('Service export downloaded')
    } catch (error) {
      toast.error(getApiError(error))
    }
  }

  const clearFilters = () => {
    setSearch('')
    setAgentId('all')
    setStatus('all')
    setStartType('all')
  }

  return (
    <div>
      <PageHeader
        title="Windows Services"
        description="Current service configuration and state from the latest reporting snapshot of each endpoint."
        meta={
          <>
            <span>Recent changes compare complete scans over 15 minutes. A dash means no observed change or insufficient history.</span>
            <span aria-hidden="true">·</span>
            <span>{result?.snapshot_at ? `Latest snapshot ${formatRelative(result.snapshot_at)} · ${formatDate(result.snapshot_at)}` : 'No snapshot timestamp reported'}</span>
          </>
        }
        actions={
          <Button variant="outline" size="sm" onClick={() => void handleExport()}>
            <Download className="mr-2 h-4 w-4" /> Export CSV
          </Button>
        }
      />

      <Card className="mb-4">
        <CardContent className="pt-6">
          <div className="flex flex-col gap-3 xl:flex-row xl:items-center">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                aria-label="Search services"
                placeholder="Search services..."
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                className="pl-9"
              />
            </div>
            <Select value={agentId} onValueChange={setAgentId}>
              <SelectTrigger className="xl:w-56" aria-label="Filter by endpoint">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All endpoints</SelectItem>
                {(agentsQuery.data ?? []).map((agent) => (
                  <SelectItem key={agent.id} value={agent.id}>
                    {agent.hostname} ({agent.status})
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={status} onValueChange={setStatus}>
              <SelectTrigger className="xl:w-40" aria-label="Filter by service state">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All states</SelectItem>
                <SelectItem value="RUNNING">Running</SelectItem>
                <SelectItem value="STOPPED">Stopped</SelectItem>
                <SelectItem value="PAUSED">Paused</SelectItem>
              </SelectContent>
            </Select>
            <Select value={startType} onValueChange={setStartType}>
              <SelectTrigger className="xl:w-40" aria-label="Filter by startup type">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All startup types</SelectItem>
                <SelectItem value="AUTO">Automatic</SelectItem>
                <SelectItem value="DELAYED_AUTO">Delayed auto</SelectItem>
                <SelectItem value="MANUAL">Manual</SelectItem>
                <SelectItem value="DISABLED">Disabled</SelectItem>
              </SelectContent>
            </Select>
            <Button variant="outline" onClick={clearFilters}>
              <FilterX className="mr-2 h-4 w-4" /> Clear Filters
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <CardTitle className="text-base">Current services {result ? `(${result.total})` : ''}</CardTitle>
            <div className="flex flex-wrap items-center gap-2">
              <Button variant="outline" size="sm" disabled={servicesQuery.isFetching}
                onClick={() => void servicesQuery.refetch()}>
                {servicesQuery.isFetching ? 'Refreshing…' : 'Refresh'}
              </Button>
              <Select value={sort} onValueChange={(value) => {
                setSort(value as SortKey)
                setOrder(['name', 'status', 'start_type'].includes(value) ? 'asc' : 'desc')
              }}>
                <SelectTrigger className="w-44" aria-label="Sort services">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="changed_at">Recent changes</SelectItem>
                  <SelectItem value="name">Service name</SelectItem>
                  <SelectItem value="status">State</SelectItem>
                  <SelectItem value="start_type">Startup type</SelectItem>
                  <SelectItem value="collected_at">Collection time</SelectItem>
                </SelectContent>
              </Select>
              <Button variant="outline" size="icon" aria-label="Toggle sort order" onClick={() => setOrder((current) => (current === 'asc' ? 'desc' : 'asc'))}>
                {order === 'asc' ? <ArrowUp className="h-4 w-4" /> : <ArrowDown className="h-4 w-4" />}
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {isQueryPaused({ data: servicesQuery.data, fetchStatus: servicesQuery.fetchStatus }) ? (
            <ApiPendingState resource="services" onRetry={() => void servicesQuery.refetch()} />
          ) : servicesQuery.isLoading ? (
            <LoadingState label="Loading service telemetry…" />
          ) : servicesQuery.isError ? (
            <ApiErrorState error={servicesQuery.error} resource="services" onRetry={() => void servicesQuery.refetch()} />
          ) : (
            <>
              <StaleBanner isStale={result?.is_stale} staleAgents={result?.stale_agents} snapshotAt={result?.snapshot_at} label="service" />
              {services.length === 0 ? (
                <EmptyState
                  icon={<ServerCog className="h-10 w-10" />}
                  title={result?.is_stale ? 'Service data is unavailable' : 'No services match the current filters.'}
                  description={
                    result?.is_stale
                      ? 'No endpoint has reported service telemetry inside the backend freshness window.'
                      : 'Adjust the search, endpoint, state or startup filter.'
                  }
                />
              ) : (
                <>
                  <div className="table-container">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>
                            <button type="button" className="inline-flex items-center gap-1" onClick={() => handleSort('name')}>
                              Service Name {sortIcon('name')}
                            </button>
                          </TableHead>
                          <TableHead>Endpoint</TableHead>
                          <TableHead>
                            <button type="button" className="inline-flex items-center gap-1" onClick={() => handleSort('status')}>
                              State {sortIcon('status')}
                            </button>
                          </TableHead>
                          <TableHead>
                            <button type="button" className="inline-flex items-center gap-1" onClick={() => handleSort('start_type')}>
                              Startup {sortIcon('start_type')}
                            </button>
                          </TableHead>
                          <TableHead>{sort === 'changed_at' ? 'Change observed (15 min)' : 'Collected'}</TableHead>
                          <TableHead>Account</TableHead>
                          <TableHead>Executable</TableHead>
                          <TableHead className="text-right">Details</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {services.map((service) => {
                          const indicators = securityIndicators(service)
                          return (
                            <TableRow key={service.id}>
                              <TableCell className="max-w-[240px]">
                                <Link to={serviceLink(service.agent_id, service.name)} className="font-medium hover:text-primary hover:underline">
                                  {service.name}
                                </Link>
                                <p className="truncate text-xs text-muted-foreground" title={service.display_name ?? undefined}>
                                  {service.display_name ?? '—'}
                                </p>
                              </TableCell>
                              <TableCell className="font-mono text-xs">{service.agent_hostname ?? service.agent_id.slice(0, 8)}</TableCell>
                              <TableCell>
                                <ServiceStatusBadge status={service.status} />
                              </TableCell>
                              <TableCell>
                                <Badge className="badge-info">{service.start_type}</Badge>
                              </TableCell>
                              <TableCell className="whitespace-nowrap text-xs">
                                {sort === 'changed_at'
                                  ? (service.changed_at ? formatDate(service.changed_at) : '—')
                                  : formatDate(service.collected_at)}
                              </TableCell>
                              <TableCell className="max-w-[160px] truncate text-sm" title={service.account ?? undefined}>
                                {service.account ?? '—'}
                              </TableCell>
                              <TableCell className="max-w-[320px]">
                                <code className="block truncate text-xs text-muted-foreground" title={service.binary_path ?? undefined}>
                                  {service.binary_path ?? '—'}
                                </code>
                                {indicators.length > 0 && (
                                  <span className="mt-1 flex items-center gap-1 text-[11px] text-amber-600 dark:text-amber-400">
                                    <ShieldAlert className="h-3 w-3" /> {indicators[0]}
                                  </span>
                                )}
                              </TableCell>
                              <TableCell className="text-right">
                                <Button asChild variant="ghost" size="sm">
                                  <Link to={serviceLink(service.agent_id, service.name)}>Inspect</Link>
                                </Button>
                              </TableCell>
                            </TableRow>
                          )
                        })}
                      </TableBody>
                    </Table>
                  </div>
                  <div className="mt-4 flex flex-col gap-3 text-sm text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
                    <p>
                      Showing {(page - 1) * pageSize + 1}–{Math.min(page * pageSize, result?.total ?? 0)} of {result?.total ?? 0}
                      {servicesQuery.isFetching && ' · refreshing…'}
                    </p>
                    <div className="flex items-center gap-2">
                      <Button variant="outline" size="sm" onClick={() => setPage((value) => Math.max(1, value - 1))} disabled={page === 1 || servicesQuery.isFetching}>
                        Previous
                      </Button>
                      <span className="text-xs">Page {page} of {result?.total_pages ?? 1}</span>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setPage((value) => value + 1)}
                        disabled={page >= (result?.total_pages ?? 1) || servicesQuery.isFetching}
                      >
                        Next
                      </Button>
                    </div>
                  </div>
                </>
              )}
            </>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

export default ServicesPage