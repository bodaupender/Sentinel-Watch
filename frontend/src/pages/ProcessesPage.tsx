import { useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { ArrowDown, ArrowUp, ArrowUpDown, Cpu, Download, FilterX, Search } from 'lucide-react'
import { useQuery } from '@tanstack/react-query'
import { toast } from 'sonner'
import api from '@lib/api'
import { downloadApiFile } from '@lib/download'
import { asArray, formatDate, formatRelative, getApiError } from '@lib/api-contracts'
import { Card, CardContent, CardHeader, CardTitle } from '@components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@components/ui/table'
import { Input } from '@components/ui/input'
import { Button } from '@components/ui/button'
import { Badge } from '@components/ui/badge'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@components/ui/select'
import { PageHeader } from '@components/PageHeader'
import { EmptyState, LoadingState, StaleBanner } from '@components/ui/states'
import { ApiErrorState, ApiPendingState } from '@components/ApiState'
import { isQueryPaused } from '@lib/queryState'

interface ProcessTelemetry {
  id: string
  agent_id: string
  agent_hostname: string | null
  collected_at: string
  observed_at: string | null
  terminated_at: string | null
  ingested_at: string | null
  sequence: number
  pid: number
  ppid: number
  name: string
  cmdline: string | null
  exe: string | null
  username: string | null
  create_time: string | null
  cpu_percent: number | null
  memory_percent: number | null
  memory_rss_mb: number | null
  num_threads: number | null
  num_handles: number | null
  status: string | null
  connections: Array<Record<string, string>> | null
  exe_sha256: string | null
  integrity_level: string | null
}

interface ProcessListResponse {
  data: ProcessTelemetry[]
  total: number
  page: number
  page_size: number
  total_pages: number
  snapshot_at?: string | null
  is_stale?: boolean
  reporting_agents?: number
  stale_agents?: number
}

type SortKey = 'create_time' | 'collected_at' | 'pid' | 'name' | 'cpu_percent' | 'memory_percent'

export function ProcessesPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const [sort, setSort] = useState<SortKey>('create_time')
  const [order, setOrder] = useState<'asc' | 'desc'>('desc')
  const [agentId, setAgentId] = useState(searchParams.get('agent_id') ?? 'all')
  const [username, setUsername] = useState('')
  const pageSize = 50

  useEffect(() => {
    const next = new URLSearchParams()
    if (agentId !== 'all') next.set('agent_id', agentId)
    setSearchParams(next, { replace: true })
  }, [agentId, setSearchParams])

  useEffect(() => setPage(1), [search, agentId, username, sort, order])

  const processesQuery = useQuery<ProcessListResponse>({
    queryKey: ['processes', 'list', page, pageSize, sort, order, agentId, username, search.trim()],
    queryFn: async () => {
      const params = new URLSearchParams({
        page: String(page),
        limit: String(pageSize),
        sort,
        order,
      })
      if (agentId !== 'all') params.set('agent_id', agentId)
      if (username.trim()) params.set('username', username.trim())
      if (search.trim()) params.set('search', search.trim())
      return (await api.get(`/api/v1/telemetry/processes?${params.toString()}`)).data
    },
    placeholderData: (previous) => previous,
    refetchInterval: 30_000,
  })

  const agentsQuery = useQuery({
    queryKey: ['agents', 'process-filter'],
    queryFn: async () => asArray<{ id: string; hostname: string; status: string }>((await api.get('/api/v1/agents?limit=200&sort=hostname&order=asc')).data),
    staleTime: 60_000,
  })

  const result = processesQuery.data
  const processes = useMemo(() => result?.data ?? [], [result])

  const handleSort = (column: SortKey) => {
    if (sort === column) setOrder((current) => (current === 'asc' ? 'desc' : 'asc'))
    else {
      setSort(column)
      setOrder(column === 'name' ? 'asc' : 'desc')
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
      await downloadApiFile('/api/v1/telemetry/processes/export', 'sentinelwatch-processes.csv')
      toast.success('Process export downloaded')
    } catch (error) {
      toast.error(getApiError(error))
    }
  }

  const clearFilters = () => {
    setSearch('')
    setUsername('')
    setAgentId('all')
  }

  return (
    <div>
      <PageHeader
        title="Processes"
        description="Current process telemetry from the latest reporting snapshot of each endpoint."
        meta={
          <>
            <span>Deduplicated by endpoint, PID and process start time</span>
            <span aria-hidden="true">·</span>
            <span>
              {result?.snapshot_at ? `Latest snapshot ${formatRelative(result.snapshot_at)} · ${formatDate(result.snapshot_at)}` : 'No snapshot timestamp reported'}
            </span>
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
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                aria-label="Search processes"
                placeholder="Search PID, name, path or command line…"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                className="pl-9"
              />
            </div>
            <Input
              aria-label="Filter by username"
              placeholder="Filter by user…"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              className="lg:w-52"
            />
            <Select value={agentId} onValueChange={setAgentId}>
              <SelectTrigger className="lg:w-56" aria-label="Filter by endpoint">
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
            <Button variant="outline" onClick={clearFilters}>
              <FilterX className="mr-2 h-4 w-4" /> Clear
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <CardTitle className="text-base">
              Current processes {result ? `(${result.total})` : ''}
            </CardTitle>
            <div className="flex flex-wrap items-center gap-2">
              <Button variant="outline" size="sm" disabled={processesQuery.isFetching}
                onClick={() => void processesQuery.refetch()}>
                {processesQuery.isFetching ? 'Refreshing…' : 'Refresh'}
              </Button>
              <Select value={sort} onValueChange={(value) => {
                setSort(value as SortKey)
                setOrder(['name', 'status', 'start_type'].includes(value) ? 'asc' : 'desc')
              }}>
                <SelectTrigger className="w-44" aria-label="Sort processes">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="create_time">Start time</SelectItem>
                  <SelectItem value="name">Process name</SelectItem>
                  <SelectItem value="pid">PID</SelectItem>
                  <SelectItem value="cpu_percent">CPU usage</SelectItem>
                  <SelectItem value="memory_percent">Memory usage</SelectItem>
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
          {processesQuery.isLoading ? (
            <LoadingState label="Loading process telemetry…" />
          ) : isQueryPaused({ data: processesQuery.data, fetchStatus: processesQuery.fetchStatus }) ? (
              <ApiPendingState resource="processes" onRetry={() => void processesQuery.refetch()} />
            ) : processesQuery.isError ? (
            <ApiErrorState error={processesQuery.error} resource="processes" onRetry={() => void processesQuery.refetch()} />
          ) : (
            <>
              <StaleBanner isStale={result?.is_stale} staleAgents={result?.stale_agents} snapshotAt={result?.snapshot_at} label="process" />
              {processes.length === 0 ? (
                <EmptyState
                  icon={<Cpu className="h-10 w-10" />}
                  title={result?.is_stale ? 'Process data is unavailable' : 'No processes match these filters'}
                  description={
                    result?.is_stale
                      ? 'No endpoint has reported process telemetry inside the backend freshness window. Reconnect an agent and wait for its next collection.'
                      : 'Only active processes from the latest snapshot are shown. Keep the process open and refresh after a new snapshot arrives.'
                  }
                />
              ) : (
                <>
                  <div className="table-container">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>
                            <button type="button" className="inline-flex items-center gap-1" onClick={() => handleSort('pid')}>
                              PID {sortIcon('pid')}
                            </button>
                          </TableHead>
                          <TableHead>
                            <button type="button" className="inline-flex items-center gap-1" onClick={() => handleSort('name')}>
                              Process {sortIcon('name')}
                            </button>
                          </TableHead>
                          <TableHead>Endpoint</TableHead>
                          <TableHead>
                            <button type="button" className="inline-flex items-center gap-1" onClick={() => handleSort('cpu_percent')}>
                              CPU {sortIcon('cpu_percent')}
                            </button>
                          </TableHead>
                          <TableHead>
                            <button type="button" className="inline-flex items-center gap-1" onClick={() => handleSort('memory_percent')}>
                              Memory {sortIcon('memory_percent')}
                            </button>
                          </TableHead>
                          <TableHead>User</TableHead>
                          <TableHead>
                            <button type="button" className="inline-flex items-center gap-1" onClick={() => handleSort('create_time')}>
                              Started {sortIcon('create_time')}
                            </button>
                          </TableHead>
                          <TableHead>Command line</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {processes.map((process) => (
                          <TableRow key={process.id}>
                            <TableCell className="font-mono text-xs">
                              {process.pid}
                              <span className="block text-muted-foreground">PPID {process.ppid}</span>
                            </TableCell>
                            <TableCell>
                              <Link to={`/process-explorer?process=${process.id}`} className="font-medium hover:text-primary hover:underline">
                                {process.name}
                              </Link>
                              {process.integrity_level && (
                                <Badge className="badge-info ml-2 align-middle">{process.integrity_level}</Badge>
                              )}
                            </TableCell>
                            <TableCell className="font-mono text-xs">{process.agent_hostname ?? process.agent_id.slice(0, 8)}</TableCell>
                            <TableCell className="text-sm">{typeof process.cpu_percent === 'number' ? `${process.cpu_percent.toFixed(1)}%` : '—'}</TableCell>
                            <TableCell className="text-sm">
                              {typeof process.memory_rss_mb === 'number' ? `${process.memory_rss_mb.toFixed(1)} MB` : '—'}
                              {typeof process.memory_percent === 'number' && (
                                <span className="block text-xs text-muted-foreground">{process.memory_percent.toFixed(1)}%</span>
                              )}
                            </TableCell>
                            <TableCell className="max-w-[160px] truncate text-sm" title={process.username ?? undefined}>
                              {process.username ?? '—'}
                            </TableCell>
                            <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                              {process.create_time ? formatDate(process.create_time) : '—'}
                            </TableCell>
                            <TableCell className="max-w-[340px]">
                              <code className="block truncate text-xs text-muted-foreground" title={process.cmdline ?? undefined}>
                                {process.cmdline ?? '—'}
                              </code>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                  <div className="mt-4 flex flex-col gap-3 text-sm text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
                    <p>
                      Showing {(page - 1) * pageSize + 1}–{Math.min(page * pageSize, result?.total ?? 0)} of {result?.total ?? 0}
                      {processesQuery.isFetching && ' · refreshing…'}
                    </p>
                    <div className="flex items-center gap-2">
                      <Button variant="outline" size="sm" onClick={() => setPage((value) => Math.max(1, value - 1))} disabled={page === 1 || processesQuery.isFetching}>
                        Previous
                      </Button>
                      <span className="text-xs">Page {page} of {result?.total_pages ?? 1}</span>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setPage((value) => value + 1)}
                        disabled={page >= (result?.total_pages ?? 1) || processesQuery.isFetching}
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

export default ProcessesPage