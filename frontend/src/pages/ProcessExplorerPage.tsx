import { useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { ChevronDown, ChevronUp, Copy, Download, FilterX, GitBranch, Search, X } from 'lucide-react'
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@components/ui/tabs'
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
  num_threads: number | null
  num_handles: number | null
  memory_rss_mb: number | null
  connections: Array<Record<string, string>> | null
  exe_sha256: string | null
  integrity_level: string | null
  status?: string | null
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

type SortKey = 'collected_at' | 'pid' | 'name' | 'cpu_percent' | 'memory_percent'

export function ProcessExplorerPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const [search, setSearch] = useState('')
  const [username, setUsername] = useState('')
  const [agentId, setAgentId] = useState(searchParams.get('agent_id') ?? 'all')
  const [sort, setSort] = useState<SortKey>('name')
  const [order, setOrder] = useState<'asc' | 'desc'>('asc')
  const [page, setPage] = useState(1)
  const [selectedId, setSelectedId] = useState<string | null>(searchParams.get('process'))
  const pageSize = 100

  const listQuery = useQuery<ProcessListResponse>({
    queryKey: ['process-explorer', 'list', page, pageSize, sort, order, agentId, username, search.trim()],
    queryFn: async () => {
      const params = new URLSearchParams({ page: String(page), limit: String(pageSize), sort, order })
      if (agentId !== 'all') params.set('agent_id', agentId)
      if (username.trim()) params.set('username', username.trim())
      if (search.trim()) params.set('search', search.trim())
      return (await api.get(`/api/v1/telemetry/processes?${params.toString()}`)).data
    },
    placeholderData: (previous) => previous,
    refetchInterval: 30_000,
  })

  const agentsQuery = useQuery({
    queryKey: ['agents', 'explorer-filter'],
    queryFn: async () => asArray<{ id: string; hostname: string; status: string }>((await api.get('/api/v1/agents?limit=200&sort=hostname&order=asc')).data),
    staleTime: 60_000,
  })

  const selectedQuery = useQuery<ProcessTelemetry>({
    queryKey: ['process', 'detail', selectedId],
    queryFn: async () => (await api.get(`/api/v1/telemetry/processes/${selectedId}`)).data,
    enabled: Boolean(selectedId),
    retry: 1,
  })

  const processes = useMemo(() => listQuery.data?.data ?? [], [listQuery.data])
  const selected = selectedQuery.data ?? processes.find((process) => process.id === selectedId) ?? null

  useEffect(() => {
    const next = new URLSearchParams()
    if (selectedId) next.set('process', selectedId)
    if (agentId !== 'all') next.set('agent_id', agentId)
    setSearchParams(next, { replace: true })
  }, [selectedId, agentId, setSearchParams])

  useEffect(() => setPage(1), [agentId, username, search, sort, order])

  // Parent and child candidates come from the same current snapshot.
  const parent = useMemo(
    () => (selected ? processes.find((process) => process.agent_id === selected.agent_id && process.pid === selected.ppid) ?? null : null),
    [processes, selected],
  )
  const children = useMemo(
    () => (selected ? processes.filter((process) => process.agent_id === selected.agent_id && process.ppid === selected.pid && process.id !== selected.id) : []),
    [processes, selected],
  )
  const sameName = useMemo(
    () => (selected ? processes.filter((process) => process.name === selected.name && process.id !== selected.id) : []),
    [processes, selected],
  )

  const handleSort = (column: SortKey) => {
    if (sort === column) setOrder((current) => (current === 'asc' ? 'desc' : 'asc'))
    else {
      setSort(column)
      setOrder(column === 'name' ? 'asc' : 'desc')
    }
  }

  const handleExport = async () => {
    try {
      await downloadApiFile('/api/v1/telemetry/processes/export', 'sentinelwatch-processes.csv')
      toast.success('Process export downloaded')
    } catch (error) {
      toast.error(getApiError(error))
    }
  }

  const result = listQuery.data
  const sortIcon = (column: SortKey) =>
    sort === column ? (
      order === 'asc' ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />
    ) : null

  return (
    <div>
      <PageHeader
        title="Process Explorer"
        description="Inspect process execution context and parent/child relationships within the current telemetry snapshot."
        meta={
          <>
            <span>{result?.snapshot_at ? `Snapshot ${formatRelative(result.snapshot_at)}` : 'No snapshot timestamp'}</span>
            <span aria-hidden="true">·</span>
            <span>{result ? `${result.total} current processes` : 'Loading'}</span>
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
              <Input aria-label="Search processes" placeholder="Search name, executable or command line…" value={search} onChange={(event) => setSearch(event.target.value)} className="pl-9" />
            </div>
            <Input aria-label="Filter by username" placeholder="Filter by user…" value={username} onChange={(event) => setUsername(event.target.value)} className="lg:w-52" />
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
            <Button
              variant="outline"
              onClick={() => {
                setSearch('')
                setUsername('')
                setAgentId('all')
              }}
            >
              <FilterX className="mr-2 h-4 w-4" /> Clear
            </Button>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-4 xl:grid-cols-5">
        <Card className="xl:col-span-2">
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="text-base">Process list</CardTitle>
              <Select value={sort} onValueChange={(value) => setSort(value as SortKey)}>
                <SelectTrigger className="w-36" aria-label="Sort processes">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="name">Name</SelectItem>
                  <SelectItem value="pid">PID</SelectItem>
                  <SelectItem value="cpu_percent">CPU</SelectItem>
                  <SelectItem value="memory_percent">Memory</SelectItem>
                  <SelectItem value="collected_at">Collected</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </CardHeader>
          <CardContent>
            {listQuery.isLoading ? (
              <LoadingState label="Loading processes…" />
            ) : isQueryPaused({ data: listQuery.data, fetchStatus: listQuery.fetchStatus }) ? (
              <ApiPendingState resource="processes" onRetry={() => void listQuery.refetch()} />
            ) : listQuery.isError ? (
              <ApiErrorState error={listQuery.error} resource="processes" onRetry={() => void listQuery.refetch()} />
            ) : (
              <>
                <StaleBanner isStale={result?.is_stale} staleAgents={result?.stale_agents} snapshotAt={result?.snapshot_at} label="process" />
                {processes.length === 0 ? (
                  <EmptyState title="No processes found" description="Adjust the filters or wait for fresh telemetry." />
                ) : (
                  <div className="max-h-[640px] overflow-y-auto scrollbar-thin">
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
                              Name {sortIcon('name')}
                            </button>
                          </TableHead>
                          <TableHead>User</TableHead>
                          <TableHead className="text-right">
                            <button type="button" className="inline-flex items-center gap-1" onClick={() => handleSort('cpu_percent')}>
                              CPU {sortIcon('cpu_percent')}
                            </button>
                          </TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {processes.map((process) => (
                          <TableRow
                            key={process.id}
                            className={`cursor-pointer ${selectedId === process.id ? 'bg-primary/10' : ''}`}
                            onClick={() => setSelectedId(process.id)}
                          >
                            <TableCell className="font-mono text-xs">{process.pid}</TableCell>
                            <TableCell>
                              <span className="block max-w-[180px] truncate font-medium">{process.name}</span>
                              <span className="block max-w-[180px] truncate text-[11px] text-muted-foreground">
                                {process.agent_hostname ?? process.agent_id.slice(0, 8)}
                              </span>
                            </TableCell>
                            <TableCell className="max-w-[110px] truncate text-xs text-muted-foreground" title={process.username ?? undefined}>
                              {process.username ?? '—'}
                            </TableCell>
                            <TableCell className="text-right text-xs">{typeof process.cpu_percent === 'number' ? `${process.cpu_percent.toFixed(1)}%` : '—'}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                )}
                {processes.length > 0 && (
                  <div className="mt-3 flex items-center justify-between text-xs text-muted-foreground">
                    <span>
                      Page {page} of {result?.total_pages ?? 1}
                    </span>
                    <div className="flex gap-1">
                      <Button variant="outline" size="sm" onClick={() => setPage((value) => Math.max(1, value - 1))} disabled={page === 1}>
                        Previous
                      </Button>
                      <Button variant="outline" size="sm" onClick={() => setPage((value) => value + 1)} disabled={page >= (result?.total_pages ?? 1)}>
                        Next
                      </Button>
                    </div>
                  </div>
                )}
              </>
            )}
          </CardContent>
        </Card>

        <Card className="xl:col-span-3">
          <CardHeader>
            <CardTitle className="flex items-center justify-between text-base">
              <span>Process detail</span>
              {selected && (
                <Button variant="ghost" size="icon" aria-label="Clear selection" onClick={() => setSelectedId(null)}>
                  <X className="h-4 w-4" />
                </Button>
              )}
            </CardTitle>
          </CardHeader>
          <CardContent>
            {!selectedId ? (
              <EmptyState
                icon={<GitBranch className="h-10 w-10" />}
                title="Select a process"
                description="Choose a process from the current snapshot to inspect its execution context, parent, children, network connections and hash."
              />
            ) : selectedQuery.isLoading && !selected ? (
              <LoadingState label="Loading process detail…" />
            ) : isQueryPaused({ data: selectedQuery.data, fetchStatus: selectedQuery.fetchStatus }) && !selected ? (
              <ApiPendingState resource="process detail" onRetry={() => void selectedQuery.refetch()} />
            ) : selectedQuery.isError && !selected ? (
              <ApiErrorState error={selectedQuery.error} resource="process detail" onRetry={() => void selectedQuery.refetch()} />
            ) : !selected ? (
              <EmptyState title="Process not found" description="This process telemetry record is no longer available." />
            ) : (
              <Tabs defaultValue="context">
                <TabsList className="flex h-auto w-full flex-wrap justify-start gap-1">
                  <TabsTrigger value="context">Context</TabsTrigger>
                  <TabsTrigger value="relationships">Relationships</TabsTrigger>
                  <TabsTrigger value="network">Network</TabsTrigger>
                  <TabsTrigger value="hashes">Hashes</TabsTrigger>
                </TabsList>

                <TabsContent value="context" className="space-y-4 pt-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-lg font-semibold">{selected.name}</h3>
                    <Badge className="badge-info">PID {selected.pid}</Badge>
                    {selected.status && <Badge className="badge-info">{selected.status}</Badge>}
                    {selected.integrity_level && <Badge className="badge-info">{selected.integrity_level}</Badge>}
                  </div>
                  <dl className="grid gap-4 sm:grid-cols-2">
                    <Detail label="Endpoint">{selected.agent_hostname ?? selected.agent_id}</Detail>
                    <Detail label="Parent PID">{selected.ppid}</Detail>
                    <Detail label="Username">{selected.username ?? 'Not reported'}</Detail>
                    <Detail label="Process start">{formatDate(selected.create_time)}</Detail>
                    <Detail label="First observed">{formatDate(selected.observed_at)}</Detail>
                    <Detail label="Last collected">{formatDate(selected.collected_at)}</Detail>
                    <Detail label="CPU / memory">
                      {typeof selected.cpu_percent === 'number' ? `${selected.cpu_percent.toFixed(1)}%` : '—'} /{' '}
                      {typeof selected.memory_rss_mb === 'number' ? `${selected.memory_rss_mb.toFixed(1)} MB` : '—'}
                      {typeof selected.memory_percent === 'number' ? ` (${selected.memory_percent.toFixed(1)}%)` : ''}
                    </Detail>
                    <Detail label="Threads / handles">
                      {selected.num_threads ?? '—'} / {selected.num_handles ?? '—'}
                    </Detail>
                    <Detail label="Executable path" wide>
                      <code className="break-all rounded bg-muted px-2 py-1 font-mono text-xs">{selected.exe ?? 'Not reported'}</code>
                    </Detail>
                    <Detail label="Command line" wide>
                      <code className="block max-h-32 overflow-auto whitespace-pre-wrap break-all rounded bg-muted p-2 font-mono text-xs">
                        {selected.cmdline ?? 'Not reported'}
                      </code>
                    </Detail>
                    <Detail label="SHA-256" wide>
                      <code className="break-all font-mono text-xs">{selected.exe_sha256 ?? 'Not collected'}</code>
                    </Detail>
                  </dl>
                  <div className="rounded-md border bg-muted/30 p-3 text-xs text-muted-foreground">
                    Process telemetry is observational. An unusual name, path or parent is not by itself evidence of malicious behaviour.
                    Confirm with detection alerts, file signature data and endpoint context.
                  </div>
                </TabsContent>

                <TabsContent value="relationships" className="space-y-4 pt-4">
                  <div>
                    <h4 className="mb-2 text-sm font-semibold">Parent process</h4>
                    {parent ? (
                      <button
                        type="button"
                        onClick={() => setSelectedId(parent.id)}
                        className="flex w-full items-center gap-3 rounded-md border p-3 text-left transition-colors hover:bg-accent"
                      >
                        <Badge className="badge-info">PID {parent.pid}</Badge>
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-sm font-medium">{parent.name}</span>
                          <span className="block truncate text-xs text-muted-foreground">{parent.exe ?? 'No executable path'}</span>
                        </span>
                      </button>
                    ) : (
                      <p className="rounded-md border border-dashed p-3 text-sm text-muted-foreground">
                        Parent PID {selected.ppid} is not present in this snapshot. It may have exited, or it may belong to a process outside the
                        current collection window.
                      </p>
                    )}
                  </div>

                  <div>
                    <h4 className="mb-2 text-sm font-semibold">Child processes ({children.length})</h4>
                    {children.length === 0 ? (
                      <p className="rounded-md border border-dashed p-3 text-sm text-muted-foreground">No direct children in the current snapshot.</p>
                    ) : (
                      <div className="space-y-2">
                        {children.map((child) => (
                          <button
                            key={child.id}
                            type="button"
                            onClick={() => setSelectedId(child.id)}
                            className="flex w-full items-center gap-3 rounded-md border p-3 text-left transition-colors hover:bg-accent"
                          >
                            <Badge className="badge-info">PID {child.pid}</Badge>
                            <span className="min-w-0 flex-1">
                              <span className="block truncate text-sm font-medium">{child.name}</span>
                              <span className="block truncate text-xs text-muted-foreground">{child.cmdline ?? child.exe ?? '—'}</span>
                            </span>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>

                  <div>
                    <h4 className="mb-2 text-sm font-semibold">Other instances of {selected.name}</h4>
                    {sameName.length === 0 ? (
                      <p className="rounded-md border border-dashed p-3 text-sm text-muted-foreground">No other instance in the current snapshot.</p>
                    ) : (
                      <div className="flex flex-wrap gap-2">
                        {sameName.slice(0, 20).map((process) => (
                          <Button key={process.id} variant="outline" size="sm" onClick={() => setSelectedId(process.id)}>
                            PID {process.pid} · {process.agent_hostname ?? 'endpoint'}
                          </Button>
                        ))}
                      </div>
                    )}
                  </div>

                  <p className="text-xs text-muted-foreground">
                    Relationships are matched on PPID within the same endpoint's current snapshot. The backend's process-tree endpoint does not
                    return hierarchy records, so no historical tree is implied.
                  </p>
                </TabsContent>

                <TabsContent value="network" className="pt-4">
                  {selected.connections && selected.connections.length > 0 ? (
                    <div className="table-container">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>Local</TableHead>
                            <TableHead>Remote</TableHead>
                            <TableHead>Status</TableHead>
                            <TableHead>Protocol</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {selected.connections.map((connection, index) => (
                            <TableRow key={index}>
                              <TableCell className="font-mono text-xs">{connection.local_address ?? '—'}</TableCell>
                              <TableCell className="font-mono text-xs">{connection.remote_address ?? '—'}</TableCell>
                              <TableCell>
                                <Badge className="badge-info">{connection.status ?? 'UNKNOWN'}</Badge>
                              </TableCell>
                              <TableCell className="text-xs">{connection.protocol ?? connection.type ?? '—'}</TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </div>
                  ) : (
                    <EmptyState title="No network connections captured" description="This process had no connection records in the collected telemetry." />
                  )}
                </TabsContent>

                <TabsContent value="hashes" className="space-y-3 pt-4">
                  {selected.exe_sha256 ? (
                    <div className="flex items-start gap-3 rounded-md border p-3">
                      <Badge className="badge-info">SHA-256</Badge>
                      <code className="min-w-0 flex-1 break-all font-mono text-xs">{selected.exe_sha256}</code>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-7 w-7"
                        aria-label="Copy SHA-256"
                        onClick={() => {
                          void navigator.clipboard
                            .writeText(selected.exe_sha256!)
                            .then(() => toast.success('Hash copied'))
                            .catch(() => toast.error('Clipboard access is unavailable'))
                        }}
                      >
                        <Copy className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  ) : (
                    <EmptyState title="No file hash collected" description="The agent did not report a SHA-256 hash for this executable." />
                  )}
                  <div className="rounded-md border bg-muted/30 p-3 text-xs text-muted-foreground">
                    The telemetry API does not include Authenticode signer information for processes. Signature status is intentionally not shown as
                    a known value.
                  </div>
                </TabsContent>
              </Tabs>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  )
}

function Detail({ label, children, wide }: { label: string; children: React.ReactNode; wide?: boolean }) {
  return (
    <div className={wide ? 'sm:col-span-2' : undefined}>
      <dt className="text-xs font-medium uppercase tracking-wide text-muted-foreground">{label}</dt>
      <dd className="mt-1 break-words text-sm">{children}</dd>
    </div>
  )
}

export default ProcessExplorerPage