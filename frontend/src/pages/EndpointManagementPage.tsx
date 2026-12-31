import { useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronRight,
  Server,
  ShieldAlert,
} from 'lucide-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import api from '@lib/api'
import { formatDate, formatNumber, formatRelative, toPageResult } from '@lib/api-contracts'
import { Card, CardContent, CardHeader, CardTitle } from '@components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@components/ui/table'
import { Input } from '@components/ui/input'
import { Button } from '@components/ui/button'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@components/ui/select'
import { PageHeader } from '@components/PageHeader'
import { EndpointStatusBadge } from '@components/StatusBadge'
import { EmptyState, LoadingState } from '@components/ui/states'
import { ApiErrorState, ApiPendingState } from '@components/ApiState'
import { isQueryPaused, useEndpointStale } from '@lib/queryState'
import { EnrollAgentHelp } from '@components/EnrollAgentHelp'
import { toast } from 'sonner'
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@components/ui/alert-dialog'

export interface Agent {
  id: string
  hostname: string
  machine_guid: string
  os_version: string
  agent_version: string
  ip_address: string | null
  status: string
  last_seen: string | null
  last_heartbeat: string | null
  config_version: number
  tags: string | null
  created_at: string
  updated_at: string
}

type SortKey = 'hostname' | 'last_seen' | 'status' | 'os_version'

function SortableHead({
  label,
  column,
  sort,
  order,
  onSort,
}: {
  label: string
  column: SortKey
  sort: SortKey
  order: 'asc' | 'desc'
  onSort: (column: SortKey) => void
}) {
  const active = sort === column
  return (
    <TableHead>
      <button
        type="button"
        onClick={() => onSort(column)}
        className="inline-flex items-center gap-1 font-medium hover:text-foreground"
        aria-label={`Sort by ${label}`}
      >
        {label}
        {active ? (
          order === 'asc' ? <ArrowUp className="h-3.5 w-3.5" /> : <ArrowDown className="h-3.5 w-3.5" />
        ) : (
          <ArrowUpDown className="h-3.5 w-3.5 opacity-40" />
        )}
      </button>
    </TableHead>
  )
}

export function EndpointManagementPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const [search, setSearch] = useState(searchParams.get('search') ?? '')
  const [statusFilter, setStatusFilter] = useState(searchParams.get('status') ?? 'all')
  const [sort, setSort] = useState<SortKey>('last_seen')
  const [order, setOrder] = useState<'asc' | 'desc'>('desc')
  const [page, setPage] = useState(1)
  const [agentToUnenroll, setAgentToUnenroll] = useState<Agent | null>(null)
  const queryClient = useQueryClient()
  const pageSize = 25

  // Keep shareable query-string links working without re-fetching on every keystroke.
  useEffect(() => {
    const timer = window.setTimeout(() => {
      const next = new URLSearchParams()
      if (search.trim()) next.set('search', search.trim())
      if (statusFilter !== 'all') next.set('status', statusFilter)
      setSearchParams(next, { replace: true })
    }, 300)
    return () => window.clearTimeout(timer)
  }, [search, statusFilter, setSearchParams])

  useEffect(() => setPage(1), [search, statusFilter, sort, order])

  const agentsQuery = useQuery({
    queryKey: ['agents', 'inventory', page, pageSize, search.trim(), statusFilter, sort, order],
    queryFn: async () => {
      const params = new URLSearchParams({
        page: String(page),
        limit: String(pageSize),
        sort,
        order,
      })
      if (search.trim()) params.set('search', search.trim())
      if (statusFilter !== 'all') params.set('status', statusFilter)
      const payload = (await api.get(`/api/v1/agents?${params.toString()}`)).data
      if (payload === undefined) throw new Error('Unexpected endpoint inventory response')
      if (payload === null) return null
      return toPageResult<Agent>(payload, page, pageSize)
    },
    placeholderData: (previous) => previous,
    refetchInterval: 30_000,
  })

  const unenrollMutation = useMutation({
    mutationFn: async (agentId: string) => api.delete(`/api/v1/agents/${agentId}`),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['agents'] })
      setAgentToUnenroll(null)
      toast.success('Endpoint unenrolled')
    },
    onError: () => toast.error('Unable to unenroll endpoint. Check your access and try again.'),
  })

  const staleEndpoints = useEndpointStale(agentsQuery)
  const result = agentsQuery.data
  const agents = useMemo(() => result?.data ?? [], [result])

  const handleSort = (column: SortKey) => {
    if (sort === column) setOrder((current) => (current === 'asc' ? 'desc' : 'asc'))
    else {
      setSort(column)
      setOrder(column === 'hostname' ? 'asc' : 'desc')
    }
  }

  const totalLabel = result?.total !== null && result?.total !== undefined ? formatNumber(result.total) : `${agents.length}+`

  return (
    <div>
      <PageHeader
        title="Endpoints"
        description="Enrolled Windows endpoints, agent connectivity and last-seen telemetry."
        meta={
          <>
            <span>Connectivity is derived from agent heartbeats</span>
            <span aria-hidden="true">·</span>
            <span>Refreshes every 30 seconds</span>
          </>
        }
        actions={<EnrollAgentHelp />}
      />

      <Card>
        <CardHeader>
          <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
            <CardTitle className="text-base">Endpoint inventory ({totalLabel})</CardTitle>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-full sm:w-72">
                <Server className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  aria-label="Search endpoints"
                  placeholder="Search hostname…"
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                  className="pl-9"
                />
              </div>
              <Select value={statusFilter} onValueChange={setStatusFilter}>
                <SelectTrigger className="w-44" aria-label="Filter by connectivity">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All connectivity</SelectItem>
                  <SelectItem value="online">Online</SelectItem>
                  <SelectItem value="degraded">Degraded</SelectItem>
                  <SelectItem value="offline">Offline</SelectItem>
                  <SelectItem value="pending">Pending</SelectItem>
                  <SelectItem value="unknown">Unknown</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {isQueryPaused({ data: agentsQuery.data, fetchStatus: agentsQuery.fetchStatus }) || agentsQuery.data === null ? (
            <ApiPendingState resource="endpoint inventory" onRetry={() => void agentsQuery.refetch()} />
          ) : agentsQuery.isLoading ? (
            <LoadingState label="Loading endpoint inventory…" />
          ) : agentsQuery.isError ? (
            <ApiErrorState error={agentsQuery.error} resource="agents" onRetry={() => void agentsQuery.refetch()} />
          ) : agents.length === 0 ? (
            <EmptyState
              icon={<Server className="h-10 w-10" />}
              title={search || statusFilter !== 'all' ? 'No endpoints match these filters' : 'No endpoints enrolled'}
              description={
                search || statusFilter !== 'all'
                  ? 'Adjust the search term or connectivity filter to see more of the inventory.'
                  : 'Install the SentinelWatch Windows agent and enroll it with a valid token. Endpoint records appear here after registration.'
              }
              action={!search && statusFilter === 'all' ? <EnrollAgentHelp /> : undefined}
            />
          ) : (
            <>
              <div className="table-container">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <SortableHead label="Hostname" column="hostname" sort={sort} order={order} onSort={handleSort} />
                      <TableHead>IP address</TableHead>
                      <SortableHead label="Operating system" column="os_version" sort={sort} order={order} onSort={handleSort} />
                      <TableHead>Agent</TableHead>
                      <SortableHead label="Connectivity" column="status" sort={sort} order={order} onSort={handleSort} />
                      <SortableHead label="Last seen" column="last_seen" sort={sort} order={order} onSort={handleSort} />
                      <TableHead>Registered</TableHead>
                      <TableHead className="text-right">Details</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {agents.map((agent) => (
                      <TableRow key={agent.id}>
                        <TableCell>
                          <Link to={`/endpoints/${agent.id}`} className="font-medium hover:text-primary hover:underline">
                            {agent.hostname}
                          </Link>
                          <p className="font-mono text-[11px] text-muted-foreground">{agent.id.slice(0, 8)}…</p>
                        </TableCell>
                        <TableCell className="font-mono text-xs">{agent.ip_address ?? '—'}</TableCell>
                        <TableCell className="max-w-[240px]">
                          <span className="block truncate text-sm" title={agent.os_version}>
                            {agent.os_version}
                          </span>
                        </TableCell>
                        <TableCell className="font-mono text-xs">{agent.agent_version}</TableCell>
                        <TableCell>
                          {staleEndpoints || agentsQuery.isPlaceholderData ? 'Status unverified' : <EndpointStatusBadge status={agent.status} />}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-sm">
                          {agent.last_seen ? (
                            <span title={formatDate(agent.last_seen)}>{formatRelative(agent.last_seen)}</span>
                          ) : (
                            <span className="text-muted-foreground">Never</span>
                          )}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-sm text-muted-foreground">
                          {formatDate(agent.created_at)}
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex justify-end gap-2">
                            <Button asChild variant="ghost" size="sm">
                              <Link to={`/endpoints/${agent.id}`} aria-label={`Open ${agent.hostname}`}>
                                Open <ChevronRight className="ml-1 h-4 w-4" />
                              </Link>
                            </Button>
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => setAgentToUnenroll(agent)}
                              disabled={unenrollMutation.isPending}
                              aria-label={`Unenroll ${agent.hostname}`}
                            >
                              Unenroll
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>

              <div className="mt-4 flex flex-col gap-3 text-sm text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
                <p>
                  {result?.total !== null && result?.total !== undefined
                    ? `Showing ${(page - 1) * pageSize + 1}–${Math.min(page * pageSize, result.total)} of ${formatNumber(result.total)} endpoints`
                    : `Showing ${agents.length} endpoints on this page`}
                  {agentsQuery.isFetching && ' · refreshing…'}
                </p>
                <div className="flex items-center gap-2">
                  <Button variant="outline" size="sm" onClick={() => setPage((value) => Math.max(1, value - 1))} disabled={!result?.hasPreviousPage || agentsQuery.isFetching}>
                    Previous
                  </Button>
                  <span className="px-1 text-xs">Page {page}{result?.totalPages ? ` of ${result.totalPages}` : ''}</span>
                  <Button variant="outline" size="sm" onClick={() => setPage((value) => value + 1)} disabled={!result?.hasNextPage || agentsQuery.isFetching}>
                    Next
                  </Button>
                </div>
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <AlertDialog
        open={agentToUnenroll !== null}
        onOpenChange={(open) => {
          if (!open && !unenrollMutation.isPending) setAgentToUnenroll(null)
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Unenroll this endpoint?</AlertDialogTitle>
            <AlertDialogDescription>
              {agentToUnenroll
                ? `Unenrolling ${agentToUnenroll.hostname} revokes its credentials and stops future data ingestion. Existing alerts and telemetry are retained.`
                : 'This revokes the endpoint credentials and stops future data ingestion.'}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={unenrollMutation.isPending} onClick={() => setAgentToUnenroll(null)}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              disabled={unenrollMutation.isPending}
              onClick={() => {
                if (agentToUnenroll) unenrollMutation.mutate(agentToUnenroll.id)
              }}
            >
              Unenroll endpoint
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {!agentsQuery.isLoading && !agentsQuery.isError && agents.length > 0 && (
        <div className="mt-4 flex items-start gap-2 rounded-md border bg-muted/30 p-3 text-xs text-muted-foreground">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <p>
            <strong className="font-medium text-foreground">Connectivity is not inferred from registration.</strong> Online means a heartbeat was
            received within three minutes. Degraded indicates impaired collection or a heartbeat aged three to fifteen minutes. New enrollments remain pending until the first heartbeat. Older
            heartbeats are shown as offline. Open an endpoint to inspect its reported health and telemetry.
          </p>
        </div>
      )}
    </div>
  )
}

export default EndpointManagementPage