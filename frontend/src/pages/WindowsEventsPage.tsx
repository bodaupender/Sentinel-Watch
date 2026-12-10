import { useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { ArrowDown, ArrowUp, ArrowUpDown, Calendar, ChevronLeft, ChevronRight, FilterX, Search } from 'lucide-react'
import { useQuery } from '@tanstack/react-query'
import api from '@lib/api'
import { asArray, formatDate, isRecord } from '@lib/api-contracts'
import { Card, CardContent, CardHeader, CardTitle } from '@components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@components/ui/table'
import { Input } from '@components/ui/input'
import { Badge } from '@components/ui/badge'
import { Button } from '@components/ui/button'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@components/ui/select'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@components/ui/dialog'
import { PageHeader } from '@components/PageHeader'
import { EmptyState, LoadingState } from '@components/ui/states'
import { ApiErrorState, ApiPendingState } from '@components/ApiState'
import { isQueryPaused } from '@lib/queryState'

interface WindowsEvent {
  id: string
  agent_id: string
  agent_hostname: string | null
  collected_at: string
  sequence: number
  event_id: number
  record_id: number
  channel: string
  provider_name: string
  source: string
  level: string
  computer: string
  message: string
  raw_xml: string
  extracted: Record<string, unknown>
  event_timestamp: string
  user_sid: string
  user_name: string
  user_domain: string
  process_id: number
  process_name: string
  process_command_line: string
  parent_process_id: number
  parent_process_name: string
}

interface EventListResponse {
  data: WindowsEvent[]
  total: number
  page: number
  page_size: number
  total_pages: number
}

const CHANNELS = [
  { value: 'Security', label: 'Security' },
  { value: 'System', label: 'System' },
  { value: 'Application', label: 'Application' },
  { value: 'Microsoft-Windows-Sysmon/Operational', label: 'Sysmon' },
  { value: 'Microsoft-Windows-PowerShell/Operational', label: 'PowerShell' },
]

const LEVELS = ['critical', 'error', 'warning', 'information', 'verbose']

type SortKey = 'event_timestamp' | 'event_id' | 'channel' | 'level'

function LevelBadge({ level }: { level: string }) {
  const key = level.toLowerCase()
  const className =
    key === 'critical' ? 'badge-critical' : key === 'error' ? 'badge-critical' : key === 'warning' ? 'badge-high' : key === 'information' ? 'badge-info' : 'badge-info'
  return <Badge className={className}>{level || 'Unknown'}</Badge>
}

function toStartOfDay(value: string): string | undefined {
  if (!value) return undefined
  const date = new Date(`${value}T00:00:00`)
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString()
}

function toEndOfDay(value: string): string | undefined {
  if (!value) return undefined
  const date = new Date(`${value}T23:59:59.999`)
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString()
}

export function WindowsEventsPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const [sort, setSort] = useState<SortKey>('event_timestamp')
  const [order, setOrder] = useState<'asc' | 'desc'>('desc')
  const [channel, setChannel] = useState('all')
  const [level, setLevel] = useState('all')
  const [eventId, setEventId] = useState('')
  const [agentId, setAgentId] = useState(searchParams.get('agent_id') ?? 'all')
  const [fromDate, setFromDate] = useState('')
  const [toDate, setToDate] = useState('')
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null)
  const pageSize = 50

  useEffect(() => {
    const next = new URLSearchParams()
    if (agentId !== 'all') next.set('agent_id', agentId)
    setSearchParams(next, { replace: true })
  }, [agentId, setSearchParams])

  useEffect(() => setPage(1), [search, channel, level, eventId, agentId, fromDate, toDate, sort, order])

  const eventsQuery = useQuery<EventListResponse>({
    queryKey: ['windows-events', 'list', page, pageSize, sort, order, channel, level, eventId, agentId, fromDate, toDate, search.trim()],
    queryFn: async () => {
      const params = new URLSearchParams({ page: String(page), limit: String(pageSize), sort, order })
      if (channel !== 'all') params.set('channel', channel)
      if (level !== 'all') params.set('level', level)
      if (eventId.trim()) params.set('event_id', eventId.trim())
      if (agentId !== 'all') params.set('agent_id', agentId)
      if (search.trim()) params.set('search', search.trim())
      const start = toStartOfDay(fromDate)
      const end = toEndOfDay(toDate)
      if (start) params.set('start_time', start)
      if (end) params.set('end_time', end)
      return (await api.get(`/api/v1/telemetry/events?${params.toString()}`)).data
    },
    placeholderData: (previous) => previous,
    refetchInterval: 30_000,
  })

  const agentsQuery = useQuery({
    queryKey: ['agents', 'event-filter'],
    queryFn: async () => asArray<{ id: string; hostname: string }>((await api.get('/api/v1/agents?limit=200&sort=hostname&order=asc')).data),
    staleTime: 60_000,
  })

  const selectedEvent = useMemo(
    () => eventsQuery.data?.data.find((event) => event.id === selectedEventId) ?? null,
    [eventsQuery.data, selectedEventId],
  )

  const eventDetailQuery = useQuery({
    queryKey: ['windows-events', 'detail', selectedEventId],
    queryFn: async () => (await api.get(`/api/v1/telemetry/events/${selectedEventId}`)).data,
    enabled: Boolean(selectedEventId),
    retry: 1,
  })

  const events = eventsQuery.data?.data ?? []
  const result = eventsQuery.data

  const handleSort = (column: SortKey) => {
    if (sort === column) setOrder((current) => (current === 'asc' ? 'desc' : 'asc'))
    else {
      setSort(column)
      setOrder(column === 'event_id' ? 'asc' : 'desc')
    }
  }

  const sortIcon = (column: SortKey) =>
    sort === column ? (
      order === 'asc' ? <ArrowUp className="h-3.5 w-3.5" /> : <ArrowDown className="h-3.5 w-3.5" />
    ) : (
      <ArrowUpDown className="h-3.5 w-3.5 opacity-40" />
    )

  const clearFilters = () => {
    setSearch('')
    setChannel('all')
    setLevel('all')
    setEventId('')
    setAgentId('all')
    setFromDate('')
    setToDate('')
  }

  const detail = eventDetailQuery.data
  const rawRecord: Record<string, unknown> = isRecord(detail) ? detail : {}

  return (
    <div>
      <PageHeader
        title="Windows Events"
        description="Search Windows event log records collected by enrolled agents."
        meta={
          <>
            <span>Event channel, ID and level are server-side filters</span>
            <span aria-hidden="true">·</span>
            <span>Refreshes every 30 seconds</span>
          </>
        }
      />

      <Card className="mb-4">
        <CardContent className="pt-6">
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-6">
            <div className="relative md:col-span-2">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input aria-label="Search events" placeholder="Search message, source or computer…" value={search} onChange={(event) => setSearch(event.target.value)} className="pl-9" />
            </div>
            <Select value={agentId} onValueChange={setAgentId}>
              <SelectTrigger aria-label="Filter by endpoint">
                <SelectValue placeholder="All endpoints" />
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
            <Select value={channel} onValueChange={setChannel}>
              <SelectTrigger aria-label="Filter by channel">
                <SelectValue placeholder="All channels" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All channels</SelectItem>
                {CHANNELS.map((item) => (
                  <SelectItem key={item.value} value={item.value}>
                    {item.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={level} onValueChange={setLevel}>
              <SelectTrigger aria-label="Filter by level">
                <SelectValue placeholder="All levels" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All levels</SelectItem>
                {LEVELS.map((item) => (
                  <SelectItem key={item} value={item} className="capitalize">
                    {item}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Input
              aria-label="Filter by event ID"
              inputMode="numeric"
              placeholder="Event ID"
              value={eventId}
              onChange={(event) => setEventId(event.target.value.replace(/\D/g, ''))}
            />
            <label className="relative">
              <span className="sr-only">From date</span>
              <Calendar className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input aria-label="From date" type="date" value={fromDate} onChange={(event) => setFromDate(event.target.value)} className="pl-9" />
            </label>
            <label className="relative">
              <span className="sr-only">To date</span>
              <Calendar className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input aria-label="To date" type="date" value={toDate} onChange={(event) => setToDate(event.target.value)} className="pl-9" />
            </label>
            <Button variant="outline" onClick={clearFilters}>
              <FilterX className="mr-2 h-4 w-4" /> Clear filters
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Event records {result ? `(${result.total})` : ''}</CardTitle>
        </CardHeader>
        <CardContent>
          {eventsQuery.isLoading ? (
            <LoadingState label="Loading Windows events…" />
          ) : isQueryPaused({ data: eventsQuery.data, fetchStatus: eventsQuery.fetchStatus }) ? (
            <ApiPendingState resource="Windows events" onRetry={() => void eventsQuery.refetch()} />
          ) : eventsQuery.isError ? (
            <ApiErrorState error={eventsQuery.error} resource="Windows events" onRetry={() => void eventsQuery.refetch()} />
          ) : events.length === 0 ? (
            <EmptyState
              title="No event records match"
              description={
                search || channel !== 'all' || level !== 'all' || eventId || agentId !== 'all' || fromDate || toDate
                  ? 'Adjust the filters or widen the date range. Some event channels depend on agent configuration and host audit policy.'
                  : 'No Windows event records have been collected yet. Verify agent event-log collection settings and host audit policy.'
              }
            />
          ) : (
            <>
              <div className="table-container">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>
                        <button type="button" className="inline-flex items-center gap-1" onClick={() => handleSort('event_timestamp')}>
                          Timestamp {sortIcon('event_timestamp')}
                        </button>
                      </TableHead>
                      <TableHead>
                        <button type="button" className="inline-flex items-center gap-1" onClick={() => handleSort('channel')}>
                          Channel {sortIcon('channel')}
                        </button>
                      </TableHead>
                      <TableHead>
                        <button type="button" className="inline-flex items-center gap-1" onClick={() => handleSort('event_id')}>
                          Event ID {sortIcon('event_id')}
                        </button>
                      </TableHead>
                      <TableHead>
                        <button type="button" className="inline-flex items-center gap-1" onClick={() => handleSort('level')}>
                          Level {sortIcon('level')}
                        </button>
                      </TableHead>
                      <TableHead>Endpoint</TableHead>
                      <TableHead>Provider</TableHead>
                      <TableHead>Message</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {events.map((event) => (
                      <TableRow key={event.id} className="cursor-pointer" onClick={() => setSelectedEventId(event.id)}>
                        <TableCell className="whitespace-nowrap font-mono text-xs">{formatDate(event.event_timestamp)}</TableCell>
                        <TableCell className="max-w-[180px]">
                          <span className="block truncate text-xs" title={event.channel}>
                            {event.channel || event.source}
                          </span>
                        </TableCell>
                        <TableCell className="font-mono text-xs">{event.event_id}</TableCell>
                        <TableCell>
                          <LevelBadge level={event.level} />
                        </TableCell>
                        <TableCell className="font-mono text-xs">{event.agent_hostname ?? event.computer ?? '—'}</TableCell>
                        <TableCell className="max-w-[180px]">
                          <span className="block truncate text-xs text-muted-foreground" title={event.provider_name}>
                            {event.provider_name || event.source || '—'}
                          </span>
                        </TableCell>
                        <TableCell className="max-w-[320px]">
                          <span className="block truncate text-xs text-muted-foreground" title={event.message}>
                            {event.message || 'No message recorded'}
                          </span>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              <div className="mt-4 flex flex-col gap-3 text-sm text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
                <p>
                  Showing {(page - 1) * pageSize + 1}–{Math.min(page * pageSize, result?.total ?? 0)} of {result?.total ?? 0}
                  {eventsQuery.isFetching && ' · refreshing…'}
                </p>
                <div className="flex items-center gap-2">
                  <Button variant="outline" size="sm" onClick={() => setPage((value) => Math.max(1, value - 1))} disabled={page === 1 || eventsQuery.isFetching}>
                    <ChevronLeft className="mr-1 h-4 w-4" /> Previous
                  </Button>
                  <span className="text-xs">Page {page} of {result?.total_pages ?? 1}</span>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => setPage((value) => value + 1)}
                    disabled={page >= (result?.total_pages ?? 1) || eventsQuery.isFetching}
                  >
                    Next <ChevronRight className="ml-1 h-4 w-4" />
                  </Button>
                </div>
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <Dialog open={Boolean(selectedEventId)} onOpenChange={(open) => !open && setSelectedEventId(null)}>
        <DialogContent className="max-h-[85vh] max-w-3xl overflow-y-auto">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              Event {selectedEvent?.event_id ?? (isRecord(rawRecord) && typeof rawRecord.event_id === 'number' ? rawRecord.event_id : '')}
              {selectedEvent && <LevelBadge level={selectedEvent.level} />}
            </DialogTitle>
            <DialogDescription>
              {selectedEvent?.channel ?? (typeof rawRecord.source === 'string' ? rawRecord.source : 'Windows event record')} ·{' '}
              {selectedEvent?.agent_hostname ?? selectedEvent?.computer ?? 'Unknown endpoint'}
            </DialogDescription>
          </DialogHeader>

          {eventDetailQuery.isLoading ? (
            <LoadingState label="Loading event detail…" />
          ) : isQueryPaused({ data: eventDetailQuery.data, fetchStatus: eventDetailQuery.fetchStatus }) ? (
            <ApiPendingState resource="event detail" onRetry={() => void eventDetailQuery.refetch()} />
          ) : eventDetailQuery.isError ? (
            <ApiErrorState error={eventDetailQuery.error} resource="event detail" onRetry={() => void eventDetailQuery.refetch()} />
          ) : (
            <div className="space-y-4">
              <dl className="grid gap-3 sm:grid-cols-2">
                <Detail label="Event timestamp">{formatDate(selectedEvent?.event_timestamp ?? (typeof rawRecord.event_timestamp === 'string' ? rawRecord.event_timestamp : null))}</Detail>
                <Detail label="Collected at">{formatDate(selectedEvent?.collected_at ?? (typeof rawRecord.collected_at === 'string' ? rawRecord.collected_at : null))}</Detail>
                <Detail label="Record ID">{selectedEvent?.record_id ?? (typeof rawRecord.record_id === 'number' ? rawRecord.record_id : '—')}</Detail>
                <Detail label="Provider">{selectedEvent?.provider_name ?? selectedEvent?.source ?? '—'}</Detail>
                <Detail label="Computer">{selectedEvent?.computer ?? (typeof rawRecord.computer === 'string' ? rawRecord.computer : '—')}</Detail>
                <Detail label="User">
                  {[selectedEvent?.user_domain, selectedEvent?.user_name].filter(Boolean).join('\\') || 'Not recorded'}
                </Detail>
                <Detail label="Process">
                  {selectedEvent?.process_name
                    ? `${selectedEvent.process_name} (PID ${selectedEvent.process_id})`
                    : 'Not recorded'}
                </Detail>
                <Detail label="Parent process">
                  {selectedEvent?.parent_process_name
                    ? `${selectedEvent.parent_process_name} (PID ${selectedEvent.parent_process_id})`
                    : 'Not recorded'}
                </Detail>
              </dl>

              <div>
                <h4 className="mb-1 text-xs font-medium uppercase tracking-wide text-muted-foreground">Message</h4>
                <p className="whitespace-pre-wrap rounded-md border bg-muted/30 p-3 text-sm">{selectedEvent?.message || 'No message recorded.'}</p>
              </div>

              {selectedEvent?.process_command_line && (
                <div>
                  <h4 className="mb-1 text-xs font-medium uppercase tracking-wide text-muted-foreground">Process command line</h4>
                  <code className="block whitespace-pre-wrap break-all rounded-md border bg-muted/30 p-3 font-mono text-xs">
                    {selectedEvent.process_command_line}
                  </code>
                </div>
              )}

              {selectedEvent?.extracted && Object.keys(selectedEvent.extracted).length > 0 && (
                <div>
                  <h4 className="mb-1 text-xs font-medium uppercase tracking-wide text-muted-foreground">Extracted fields</h4>
                  <div className="max-h-56 overflow-y-auto rounded-md border">
                    <Table>
                      <TableBody>
                        {Object.entries(selectedEvent.extracted).map(([key, value]) => (
                          <TableRow key={key}>
                            <TableCell className="w-1/3 font-mono text-xs">{key}</TableCell>
                            <TableCell className="break-all font-mono text-xs text-muted-foreground">
                              {typeof value === 'object' ? JSON.stringify(value) : String(value)}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                </div>
              )}

              {selectedEvent?.raw_xml && (
                <div>
                  <h4 className="mb-1 text-xs font-medium uppercase tracking-wide text-muted-foreground">Raw event XML</h4>
                  <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-md border bg-muted/30 p-3 font-mono text-[11px]">
                    {selectedEvent.raw_xml}
                  </pre>
                </div>
              )}

              {!selectedEvent && Object.keys(rawRecord).length > 0 && (
                <div>
                  <h4 className="mb-1 text-xs font-medium uppercase tracking-wide text-muted-foreground">Raw record</h4>
                  <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded-md border bg-muted/30 p-3 font-mono text-[11px]">
                    {JSON.stringify(rawRecord, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
  )
}

function Detail({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs font-medium uppercase tracking-wide text-muted-foreground">{label}</dt>
      <dd className="mt-1 break-words text-sm">{children}</dd>
    </div>
  )
}

export default WindowsEventsPage