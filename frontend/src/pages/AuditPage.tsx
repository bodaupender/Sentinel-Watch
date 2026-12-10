import { useEffect, useState } from 'react'
import { ChevronLeft, ChevronRight, Download, ScrollText, Search } from 'lucide-react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { toast } from 'sonner'
import api from '@lib/api'
import { formatDateTime, formatNumber, getApiError, isRecord } from '@lib/api-contracts'
import { downloadApiFile } from '@lib/download'
import { Card, CardContent, CardHeader, CardTitle } from '@components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@components/ui/table'
import { Input } from '@components/ui/input'
import { Badge } from '@components/ui/badge'
import { Button } from '@components/ui/button'
import { Label } from '@components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@components/ui/select'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@components/ui/dialog'
import { PageHeader } from '@components/PageHeader'
import { EmptyState, LoadingState } from '@components/ui/states'
import { ApiErrorState, ApiPendingState } from '@components/ApiState'
import { isQueryPaused } from '@lib/queryState'

interface AuditLog {
  id: string
  timestamp: string
  actor_type: string
  actor_id: string
  actor_name: string | null
  action: string
  resource_type: string | null
  resource_id: string | null
  details: Record<string, unknown> | null
  ip_address: string | null
  user_agent: string | null
  request_id: string | null
  result: string
  error_message: string | null
}

interface AuditListResponse {
  data: AuditLog[]
  total: number
  page: number
  page_size: number
  total_pages: number
}

const PAGE_SIZE = 50

function resultBadge(result: string) {
  if (result === 'success') return <Badge className="badge-success">Success</Badge>
  if (result === 'failure') return <Badge className="badge-critical">Failure</Badge>
  if (result === 'denied') return <Badge className="badge-high">Denied</Badge>
  return <Badge className="badge-info">{result || 'Unknown'}</Badge>
}

export function AuditPage() {
  const [search, setSearch] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [actionFilter, setActionFilter] = useState('all')
  const [resultFilter, setResultFilter] = useState('all')
  const [actorTypeFilter, setActorTypeFilter] = useState('all')
  const [from, setFrom] = useState('')
  const [to, setTo] = useState('')
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<AuditLog | null>(null)
  const [exporting, setExporting] = useState(false)

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedSearch(search.trim())
      setPage(1)
    }, 350)
    return () => window.clearTimeout(timer)
  }, [search])

  const updateFilter = (setter: (value: string) => void, value: string) => {
    setter(value)
    setPage(1)
  }

  const auditQuery = useQuery({
    queryKey: ['audit', 'list', page, debouncedSearch, actionFilter, resultFilter, actorTypeFilter, from, to],
    queryFn: async () => {
      const params = new URLSearchParams({ page: String(page), limit: String(PAGE_SIZE) })
      if (debouncedSearch) params.set('search', debouncedSearch)
      if (actionFilter !== 'all') params.set('action', actionFilter)
      if (resultFilter !== 'all') params.set('result', resultFilter)
      if (actorTypeFilter !== 'all') params.set('actor_type', actorTypeFilter)
      if (from) params.set('start_time', new Date(`${from}T00:00:00`).toISOString())
      if (to) params.set('end_time', new Date(`${to}T23:59:59.999`).toISOString())
      const payload = (await api.get('/api/v1/audit?' + params.toString())).data
      if (payload === null) return null
      if (!isRecord(payload) || !Array.isArray(payload.data) || typeof payload.total !== 'number') {
        throw new Error('Unexpected audit response')
      }
      return payload as unknown as AuditListResponse
    },
    placeholderData: keepPreviousData,
    refetchInterval: 30_000,
  })

  const logs = auditQuery.data?.data ?? []
  const total = auditQuery.data?.total ?? 0
  const totalPages = auditQuery.data?.total_pages ?? 1

  const exportAudit = async () => {
    setExporting(true)
    try {
      const params = new URLSearchParams()
      if (from) params.set('start_time', new Date(`${from}T00:00:00`).toISOString())
      if (to) params.set('end_time', new Date(`${to}T23:59:59.999`).toISOString())
      await downloadApiFile(`/api/v1/audit/export/csv?${params.toString()}`, 'sentinelwatch-audit.csv')
      toast.success('Audit export downloaded')
    } catch (error) {
      toast.error(getApiError(error))
    } finally {
      setExporting(false)
    }
  }

  return (
    <div>
      <PageHeader
        title="Audit Log"
        description="Organisation-scoped administrative, authentication and system activity."
        meta={
          <>
            <span>Analyst role or above required</span>
            <span aria-hidden="true">·</span>
            <span>Auto-refreshes every 30 seconds</span>
            <span aria-hidden="true">·</span>
            <span>Exports capped at 10,000 entries by the backend</span>
          </>
        }
        actions={
          <Button variant="outline" onClick={() => void exportAudit()} disabled={exporting}>
            <Download className="mr-2 h-4 w-4" />
            {exporting ? 'Exporting…' : 'Export CSV'}
          </Button>
        }
      />

      <Card className="mb-4">
        <CardContent className="pt-6">
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-6">
            <div className="relative md:col-span-2">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input aria-label="Search audit log" placeholder="Search action, actor or resource…" value={search} onChange={(event) => setSearch(event.target.value)} className="pl-9" />
            </div>
            <Select value={actionFilter} onValueChange={(value) => updateFilter(setActionFilter, value)}>
              <SelectTrigger aria-label="Filter by action"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All actions</SelectItem>
                <SelectItem value="alert.">Alert actions</SelectItem>
                <SelectItem value="rule.">Rule actions</SelectItem>
                <SelectItem value="agent.">Agent actions</SelectItem>
                <SelectItem value="auth.">Authentication actions</SelectItem>
                <SelectItem value="config.">Configuration actions</SelectItem>
              </SelectContent>
            </Select>
            <Select value={resultFilter} onValueChange={(value) => updateFilter(setResultFilter, value)}>
              <SelectTrigger aria-label="Filter by result"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All results</SelectItem>
                <SelectItem value="success">Success</SelectItem>
                <SelectItem value="failure">Failure</SelectItem>
                <SelectItem value="denied">Denied</SelectItem>
              </SelectContent>
            </Select>
            <Select value={actorTypeFilter} onValueChange={(value) => updateFilter(setActorTypeFilter, value)}>
              <SelectTrigger aria-label="Filter by actor type"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All actors</SelectItem>
                <SelectItem value="user">User</SelectItem>
                <SelectItem value="agent">Agent</SelectItem>
                <SelectItem value="system">System</SelectItem>
              </SelectContent>
            </Select>
            <div className="grid grid-cols-2 gap-2">
              <Input aria-label="From date" type="date" value={from} max={to || undefined} onChange={(event) => updateFilter(setFrom, event.target.value)} />
              <Input aria-label="To date" type="date" value={to} min={from || undefined} onChange={(event) => updateFilter(setTo, event.target.value)} />
            </div>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Audit entries {auditQuery.data ? `(${formatNumber(total)})` : ''}</CardTitle>
        </CardHeader>
        <CardContent>
          {auditQuery.data === null || isQueryPaused({ data: auditQuery.data, fetchStatus: auditQuery.fetchStatus }) ? (
            <ApiPendingState resource="audit log" onRetry={() => void auditQuery.refetch()} />
          ) : auditQuery.isLoading ? (
            <LoadingState label="Loading audit entries…" />
          ) : auditQuery.isError ? (
            <ApiErrorState error={auditQuery.error} resource="audit log" onRetry={() => void auditQuery.refetch()} />
          ) : logs.length === 0 ? (
            <EmptyState
              icon={<ScrollText className="h-10 w-10" />}
              title="No audit entries match"
              description="Adjust the search, filters or date range. Audit records are generated as users, agents and backend workflows perform actions."
            />
          ) : (
            <>
              <div className="table-container">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Timestamp</TableHead>
                      <TableHead>Actor</TableHead>
                      <TableHead>Action</TableHead>
                      <TableHead>Resource</TableHead>
                      <TableHead>Result</TableHead>
                      <TableHead>IP address</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {logs.map((log) => (
                      <TableRow key={log.id} className="cursor-pointer" onClick={() => setSelected(log)}>
                        <TableCell className="whitespace-nowrap font-mono text-xs">{formatDateTime(log.timestamp)}</TableCell>
                        <TableCell>
                          <p className="text-sm font-medium">{log.actor_name || log.actor_id || 'Unknown'}</p>
                          <p className="text-xs capitalize text-muted-foreground">{log.actor_type}</p>
                        </TableCell>
                        <TableCell>
                          <code className="text-xs">{log.action}</code>
                        </TableCell>
                        <TableCell className="max-w-[220px]">
                          <p className="truncate font-mono text-xs text-muted-foreground" title={log.resource_id ?? undefined}>
                            {log.resource_type || '—'}
                            {log.resource_id ? ` / ${log.resource_id}` : ''}
                          </p>
                        </TableCell>
                        <TableCell>{resultBadge(log.result)}</TableCell>
                        <TableCell className="font-mono text-xs">{log.ip_address || '—'}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <p className="text-sm text-muted-foreground">
                  Showing {(page - 1) * PAGE_SIZE + 1}–{Math.min(page * PAGE_SIZE, total)} of {formatNumber(total)} entries
                </p>
                <div className="flex items-center gap-2">
                  <Button variant="outline" size="sm" onClick={() => setPage((value) => Math.max(1, value - 1))} disabled={page <= 1 || auditQuery.isFetching}>
                    <ChevronLeft className="mr-1 h-4 w-4" /> Previous
                  </Button>
                  <span className="text-sm text-muted-foreground">Page {page} of {totalPages}</span>
                  <Button variant="outline" size="sm" onClick={() => setPage((value) => Math.min(totalPages, value + 1))} disabled={page >= totalPages || auditQuery.isFetching}>
                    Next <ChevronRight className="ml-1 h-4 w-4" />
                  </Button>
                </div>
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <Dialog open={Boolean(selected)} onOpenChange={(open) => !open && setSelected(null)}>
        <DialogContent className="max-h-[85vh] max-w-2xl overflow-y-auto">
          {selected && (
            <>
              <DialogHeader>
                <DialogTitle className="font-mono text-base">{selected.action}</DialogTitle>
                <DialogDescription>{formatDateTime(selected.timestamp)} · {selected.actor_name || selected.actor_id}</DialogDescription>
              </DialogHeader>
              <div className="space-y-4">
                <div className="flex flex-wrap gap-2">
                  {resultBadge(selected.result)}
                  <Badge className="badge-info">{selected.actor_type}</Badge>
                  {selected.resource_type && <Badge className="badge-info">{selected.resource_type}</Badge>}
                </div>
                <dl className="grid gap-3 text-sm sm:grid-cols-2">
                  <Detail label="Actor ID" value={selected.actor_id} mono />
                  <Detail label="Resource ID" value={selected.resource_id || '—'} mono />
                  <Detail label="IP address" value={selected.ip_address || '—'} mono />
                  <Detail label="Request ID" value={selected.request_id || '—'} mono />
                  <Detail label="User agent" value={selected.user_agent || '—'} />
                  <Detail label="Audit entry ID" value={selected.id} mono />
                </dl>
                {selected.error_message && (
                  <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-sm text-destructive">{selected.error_message}</div>
                )}
                <div>
                  <Label className="text-xs uppercase tracking-wide text-muted-foreground">Details</Label>
                  <pre className="mt-1.5 max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-md border bg-muted/40 p-3 font-mono text-xs">
                    {selected.details ? JSON.stringify(selected.details, null, 2) : 'No additional details recorded.'}
                  </pre>
                </div>
              </div>
            </>
          )}
        </DialogContent>
      </Dialog>
    </div>
  )
}

function Detail({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div>
      <dt className="text-xs uppercase tracking-wide text-muted-foreground">{label}</dt>
      <dd className={`mt-0.5 break-all ${mono ? 'font-mono text-xs' : 'text-sm'}`}>{value}</dd>
    </div>
  )
}

export default AuditPage