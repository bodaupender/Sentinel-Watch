import { useMemo, useState } from 'react'
import { Calendar, Download, FileJson, Server, ShieldAlert } from 'lucide-react'
import { useQuery } from '@tanstack/react-query'
import { toast } from 'sonner'
import {
  Bar,
  BarChart as RechartsBarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import api from '@lib/api'
import { formatNumber, getApiError } from '@lib/api-contracts'
import { downloadApiFile } from '@lib/download'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@components/ui/card'
import { Button } from '@components/ui/button'
import { Input } from '@components/ui/input'
import { Label } from '@components/ui/label'
import { Badge } from '@components/ui/badge'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@components/ui/select'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@components/ui/tabs'
import { PageHeader } from '@components/PageHeader'
import { EmptyState, LoadingState } from '@components/ui/states'
import { ApiErrorState, ApiPendingState } from '@components/ApiState'
import { isQueryPaused } from '@lib/queryState'

interface AlertReport {
  total_alerts: number
  by_severity: Record<string, number>
  by_status: Record<string, number>
  by_agent: Record<string, number>
  by_rule: Record<string, number>
  timeline: Array<{ hour: string; count: number }>
}

interface EndpointReport {
  total_endpoints: number
  enrolled_endpoints?: number
  unregistered_endpoints?: number
  by_status: Record<string, number>
  by_os: Record<string, number>
  by_version: Record<string, number>
  alerts_per_endpoint: Record<string, number>
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#eab308',
  low: '#3b82f6',
  info: '#6b7280',
}

const CHART_COLORS = ['#06b6d4', '#3b82f6', '#22c55e', '#eab308', '#f97316', '#a855f7', '#64748b']

function toIsoDateInput(date: Date) {
  return date.toISOString().slice(0, 10)
}

function startOfInputDate(value: string) {
  return new Date(`${value}T00:00:00`).toISOString()
}

function endOfInputDate(value: string) {
  return new Date(`${value}T23:59:59.999`).toISOString()
}

export function ReportsPage() {
  const [tab, setTab] = useState('alerts')
  const [from, setFrom] = useState(() => toIsoDateInput(new Date(Date.now() - 7 * 24 * 60 * 60 * 1000)))
  const [to, setTo] = useState(() => toIsoDateInput(new Date()))
  const [exportSeverity, setExportSeverity] = useState('all')
  const [exportStatus, setExportStatus] = useState('all')
  const [investigationAlertId, setInvestigationAlertId] = useState('')
  const [exporting, setExporting] = useState<string | null>(null)

  const range = useMemo(() => {
    if (!from || !to) return null
    if (new Date(from) > new Date(to)) return null
    return { start: startOfInputDate(from), end: endOfInputDate(to) }
  }, [from, to])

  const alertReportQuery = useQuery({
    queryKey: ['reports', 'alerts', range?.start, range?.end],
    queryFn: async () => {
      const params = new URLSearchParams({ start_time: range?.start ?? '', end_time: range?.end ?? '' })
      return (await api.get(`/api/v1/reports/alerts?${params.toString()}`)).data as AlertReport
    },
    enabled: Boolean(range),
  })

  const endpointReportQuery = useQuery({
    queryKey: ['reports', 'endpoints', range?.start, range?.end],
    queryFn: async () => {
      const params = new URLSearchParams({ start_time: range?.start ?? '', end_time: range?.end ?? '' })
      return (await api.get(`/api/v1/reports/endpoints?${params.toString()}`)).data as EndpointReport
    },
    enabled: Boolean(range),
  })

  const severityData = useMemo(
    () =>
      ['critical', 'high', 'medium', 'low', 'info']
        .map((name) => ({ name, value: alertReportQuery.data?.by_severity?.[name] ?? 0, color: SEVERITY_COLORS[name] }))
        .filter((item) => item.value > 0),
    [alertReportQuery.data],
  )

  const statusData = useMemo(
    () =>
      Object.entries(alertReportQuery.data?.by_status ?? {})
        .map(([name, value], index) => ({ name: name.replace(/_/g, ' '), value, color: CHART_COLORS[index % CHART_COLORS.length] }))
        .filter((item) => item.value > 0),
    [alertReportQuery.data],
  )

  const timelineData = useMemo(
    () =>
      (alertReportQuery.data?.timeline ?? []).map((item) => ({
        time: new Date(item.hour).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }),
        count: item.count,
      })),
    [alertReportQuery.data],
  )

  const osData = useMemo(
    () => Object.entries(endpointReportQuery.data?.by_os ?? {}).map(([os, count]) => ({ os: os || 'Unknown', count })),
    [endpointReportQuery.data],
  )

  const versionData = useMemo(
    () =>
      Object.entries(endpointReportQuery.data?.by_version ?? {}).map(([version, count], index) => ({
        version: version || 'Unknown',
        count,
        color: CHART_COLORS[index % CHART_COLORS.length],
      })),
    [endpointReportQuery.data],
  )

  const topEndpoints = useMemo(
    () => Object.entries(endpointReportQuery.data?.alerts_per_endpoint ?? {}).sort(([, a], [, b]) => b - a).slice(0, 10),
    [endpointReportQuery.data],
  )

  const runExport = async (key: string, path: string, fallback: string) => {
    setExporting(key)
    try {
      await downloadApiFile(path, fallback)
      toast.success('Export downloaded')
    } catch (error) {
      toast.error(getApiError(error))
    } finally {
      setExporting(null)
    }
  }

  const exportAlertParams = () => {
    const params = new URLSearchParams()
    if (range) {
      params.set('start_time', range.start)
      params.set('end_time', range.end)
    }
    if (exportSeverity !== 'all') params.set('severity', exportSeverity)
    if (exportStatus !== 'all') params.set('status_filter', exportStatus)
    return params.toString()
  }

  const exportRangeParams = () => {
    const params = new URLSearchParams()
    if (range) {
      params.set('start_time', range.start)
      params.set('end_time', range.end)
    }
    return params.toString()
  }

  const exportInvestigation = async () => {
    const alertId = investigationAlertId.trim()
    if (!alertId) {
      toast.error('Enter an alert ID to export')
      return
    }
    setExporting('investigation-json')
    try {
      const response = await api.get(`/api/v1/reports/investigation/${encodeURIComponent(alertId)}`)
      const blob = new Blob([JSON.stringify(response.data, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = `investigation-${alertId}.json`
      document.body.appendChild(anchor)
      anchor.click()
      anchor.remove()
      URL.revokeObjectURL(url)
      toast.success('Investigation export downloaded')
    } catch (error) {
      toast.error(getApiError(error))
    } finally {
      setExporting(null)
    }
  }

  const invalidRange = !range

  return (
    <div>
      <PageHeader
        title="Reports"
        description="Organisation-scoped alert and endpoint reporting generated by the backend."
        meta={
          <>
            <span>Exports are limited to 10,000 rows by the backend</span>
            <span aria-hidden="true">·</span>
            <span>Investigation exports include alert evidence, nearby events and audit history</span>
          </>
        }
        actions={
          <Button
            variant="outline"
            onClick={() => void runExport('alerts-summary', `/api/v1/reports/alerts/export?${exportAlertParams()}`, 'alerts.csv')}
            disabled={exporting !== null || invalidRange}
          >
            <Download className="mr-2 h-4 w-4" />
            {exporting === 'alerts-summary' ? 'Exporting…' : 'Export alerts CSV'}
          </Button>
        }
      />

      <Card className="mb-4">
        <CardContent className="pt-6">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-end">
            <div className="space-y-1.5">
              <Label htmlFor="report-from">From</Label>
              <div className="relative">
                <Calendar className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                <Input id="report-from" type="date" value={from} max={to} onChange={(event) => setFrom(event.target.value)} className="w-full pl-9 lg:w-48" />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="report-to">To</Label>
              <div className="relative">
                <Calendar className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                <Input id="report-to" type="date" value={to} min={from} max={toIsoDateInput(new Date())} onChange={(event) => setTo(event.target.value)} className="w-full pl-9 lg:w-48" />
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button variant="outline" onClick={() => { setFrom(toIsoDateInput(new Date(Date.now() - 24 * 60 * 60 * 1000))); setTo(toIsoDateInput(new Date())) }}>
                Last 24 hours
              </Button>
              <Button variant="outline" onClick={() => { setFrom(toIsoDateInput(new Date(Date.now() - 7 * 24 * 60 * 60 * 1000))); setTo(toIsoDateInput(new Date())) }}>
                Last 7 days
              </Button>
              <Button variant="outline" onClick={() => { setFrom(toIsoDateInput(new Date(Date.now() - 30 * 24 * 60 * 60 * 1000))); setTo(toIsoDateInput(new Date())) }}>
                Last 30 days
              </Button>
            </div>
            {invalidRange && <p className="text-sm text-destructive">Select a valid date range to generate reports.</p>}
          </div>
        </CardContent>
      </Card>

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList className="flex h-auto flex-wrap justify-start">
          <TabsTrigger value="alerts"><ShieldAlert className="mr-2 h-4 w-4" /> Alerts</TabsTrigger>
          <TabsTrigger value="endpoints"><Server className="mr-2 h-4 w-4" /> Endpoints</TabsTrigger>
          <TabsTrigger value="exports"><Download className="mr-2 h-4 w-4" /> Exports</TabsTrigger>
        </TabsList>

        <TabsContent value="alerts" className="space-y-4">
          {alertReportQuery.isLoading ? (
            <LoadingState label="Generating alert report…" />
          ) : isQueryPaused({ data: alertReportQuery.data, fetchStatus: alertReportQuery.fetchStatus }) ? (
              <ApiPendingState resource="alert report" onRetry={() => void alertReportQuery.refetch()} />
            ) : alertReportQuery.isError ? (
            <ApiErrorState error={alertReportQuery.error} resource="alert report" onRetry={() => void alertReportQuery.refetch()} />
          ) : !alertReportQuery.data || alertReportQuery.data.total_alerts === 0 ? (
            <EmptyState title="No alerts in the selected period" description="Change the date range or wait for detections to be generated." />
          ) : (
            <>
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <MetricCard label="Total alerts" value={formatNumber(alertReportQuery.data.total_alerts)} />
                <MetricCard label="Critical" value={formatNumber(alertReportQuery.data.by_severity?.critical ?? 0)} tone="text-red-500" />
                <MetricCard label="High" value={formatNumber(alertReportQuery.data.by_severity?.high ?? 0)} tone="text-orange-500" />
                <MetricCard label="Top affected endpoint" value={Object.entries(alertReportQuery.data.by_agent ?? {}).sort(([, a], [, b]) => b - a)[0]?.[0] ?? '—'} small />
              </div>

              <div className="grid gap-4 lg:grid-cols-7">
                <Card className="lg:col-span-4">
                  <CardHeader>
                    <CardTitle className="text-base">Alert timeline</CardTitle>
                    <CardDescription>Hourly alert volume in the selected period</CardDescription>
                  </CardHeader>
                  <CardContent>
                    {timelineData.length === 0 ? (
                      <p className="py-10 text-center text-sm text-muted-foreground">No timeline buckets were generated for this period.</p>
                    ) : (
                      <ResponsiveContainer width="100%" height={280}>
                        <LineChart data={timelineData} margin={{ left: -16, right: 8, top: 8 }}>
                          <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" />
                          <XAxis dataKey="time" stroke="hsl(var(--muted-foreground))" fontSize={11} tickMargin={8} />
                          <YAxis allowDecimals={false} stroke="hsl(var(--muted-foreground))" fontSize={11} />
                          <Tooltip contentStyle={{ backgroundColor: 'hsl(var(--popover))', border: '1px solid hsl(var(--border))', borderRadius: '8px' }} />
                          <Line type="monotone" dataKey="count" stroke="hsl(var(--primary))" strokeWidth={2} dot={false} />
                        </LineChart>
                      </ResponsiveContainer>
                    )}
                  </CardContent>
                </Card>

                <Card className="lg:col-span-3">
                  <CardHeader>
                    <CardTitle className="text-base">Alerts by severity</CardTitle>
                  </CardHeader>
                  <CardContent>
                    {severityData.length === 0 ? (
                      <p className="py-10 text-center text-sm text-muted-foreground">No severity data.</p>
                    ) : (
                      <ResponsiveContainer width="100%" height={280}>
                        <PieChart>
                          <Pie data={severityData} dataKey="value" nameKey="name" innerRadius={55} outerRadius={95} paddingAngle={2}>
                            {severityData.map((entry) => (
                              <Cell key={entry.name} fill={entry.color} />
                            ))}
                          </Pie>
                          <Tooltip contentStyle={{ backgroundColor: 'hsl(var(--popover))', border: '1px solid hsl(var(--border))', borderRadius: '8px' }} />
                        </PieChart>
                      </ResponsiveContainer>
                    )}
                    <div className="mt-2 flex flex-wrap justify-center gap-3">
                      {severityData.map((entry) => (
                        <span key={entry.name} className="flex items-center gap-1.5 text-xs capitalize text-muted-foreground">
                          <span className="h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: entry.color }} />
                          {entry.name}: {entry.value}
                        </span>
                      ))}
                    </div>
                  </CardContent>
                </Card>

                <Card className="lg:col-span-3">
                  <CardHeader>
                    <CardTitle className="text-base">Alerts by status</CardTitle>
                  </CardHeader>
                  <CardContent>
                    {statusData.length === 0 ? (
                      <p className="py-10 text-center text-sm text-muted-foreground">No status data.</p>
                    ) : (
                      <div className="space-y-2">
                        {statusData.map((item) => (
                          <div key={item.name} className="flex items-center justify-between rounded-md border px-3 py-2">
                            <span className="text-sm capitalize">{item.name}</span>
                            <Badge className="badge-info">{formatNumber(item.value)}</Badge>
                          </div>
                        ))}
                      </div>
                    )}
                  </CardContent>
                </Card>

                <Card className="lg:col-span-4">
                  <CardHeader>
                    <CardTitle className="text-base">Alerts by detection rule</CardTitle>
                    <CardDescription>Rule IDs as recorded on alerts in the selected period</CardDescription>
                  </CardHeader>
                  <CardContent>
                    <KeyValueList entries={Object.entries(alertReportQuery.data.by_rule ?? {}).sort(([, a], [, b]) => b - a).slice(0, 10)} empty="No rule attribution available." />
                  </CardContent>
                </Card>
              </div>
            </>
          )}
        </TabsContent>

        <TabsContent value="endpoints" className="space-y-4">
          {endpointReportQuery.isLoading ? (
            <LoadingState label="Generating endpoint report…" />
          ) : isQueryPaused({ data: endpointReportQuery.data, fetchStatus: endpointReportQuery.fetchStatus }) ? (
              <ApiPendingState resource="endpoint report" onRetry={() => void endpointReportQuery.refetch()} />
            ) : endpointReportQuery.isError ? (
            <ApiErrorState error={endpointReportQuery.error} resource="endpoint report" onRetry={() => void endpointReportQuery.refetch()} />
          ) : !endpointReportQuery.data ? (
            <EmptyState title="No endpoint report available" description="The backend returned no report data." />
          ) : (
            <>
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <MetricCard label="Enrolled endpoints" value={formatNumber(endpointReportQuery.data.total_endpoints)} />
                <MetricCard label="With active credentials" value={formatNumber(endpointReportQuery.data.enrolled_endpoints ?? 0)} tone="text-emerald-500" />
                <MetricCard label="Without active credentials" value={formatNumber(endpointReportQuery.data.unregistered_endpoints ?? 0)} tone="text-amber-500" />
                <MetricCard label="Online" value={formatNumber(endpointReportQuery.data.by_status?.online ?? 0)} tone="text-emerald-500" />
              </div>

              <div className="grid gap-4 lg:grid-cols-2">
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">Endpoints by operating system</CardTitle>
                  </CardHeader>
                  <CardContent>
                    {osData.length === 0 ? (
                      <p className="py-10 text-center text-sm text-muted-foreground">No operating system inventory available.</p>
                    ) : (
                      <ResponsiveContainer width="100%" height={Math.max(220, osData.length * 36)}>
                        <RechartsBarChart data={osData} layout="vertical" margin={{ left: 16, right: 16 }}>
                          <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" />
                          <XAxis type="number" allowDecimals={false} stroke="hsl(var(--muted-foreground))" fontSize={11} />
                          <YAxis type="category" dataKey="os" width={150} stroke="hsl(var(--muted-foreground))" fontSize={11} />
                          <Tooltip contentStyle={{ backgroundColor: 'hsl(var(--popover))', border: '1px solid hsl(var(--border))', borderRadius: '8px' }} />
                          <Bar dataKey="count" fill="hsl(var(--primary))" radius={[0, 4, 4, 0]} maxBarSize={24} />
                        </RechartsBarChart>
                      </ResponsiveContainer>
                    )}
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">Endpoints by agent version</CardTitle>
                  </CardHeader>
                  <CardContent>
                    {versionData.length === 0 ? (
                      <p className="py-10 text-center text-sm text-muted-foreground">No agent version data available.</p>
                    ) : (
                      <div className="space-y-2">
                        {versionData.map((item) => (
                          <div key={item.version} className="flex items-center justify-between rounded-md border px-3 py-2">
                            <span className="font-mono text-sm">{item.version}</span>
                            <Badge className="badge-info">{formatNumber(item.count)}</Badge>
                          </div>
                        ))}
                      </div>
                    )}
                  </CardContent>
                </Card>

                <Card className="lg:col-span-2">
                  <CardHeader>
                    <CardTitle className="text-base">Alerts per endpoint (last 7 days)</CardTitle>
                    <CardDescription>This breakdown is fixed to the backend's seven-day window, independent of the report date range.</CardDescription>
                  </CardHeader>
                  <CardContent>
                    <KeyValueList entries={topEndpoints} empty="No endpoint alert activity in the last seven days." />
                  </CardContent>
                </Card>
              </div>
            </>
          )}
        </TabsContent>

        <TabsContent value="exports" className="space-y-4">
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Alert CSV export</CardTitle>
                <CardDescription>Server-generated CSV of alert records matching the selected filters.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <Label>Severity</Label>
                    <Select value={exportSeverity} onValueChange={setExportSeverity}>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All severities</SelectItem>
                        {['critical', 'high', 'medium', 'low', 'info'].map((item) => (
                          <SelectItem key={item} value={item} className="capitalize">{item}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-1.5">
                    <Label>Status</Label>
                    <Select value={exportStatus} onValueChange={setExportStatus}>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All statuses</SelectItem>
                        {['new', 'investigating', 'true_positive', 'false_positive', 'benign', 'resolved', 'suppressed'].map((item) => (
                          <SelectItem key={item} value={item} className="capitalize">{item.replace(/_/g, ' ')}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                </div>
                <Button onClick={() => void runExport('alerts', `/api/v1/reports/alerts/export?${exportAlertParams()}`, 'alerts.csv')} disabled={exporting !== null || invalidRange}>
                  <Download className="mr-2 h-4 w-4" />
                  {exporting === 'alerts' ? 'Exporting…' : 'Download alerts CSV'}
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-base">Endpoint inventory CSV export</CardTitle>
                <CardDescription>Organization endpoint inventory with derived connection status and credential enrollment state.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <p className="text-sm text-muted-foreground">
                  Respects the selected date range on endpoint enrollment time. Formula-like cell values are neutralised by the backend.
                </p>
                <Button onClick={() => void runExport('endpoints', `/api/v1/reports/endpoints/export?${exportRangeParams()}`, 'endpoints.csv')} disabled={exporting !== null || invalidRange}>
                  <Download className="mr-2 h-4 w-4" />
                  {exporting === 'endpoints' ? 'Exporting…' : 'Download endpoint inventory CSV'}
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-base">Windows events CSV export</CardTitle>
                <CardDescription>Event log telemetry for the selected period, capped at 10,000 rows. Message text is exported as plain text.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <p className="text-sm text-muted-foreground">
                  Respects the selected date range on event time. Formula-like cell values are neutralised by the backend.
                </p>
                <Button onClick={() => void runExport('events', `/api/v1/reports/events/export?${exportRangeParams()}`, 'events.csv')} disabled={exporting !== null || invalidRange}>
                  <Download className="mr-2 h-4 w-4" />
                  {exporting === 'events' ? 'Exporting…' : 'Download security events CSV'}
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-base">Security summary JSON</CardTitle>
                <CardDescription>Server-generated alert summary for the selected period: totals, severity, status, rule and endpoint breakdown.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <Button onClick={() => void runExport('summary', `/api/v1/reports/alerts?${exportRangeParams()}`, 'alert-summary.json')} disabled={exporting !== null || invalidRange}>
                  <FileJson className="mr-2 h-4 w-4" />
                  {exporting === 'summary' ? 'Exporting…' : 'Download security summary JSON'}
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-base">Investigation export</CardTitle>
                <CardDescription>Exports alert data, evidence records, related events within ±1 hour, and audit history.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-1.5">
                  <Label htmlFor="investigation-alert-id">Alert ID</Label>
                  <Input
                    id="investigation-alert-id"
                    value={investigationAlertId}
                    onChange={(event) => setInvestigationAlertId(event.target.value)}
                    placeholder="Paste an alert UUID"
                    className="font-mono"
                  />
                  <p className="text-xs text-muted-foreground">Find the ID in Alerts or Investigations. The backend returns 404 if the alert is outside your organisation.</p>
                </div>
                <Button onClick={() => void exportInvestigation()} disabled={exporting !== null || !investigationAlertId.trim()}>
                  <FileJson className="mr-2 h-4 w-4" />
                  {exporting === 'investigation-json' ? 'Exporting…' : 'Download investigation JSON'}
                </Button>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  )
}

function MetricCard({ label, value, tone, small }: { label: string; value: string; tone?: string; small?: boolean }) {
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-sm font-medium text-muted-foreground">{label}</CardTitle>
      </CardHeader>
      <CardContent>
        <p className={`font-bold ${small ? 'truncate text-lg' : 'text-3xl'} ${tone ?? ''}`} title={small ? value : undefined}>
          {value}
        </p>
        <p className="mt-1 text-xs text-muted-foreground">Selected report period</p>
      </CardContent>
    </Card>
  )
}

function KeyValueList({ entries, empty }: { entries: Array<[string, number]>; empty: string }) {
  if (entries.length === 0) return <p className="py-6 text-center text-sm text-muted-foreground">{empty}</p>
  return (
    <div className="max-h-80 space-y-2 overflow-y-auto">
      {entries.map(([key, value]) => (
        <div key={key} className="flex items-center justify-between gap-3 rounded-md border px-3 py-2">
          <span className="truncate font-mono text-xs" title={key}>{key}</span>
          <Badge className="badge-info shrink-0">{formatNumber(value)}</Badge>
        </div>
      ))}
    </div>
  )
}

export default ReportsPage