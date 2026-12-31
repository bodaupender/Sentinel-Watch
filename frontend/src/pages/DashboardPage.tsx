import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  RefreshCw,
  Server,
  ServerCog,
  ShieldAlert,
  ShieldCheck,
  Siren,
  WifiOff,
} from 'lucide-react'
import { useQuery } from '@tanstack/react-query'
import {
  Bar,
  BarChart,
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
import { asArray, formatDate, formatNumber, formatRelative, getApiError, isRecord } from '@lib/api-contracts'
import { Card, CardContent, CardHeader, CardTitle } from '@components/ui/card'
import { Button } from '@components/ui/button'
import { Badge } from '@components/ui/badge'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@components/ui/select'
import { PageHeader } from '@components/PageHeader'
import { AlertStatusBadge, SeverityBadge } from '@components/StatusBadge'
import { EmptyState, ErrorState, LoadingState } from '@components/ui/states'
import { ApiPendingState } from '@components/ApiState'
import { StoragePanel } from '@components/StoragePanel'
import { isQueryPaused, useEndpointStale } from '@lib/queryState'

type TimeRange = '24h' | '7d' | '30d'

interface AlertStats {
  total: number
  unique_alerts?: number
  total_occurrences?: number
  unassigned_active?: number
  by_severity: Record<string, number>
  by_status: Record<string, number>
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
  total_occurrences?: number
  mean_time_to_resolve_hours: number | null
  resolved_sample_size: number
}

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

interface AlertRow {
  id: string
  summary: string
  severity: string
  status: string
  agent_id: string
  agent_hostname: string | null
  rule_name: string | null
  created_at: string
}

interface EventRow {
  id: string
  event_id: number
  channel?: string
  source?: string
  level: string
  computer: string
  agent_hostname: string | null
  message: string
  event_timestamp: string
}

interface AuditRow {
  id: string
  timestamp: string
  actor_name: string | null
  actor_type: string
  action: string
  resource_type: string | null
  resource_id: string | null
  result: string
}

interface InventorySnapshot {
  total: number
  snapshot_at?: string | null
  is_stale?: boolean
  reporting_agents?: number
  stale_agents?: number
}

const SEVERITY_COLORS = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#eab308',
  low: '#3b82f6',
  info: '#64748b',
} as const

const ENDPOINT_COLORS = {
  online: '#22c55e',
  degraded: '#eab308',
  offline: '#64748b',
  pending: '#60a5fa',
  unknown: '#94a3b8',
} as const

const rangeLabels: Record<TimeRange, string> = {
  '24h': 'Last 24 hours',
  '7d': 'Last 7 days',
  '30d': 'Last 30 days',
}

function rangeParams(range: TimeRange, end = new Date()): { start_time: string; end_time: string; key: string } {

  const hours = range === '24h' ? 24 : range === '7d' ? 24 * 7 : 24 * 30
  const start = new Date(end.getTime() - hours * 60 * 60 * 1000)
  return { start_time: start.toISOString(), end_time: end.toISOString(), key: `${start.toISOString()}|${end.toISOString()}` }
}

function ChartTooltip({ active, payload, label }: { active?: boolean; payload?: Array<{ name?: string; value?: number; color?: string }>; label?: string }) {
  if (!active || !payload?.length) return null
  return (
    <div className="rounded-md border bg-popover px-3 py-2 text-xs shadow-md">
      {label && <p className="mb-1 font-medium">{label}</p>}
      {payload.map((entry, index) => (
        <p key={index} className="flex items-center gap-2">
          <span className="h-2 w-2 rounded-full" style={{ backgroundColor: entry.color }} aria-hidden="true" />
          <span className="capitalize text-muted-foreground">{entry.name}:</span>
          <span className="font-medium">{formatNumber(entry.value)}</span>
        </p>
      ))}
    </div>
  )
}

export function DashboardPage() {
  const [timeRange, setTimeRange] = useState<TimeRange>('24h')
  // Compute both boundaries when each fetch starts, including background refreshes.
  const windowQuery = () => {
    const range = rangeParams(timeRange)
    return new URLSearchParams({ start_time: range.start_time, end_time: range.end_time }).toString()
  }

  const alertStatsQuery = useQuery<AlertStats>({
    queryKey: ['dashboard', 'alert-stats', timeRange],
    queryFn: async () => (await api.get(`/api/v1/alerts/stats/summary?${windowQuery()}`)).data,
    refetchInterval: 60_000,
  })

  const range = rangeParams(timeRange, new Date(alertStatsQuery.dataUpdatedAt || Date.now()))
  const alertReportQuery = useQuery<AlertReport>({
    queryKey: ['dashboard', 'alert-report', timeRange],
    queryFn: async () => (await api.get(`/api/v1/reports/alerts?${windowQuery()}`)).data,
    refetchInterval: 60_000,
  })

  const endpointReportQuery = useQuery<EndpointReport>({
    queryKey: ['dashboard', 'endpoints'],
    queryFn: async () => (await api.get('/api/v1/reports/endpoints')).data,
    refetchInterval: 30_000,
  })

  const recentAlertsQuery = useQuery({
    queryKey: ['dashboard', 'recent-alerts', timeRange],
    queryFn: async () =>
      asArray<AlertRow>(
        (await api.get(`/api/v1/alerts?limit=8&sort=created_at&order=desc&${windowQuery()}`)).data,
      ),
    refetchInterval: 30_000,
  })

  const criticalEventsQuery = useQuery({
    queryKey: ['dashboard', 'critical-events', timeRange],
    queryFn: async () =>
      asArray<EventRow>(
        (await api.get(`/api/v1/telemetry/events?limit=8&sort=event_timestamp&order=desc&${windowQuery()}`)).data,
      ).filter((event) => ['critical', 'error', 'warning'].includes(event.level.toLowerCase())),
    refetchInterval: 60_000,
  })

  const analystActivityQuery = useQuery({
    queryKey: ['dashboard', 'analyst-activity', timeRange],
    queryFn: async () =>
      asArray<AuditRow>(
        (await api.get(`/api/v1/audit?limit=8&${windowQuery()}`)).data,
      ).filter((row) => row.actor_type === 'user'),
    refetchInterval: 60_000,
  })

  const processInventoryQuery = useQuery<InventorySnapshot>({
    queryKey: ['dashboard', 'process-inventory'],
    queryFn: async () => (await api.get('/api/v1/telemetry/processes?limit=1')).data,
    refetchInterval: 30_000,
  })

  const serviceInventoryQuery = useQuery<InventorySnapshot>({
    queryKey: ['dashboard', 'service-inventory'],
    queryFn: async () => (await api.get('/api/v1/telemetry/services?status=running&limit=1')).data,
    refetchInterval: 30_000,
  })

  const rulesQuery = useQuery<{ total: number }>({
    queryKey: ['dashboard', 'active-rules'],
    queryFn: async () => {
      const [customRules, builtinRules] = await Promise.all([
        api.get<{ total: number }>('/api/v1/rules', { params: { status_filter: 'active', limit: 1000 } }),
        api.get<Array<{ enabled: boolean }>>('/api/v1/rules/builtin'),
      ])
      return { total: customRules.data.total + builtinRules.data.filter((rule) => rule.enabled).length }
    },
    refetchInterval: 60_000,
  })

  // Current investigation totals come from the organization-wide aggregate, not
  // from the current page of alerts or from the selected time window.
  const investigationsQuery = useQuery<InvestigationStats>({
    queryKey: ['dashboard', 'investigations'],
    queryFn: async () => (await api.get<InvestigationStats>('/api/v1/investigations/stats')).data,
    refetchInterval: 60_000,
  })

  const dashboardPaused = [
    alertStatsQuery, alertReportQuery, endpointReportQuery, recentAlertsQuery,
    criticalEventsQuery, analystActivityQuery, processInventoryQuery, serviceInventoryQuery, rulesQuery,
    investigationsQuery,
  ].some((query) => isQueryPaused({ data: query.data, fetchStatus: query.fetchStatus }))
  const retryDashboard = () => {
    void Promise.all([
      alertStatsQuery.refetch(), alertReportQuery.refetch(), endpointReportQuery.refetch(),
      recentAlertsQuery.refetch(), criticalEventsQuery.refetch(), analystActivityQuery.refetch(),
      processInventoryQuery.refetch(), serviceInventoryQuery.refetch(), rulesQuery.refetch(),
      investigationsQuery.refetch(),
    ])
  }

  const alertsLoading = alertStatsQuery.isLoading || alertReportQuery.isLoading
  const alertStats = alertStatsQuery.data
  const alertReport = alertReportQuery.data
  const staleEndpoints = useEndpointStale(endpointReportQuery)
  const endpointReport = staleEndpoints ? undefined : endpointReportQuery.data
  const investigationStats = investigationsQuery.data
  const alertStatsUnavailable = alertStatsQuery.isError
  const investigationStatsUnavailable = investigationsQuery.isError

  const severityData = useMemo(
    (): Array<{ name: string; value: number | null; color: string }> =>
      (['critical', 'high', 'medium', 'low', 'info'] as const).map((severity) => ({
        name: severity,
        value: alertStats ? (alertStats.by_severity?.[severity] ?? 0) : null,
        color: SEVERITY_COLORS[severity],
      })),
    [alertStats],
  )

  const endpointStatusData = useMemo(
    () =>
      (['online', 'degraded', 'offline', 'pending', 'unknown'] as const)
        .map((status): { name: string; value: number | null; color: string } => ({
          name: status,
          // by_status is keyed by the same derived status the backend returns.
          value: endpointReport ? (endpointReport.by_status?.[status] ?? 0) : null,
          color: ENDPOINT_COLORS[status],
        }))
        .filter((item) => (item.value ?? 0) > 0) as Array<{ name: string; value: number; color: string }>,
    [endpointReport],
  )

  const timelineData = useMemo(() => {
    const points = alertReport?.timeline ?? []
    return points.map((point) => {
      const date = new Date(point.hour)
      return {
        label:
          timeRange === '24h'
            ? date.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' })
            : date.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }),
        full: date.toLocaleString(),
        alerts: point.count,
      }
    })
  }, [alertReport, timeRange])

  const detectionByRule = useMemo(() => {
    const entries = Object.entries(alertReport?.by_rule ?? {})
      .filter(([, count]) => count > 0)
      .sort(([, a], [, b]) => b - a)
      .slice(0, 6)
    return entries.map(([rule, count]) => ({ rule: rule === 'null' || !rule ? 'Unknown rule' : rule, count }))
  }, [alertReport])

  const metrics = [
    {
      label: 'Endpoint inventory',
      value: staleEndpoints ? null : endpointReport?.total_endpoints ?? null,
      icon: Server,
      tone: 'text-sky-500',
      detail: staleEndpoints
        ? `Unavailable: ${(endpointReportQuery.error ? getApiError(endpointReportQuery.error) : 'Endpoint data is stale')}`
        : endpointReport
          ? `Current · ${formatNumber(endpointReport.enrolled_endpoints ?? 0)} enrolled · ${formatNumber(endpointReport.unregistered_endpoints ?? 0)} unregistered`
          : undefined,
    },
    {
      label: 'Online endpoints',
      value: staleEndpoints || !endpointReport?.by_status ? null : endpointReport.by_status.online ?? 0,
      icon: ServerCog,
      tone: 'text-emerald-500',
      detail: staleEndpoints
        ? 'Unavailable'
        : endpointReport
          ? `Current · ${formatNumber(endpointReport.by_status?.degraded ?? 0)} degraded · ${formatNumber(endpointReport.by_status?.offline ?? 0)} offline · ${formatNumber(endpointReport.by_status?.pending ?? 0)} pending`
          : undefined,
    },
    {
      label: 'Investigations in progress',
      value: investigationStatsUnavailable ? null : investigationStats?.investigating ?? null,
      icon: ShieldCheck,
      tone: 'text-primary',
      detail: investigationStatsUnavailable
        ? `Unavailable: ${getApiError(investigationsQuery.error)}`
        : investigationStats
          ? `${formatNumber(investigationStats.new)} new · ${formatNumber(investigationStats.active - investigationStats.unassigned)} assigned · ${formatNumber(investigationStats.unassigned)} unassigned`
          : undefined,
    },
    {
      label: 'Resolved investigations',
      value: investigationStatsUnavailable ? null : investigationStats?.resolved ?? null,
      icon: CheckCircle2,
      tone: 'text-emerald-500',
      detail: investigationStatsUnavailable
        ? 'Unavailable'
        : investigationStats
          ? investigationStats.mean_time_to_resolve_hours !== null
            ? `Historical · mean time to resolve ${investigationStats.mean_time_to_resolve_hours}h`
            : 'Historical · no resolution time recorded yet'
          : undefined,
    },
    {
      label: 'Critical alerts',
      value: alertStatsUnavailable || !alertStats?.by_severity ? null : alertStats.by_severity.critical ?? 0,
      icon: Siren,
      tone: 'text-red-500',
      detail: alertStatsUnavailable
        ? 'Unavailable'
        : `Time-windowed · ${rangeLabels[timeRange].toLowerCase()}`,
    },
    {
      label: 'High alerts',
      value: alertStatsUnavailable || !alertStats?.by_severity ? null : alertStats.by_severity.high ?? 0,
      icon: AlertTriangle,
      tone: 'text-orange-500',
      detail: alertStatsUnavailable
        ? 'Unavailable'
        : `Time-windowed · ${rangeLabels[timeRange].toLowerCase()}`,
    },
    {
      label: 'Unique alerts',
      value: alertStatsUnavailable ? null : alertStats?.total ?? null,
      icon: ShieldAlert,
      tone: 'text-amber-500',
      detail: alertStatsUnavailable
        ? 'Unavailable'
        : alertStats
          ? `Time-windowed · ${formatNumber(alertStats.total_occurrences ?? alertStats.total)} correlated occurrences`
          : undefined,
    },
    {
      label: 'Active detection rules',
      value: rulesQuery.isError ? null : rulesQuery.data?.total ?? null,
      icon: Activity,
      tone: 'text-primary',
      detail: rulesQuery.isError ? getApiError(rulesQuery.error) : 'Enabled custom and built-in rules',
    },
  ]

  const freshness = [
    {
      label: 'Process snapshot',
      value: processInventoryQuery.isError
        ? 'Unavailable'
        : processInventoryQuery.data?.is_stale || !processInventoryQuery.data?.snapshot_at
          ? 'No fresh snapshot'
          : formatRelative(processInventoryQuery.data.snapshot_at),
      stale: Boolean(processInventoryQuery.isError || processInventoryQuery.data?.is_stale || !processInventoryQuery.data?.snapshot_at),
      detail: processInventoryQuery.isError
        ? getApiError(processInventoryQuery.error)
        : processInventoryQuery.data && !processInventoryQuery.data.is_stale
          ? `${formatNumber(processInventoryQuery.data.total)} processes · ${formatNumber(processInventoryQuery.data.reporting_agents ?? 0)} reporting`
          : 'Current process counts are not shown as live',
    },
    {
      label: 'Service snapshot',
      value: serviceInventoryQuery.isError
        ? 'Unavailable'
        : serviceInventoryQuery.data?.is_stale || !serviceInventoryQuery.data?.snapshot_at
          ? 'No fresh snapshot'
          : formatRelative(serviceInventoryQuery.data.snapshot_at),
      stale: Boolean(serviceInventoryQuery.isError || serviceInventoryQuery.data?.is_stale || !serviceInventoryQuery.data?.snapshot_at),
      detail: serviceInventoryQuery.isError
        ? getApiError(serviceInventoryQuery.error)
        : serviceInventoryQuery.data && !serviceInventoryQuery.data.is_stale
          ? `${formatNumber(serviceInventoryQuery.data.total)} running · ${formatNumber(serviceInventoryQuery.data.reporting_agents ?? 0)} reporting`
          : 'Current service counts are not shown as live',
    },
  ]

  return (
    <div>
      <PageHeader
        title="Security Operations Dashboard"
        description="Current endpoint posture and detection activity for the selected period."
        meta={
          <>
            <span>Period: {rangeLabels[timeRange]}</span>
            <span aria-hidden="true">·</span>
            <span>
              {new Date(range.start_time).toLocaleString()} – {new Date(range.end_time).toLocaleString()}
            </span>
            <span aria-hidden="true">·</span>
            <span>{alertStatsQuery.isError ? 'Alert statistics unavailable' : alertStatsQuery.dataUpdatedAt ? 'Alerts refreshed ' + formatRelative(new Date(alertStatsQuery.dataUpdatedAt)) : 'Loading alert statistics…'}</span>
          </>
        }
        actions={
          <div className="flex items-center gap-2">
            <Select value={timeRange} onValueChange={(value) => setTimeRange(value as TimeRange)}>
              <SelectTrigger className="w-44" aria-label="Dashboard time range">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="24h">Last 24 hours</SelectItem>
                <SelectItem value="7d">Last 7 days</SelectItem>
                <SelectItem value="30d">Last 30 days</SelectItem>
              </SelectContent>
            </Select>
            <Button
              variant="outline"
              size="icon"
              aria-label="Refresh dashboard"
              onClick={() => {
                void investigationsQuery.refetch()
                void alertStatsQuery.refetch()
                void alertReportQuery.refetch()
                void endpointReportQuery.refetch()
                void recentAlertsQuery.refetch()
                void criticalEventsQuery.refetch()
                void analystActivityQuery.refetch()
                void processInventoryQuery.refetch()
                void serviceInventoryQuery.refetch()
                void rulesQuery.refetch()
              }}
            >
              <RefreshCw className={`h-4 w-4 ${alertStatsQuery.isFetching ? 'animate-spin' : ''}`} />
            </Button>
          </div>
        }
      />

      {dashboardPaused && <ApiPendingState resource="dashboard data" onRetry={retryDashboard} />}

      {(alertStatsQuery.isError || alertReportQuery.isError) && (
        <div className="mb-4">
          <ErrorState
            title="Alert metrics unavailable"
            message={getApiError(alertStatsQuery.error ?? alertReportQuery.error)}
            onRetry={() => {
              void alertStatsQuery.refetch()
              void alertReportQuery.refetch()
            }}
            className="py-6"
          />
        </div>
      )}

      <div className="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {metrics.map((metric) => (
          <Card key={metric.label}>
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-xs font-medium text-muted-foreground">{metric.label}</CardTitle>
              <metric.icon className={`h-4 w-4 ${metric.tone}`} aria-hidden="true" />
            </CardHeader>
            <CardContent>
              {alertsLoading && metric.value === null ? (
                <div className="h-8 w-20 animate-pulse rounded bg-muted" />
              ) : (
                <div className="text-2xl font-semibold">{formatNumber(metric.value)}</div>
              )}
              {metric.detail && <p className="mt-1 text-[11px] leading-snug text-muted-foreground">{metric.detail}</p>}
            </CardContent>
          </Card>
        ))}
      </div>

      <div className="mb-6 grid gap-4 xl:grid-cols-7">
        <Card className="xl:col-span-4">
          <CardHeader className="flex flex-row items-center justify-between">
            <CardTitle className="text-base">Alert activity</CardTitle>
            <span className="text-xs text-muted-foreground">{rangeLabels[timeRange]}</span>
          </CardHeader>
          <CardContent>
            {alertReportQuery.isLoading ? (
              <LoadingState label="Loading alert activity…" className="h-[280px] py-0" />
            ) : alertReportQuery.isError ? (
              <ErrorState
                title="Alert activity unavailable"
                message={getApiError(alertReportQuery.error)}
                onRetry={() => void alertReportQuery.refetch()}
                className="h-[280px] py-0"
              />
            ) : timelineData.length === 0 ? (
              <EmptyState
                title="No alerts in this period"
                description="Alert activity will appear here when detection rules match endpoint telemetry."
                className="h-[280px] py-0"
              />
            ) : (
              <ResponsiveContainer width="100%" height={280}>
                <LineChart data={timelineData} margin={{ left: -16, right: 8, top: 8 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" vertical={false} />
                  <XAxis dataKey="label" stroke="hsl(var(--muted-foreground))" fontSize={11} tickLine={false} />
                  <YAxis stroke="hsl(var(--muted-foreground))" fontSize={11} allowDecimals={false} tickLine={false} axisLine={false} />
                  <Tooltip content={<ChartTooltip />} />
                  <Line
                    type="monotone"
                    dataKey="alerts"
                    name="Alerts"
                    stroke="hsl(var(--primary))"
                    strokeWidth={2}
                    dot={{ r: 2 }}
                    activeDot={{ r: 5 }}
                  />
                </LineChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>

        <Card className="xl:col-span-3">
          <CardHeader>
            <CardTitle className="text-base">Severity distribution</CardTitle>
          </CardHeader>
          <CardContent>
            {alertStatsQuery.isLoading ? (
              <LoadingState label="Loading severity…" className="h-[280px] py-0" />
            ) : alertStatsQuery.isError ? (
              <ErrorState
                title="Severity distribution unavailable"
                message={getApiError(alertStatsQuery.error)}
                onRetry={() => void alertStatsQuery.refetch()}
                className="h-[280px] py-0"
              />
            ) : (alertStats?.total ?? 0) === 0 ? (
              <EmptyState title="No alerts in this period" description="Severity distribution is empty." className="h-[280px] py-0" />
            ) : (
              <div className="flex h-[280px] flex-col">
                <ResponsiveContainer width="100%" height="75%">
                  <PieChart>
                    <Pie data={severityData.filter((item): item is { name: string; value: number; color: string } => (item.value ?? 0) > 0)} dataKey="value" nameKey="name" innerRadius={55} outerRadius={85} paddingAngle={2}>
                      {severityData
                        .filter((item) => (item.value ?? 0) > 0)
                        .map((entry) => (
                          <Cell key={entry.name} fill={entry.color} stroke="transparent" />
                        ))}
                    </Pie>
                    <Tooltip content={<ChartTooltip />} />
                  </PieChart>
                </ResponsiveContainer>
                <div className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-xs">
                  {severityData.map((item) => (
                    <div key={item.name} className="flex items-center justify-between gap-2">
                      <span className="flex items-center gap-1.5 capitalize text-muted-foreground">
                        <span className="h-2 w-2 rounded-full" style={{ backgroundColor: item.color }} aria-hidden="true" />
                        {item.name}
                      </span>
                      <span className="font-medium">{item.value === null ? '—' : formatNumber(item.value)}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <div className="mb-6 grid gap-4 lg:grid-cols-2 xl:grid-cols-3">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <CardTitle className="text-base">Endpoint health</CardTitle>
            <Button asChild variant="ghost" size="sm">
              <Link to="/endpoints">
                Inventory <ArrowRight className="ml-1 h-3.5 w-3.5" />
              </Link>
            </Button>
          </CardHeader>
          <CardContent>
            {endpointReportQuery.isLoading ? (
              <LoadingState label="Loading endpoint health…" />
            ) : staleEndpoints ? (
              <ErrorState message={(endpointReportQuery.error ? getApiError(endpointReportQuery.error) : 'Endpoint data is stale')} onRetry={() => void endpointReportQuery.refetch()} />
            ) : (endpointReport?.total_endpoints ?? 0) === 0 ? (
              <EmptyState icon={<Server className="h-10 w-10" />} title="No endpoints enrolled" description="Enroll a Windows endpoint to begin collecting telemetry." />
            ) : (
              <>
                {endpointStatusData.length > 0 && (
                  <ResponsiveContainer width="100%" height={180}>
                    <PieChart>
                      <Pie data={endpointStatusData} dataKey="value" nameKey="name" innerRadius={45} outerRadius={72} paddingAngle={2}>
                        {endpointStatusData.map((entry) => (
                          <Cell key={entry.name} fill={entry.color} stroke="transparent" />
                        ))}
                      </Pie>
                      <Tooltip content={<ChartTooltip />} />
                    </PieChart>
                  </ResponsiveContainer>
                )}
                <div className="mt-2 grid grid-cols-2 gap-2 text-xs">
                  {endpointStatusData.map((item) => (
                    <div key={item.name} className="flex items-center justify-between gap-2">
                      <span className="flex items-center gap-1.5 capitalize text-muted-foreground">
                        <span className="h-2 w-2 rounded-full" style={{ backgroundColor: item.color }} aria-hidden="true" />
                        {item.name}
                      </span>
                      <span className="font-medium">{formatNumber(item.value)}</span>
                    </div>
                  ))}
                </div>
              </>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Telemetry freshness</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            {freshness.map((item) => (
              <div key={item.label} className="rounded-md border p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-medium">{item.label}</span>
      <Badge className={item.stale ? 'badge-stale' : 'badge-success'}>
                    {item.stale ? <WifiOff className="mr-1 h-3 w-3" /> : <CheckCircle2 className="mr-1 h-3 w-3" />}
                    {item.value}
                  </Badge>
                </div>
                <p className="mt-1.5 text-xs text-muted-foreground">{item.detail}</p>
              </div>
            ))}
            <p className="text-xs text-muted-foreground">
              Snapshots are only treated as current when an agent reported within the backend freshness window.
            </p>
            <StoragePanel isAdmin compact />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Detection activity</CardTitle>
          </CardHeader>
          <CardContent>
            {alertReportQuery.isLoading ? (
              <LoadingState label="Loading detections…" />
            ) : alertReportQuery.isError ? (
              <ErrorState message={getApiError(alertReportQuery.error)} onRetry={() => void alertReportQuery.refetch()} />
            ) : detectionByRule.length === 0 ? (
              <EmptyState title="No detections in this period" description="Rules that generated alerts will be ranked here." />
            ) : (
              <ResponsiveContainer width="100%" height={230}>
                <BarChart data={detectionByRule} layout="vertical" margin={{ left: 8, right: 16 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" horizontal={false} />
                  <XAxis type="number" allowDecimals={false} stroke="hsl(var(--muted-foreground))" fontSize={11} tickLine={false} />
                  <YAxis
                    type="category"
                    dataKey="rule"
                    width={130}
                    stroke="hsl(var(--muted-foreground))"
                    fontSize={10}
                    tickLine={false}
                    tickFormatter={(value: string) => (value.length > 22 ? `${value.slice(0, 21)}…` : value)}
                  />
                  <Tooltip content={<ChartTooltip />} />
                  <Bar dataKey="count" name="Alerts" fill="hsl(var(--primary))" radius={[0, 4, 4, 0]} maxBarSize={18} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader className="flex flex-row items-center justify-between">
            <CardTitle className="text-base">Recent security alerts</CardTitle>
            <Button asChild variant="ghost" size="sm">
              <Link to="/alerts">
                All alerts <ArrowRight className="ml-1 h-3.5 w-3.5" />
              </Link>
            </Button>
          </CardHeader>
          <CardContent>
            {recentAlertsQuery.isLoading ? (
              <LoadingState label="Loading recent alerts…" />
            ) : recentAlertsQuery.isError ? (
              <ErrorState message={getApiError(recentAlertsQuery.error)} onRetry={() => void recentAlertsQuery.refetch()} />
            ) : (recentAlertsQuery.data?.length ?? 0) === 0 ? (
              <EmptyState title="No alerts in this period" description="New detections will appear here as they are generated." />
            ) : (
              <div className="divide-y">
                {recentAlertsQuery.data!.map((alert) => (
                  <Link
                    key={alert.id}
                    to={`/alert/${alert.id}`}
                    className="flex flex-wrap items-center gap-3 py-3 transition-colors first:pt-0 last:pb-0 hover:bg-muted/30"
                  >
                    <SeverityBadge severity={alert.severity} className="w-[72px] justify-center" />
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-sm font-medium">{alert.summary}</p>
                      <p className="truncate text-xs text-muted-foreground">
                        {alert.agent_hostname ?? alert.agent_id} · {alert.rule_name ?? 'Unknown rule'}
                      </p>
                    </div>
                    <AlertStatusBadge status={alert.status} className="hidden sm:inline-flex" />
                    <span className="whitespace-nowrap text-xs text-muted-foreground">{formatRelative(alert.created_at)}</span>
                  </Link>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <div className="space-y-4">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle className="text-base">Critical Windows events</CardTitle>
              <Button asChild variant="ghost" size="sm">
                <Link to="/windows-events">
                  Events <ArrowRight className="ml-1 h-3.5 w-3.5" />
                </Link>
              </Button>
            </CardHeader>
            <CardContent>
              {criticalEventsQuery.isLoading ? (
                <LoadingState label="Loading events…" />
              ) : criticalEventsQuery.isError ? (
                <ErrorState message={getApiError(criticalEventsQuery.error)} onRetry={() => void criticalEventsQuery.refetch()} />
              ) : (criticalEventsQuery.data?.length ?? 0) === 0 ? (
                <EmptyState title="No critical or warning events" description="No elevated Windows event records in the selected period." />
              ) : (
                <div className="space-y-3">
                  {criticalEventsQuery.data!.map((event) => (
                    <div key={event.id} className="border-l-2 border-amber-500/60 pl-3">
                      <div className="flex items-center gap-2">
                        <Badge className={event.level.toLowerCase() === 'critical' ? 'badge-critical' : 'badge-high'}>{event.level}</Badge>
                        <span className="font-mono text-xs">Event {event.event_id}</span>
                      </div>
                      <p className="mt-1 line-clamp-2 text-xs text-muted-foreground">{event.message || 'No message recorded'}</p>
                      <p className="mt-1 text-[11px] text-muted-foreground">
                        {event.agent_hostname ?? event.computer} · {formatDate(event.event_timestamp)}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle className="text-base">Recent analyst activity</CardTitle>
              <Button asChild variant="ghost" size="sm">
                <Link to="/audit">
                  Audit <ArrowRight className="ml-1 h-3.5 w-3.5" />
                </Link>
              </Button>
            </CardHeader>
            <CardContent>
              {analystActivityQuery.isLoading ? (
                <LoadingState label="Loading activity…" />
              ) : analystActivityQuery.isError ? (
                <ErrorState message={getApiError(analystActivityQuery.error)} onRetry={() => void analystActivityQuery.refetch()} />
              ) : (analystActivityQuery.data?.length ?? 0) === 0 ? (
                <EmptyState title="No analyst activity" description="Authenticated user actions recorded in the selected period will appear here." />
              ) : (
                <div className="space-y-3">
                  {analystActivityQuery.data!.map((entry) => (
                    <div key={entry.id} className="flex items-start gap-2.5">
                      <Activity className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
                      <div className="min-w-0">
                        <p className="text-xs">
                          <span className="font-medium">{entry.actor_name ?? entry.actor_type}</span>{' '}
                          <span className="text-muted-foreground">{entry.action.replace(/[._]/g, ' ')}</span>
                        </p>
                        <p className="text-[11px] text-muted-foreground">
                          {entry.resource_type ?? 'system'}
                          {entry.resource_id ? ` · ${entry.resource_id.slice(0, 8)}…` : ''} · {formatRelative(entry.timestamp)}
                        </p>
                      </div>
                      {entry.result !== 'success' && <Badge className="badge-high ml-auto">{entry.result}</Badge>}
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      </div>

      <p className="mt-6 flex items-center gap-1.5 text-xs text-muted-foreground">
        <Clock className="h-3.5 w-3.5" aria-hidden="true" />
        Alert, detection and activity widgets use the selected period. Endpoint health, investigation totals and storage status are current values and are not filtered by the period. User activity is filtered by the selected period where the audit API supports it.
        {isRecord(alertStats) && ` Alert statistics cover ${formatNumber(alertStats.total)} alert${alertStats.total === 1 ? '' : 's'}.`}
      </p>
    </div>
  )
}

export default DashboardPage