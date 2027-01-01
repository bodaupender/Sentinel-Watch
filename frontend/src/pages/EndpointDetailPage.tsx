import { useMemo, useState } from 'react'
import { serviceLink } from '@lib/serviceLink'
import { Link, useParams } from 'react-router-dom'
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  Clock,
  Cpu,
  HardDrive,
  Network,
  RefreshCw,
  Server,
  ServerCog,
  ShieldAlert,
} from 'lucide-react'
import { useQuery } from '@tanstack/react-query'
import api from '@lib/api'
import {
  formatBytes,
  formatDate,
  formatNumber,
  formatRelative,
  getApiError,
  isRecord,
  toPageResult,
} from '@lib/api-contracts'
import { Card, CardContent, CardHeader, CardTitle } from '@components/ui/card'
import { Button } from '@components/ui/button'
import { Badge } from '@components/ui/badge'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@components/ui/tabs'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@components/ui/table'
import { AlertStatusBadge, EndpointStatusBadge, SeverityBadge, ServiceStatusBadge } from '@components/StatusBadge'
import { EmptyState, ErrorState, LoadingState, StaleBanner } from '@components/ui/states'
import type { Agent } from '@pages/EndpointManagementPage'

interface AgentDetail extends Agent {
  config_applied_at: string | null
  assigned_config: Record<string, unknown> | null
  health_data: Record<string, unknown> | null
  health_alerts: string[] | null
}

interface ProcessRow {
  id: string
  pid: number
  ppid: number
  name: string
  username: string | null
  exe: string | null
  cmdline: string | null
  cpu_percent: number | null
  memory_rss_mb: number | null
  create_time: string | null
  collected_at: string
}

interface ServiceRow {
  id: string
  name: string
  display_name: string | null
  status: string
  start_type: string
  account: string | null
  binary_path: string | null
  pid: number | null
}

interface EventRow {
  id: string
  event_id: number
  channel?: string
  source?: string
  level: string
  computer: string
  message: string
  event_timestamp: string
}

interface AlertRow {
  id: string
  summary: string
  severity: string
  status: string
  rule_name: string | null
  created_at: string
}

interface StartupRow {
  id: string
  source: string
  name: string
  command: string | null
  user_context: string | null
  enabled: boolean
  collected_at: string
}

interface TelemetryEnvelope<T> {
  data: T[]
  total?: number
  snapshot_at?: string | null
  is_stale?: boolean
  stale_agents?: number
  reporting_agents?: number
}

function numeric(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

function DetailItem({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs font-medium uppercase tracking-wide text-muted-foreground">{label}</dt>
      <dd className="mt-1 break-words text-sm">{children}</dd>
    </div>
  )
}

export function EndpointDetailPage() {
  const { id } = useParams<{ id: string }>()
  const [tab, setTab] = useState('overview')

  const agentQuery = useQuery<AgentDetail>({
    queryKey: ['agents', 'detail', id],
    queryFn: async () => (await api.get(`/api/v1/agents/${id}`)).data,
    enabled: Boolean(id),
    refetchInterval: 30_000,
    retry: 1,
  })

  const processQuery = useQuery<TelemetryEnvelope<ProcessRow>>({
    queryKey: ['agents', id, 'processes'],
    queryFn: async () => (await api.get(`/api/v1/telemetry/processes?agent_id=${id}&limit=100&sort=name&order=asc`)).data,
    enabled: Boolean(id) && tab === 'processes',
    refetchInterval: 30_000,
  })

  const serviceQuery = useQuery<TelemetryEnvelope<ServiceRow>>({
    queryKey: ['agents', id, 'services'],
    queryFn: async () => (await api.get(`/api/v1/telemetry/services?agent_id=${id}&limit=100&sort=name&order=asc`)).data,
    enabled: Boolean(id) && tab === 'services',
    refetchInterval: 30_000,
  })

  const eventQuery = useQuery<TelemetryEnvelope<EventRow>>({
    queryKey: ['agents', id, 'events'],
    queryFn: async () => (await api.get(`/api/v1/telemetry/events?agent_id=${id}&limit=50&sort=event_timestamp&order=desc`)).data,
    enabled: Boolean(id) && tab === 'events',
    refetchInterval: 30_000,
  })

  const alertQuery = useQuery({
    queryKey: ['agents', id, 'alerts'],
    queryFn: async () => toPageResult<AlertRow>((await api.get(`/api/v1/alerts?agent_id=${id}&limit=100&sort=created_at&order=desc`)).data, 1, 100),
    enabled: Boolean(id) && tab === 'alerts',
    refetchInterval: 30_000,
  })

  const startupQuery = useQuery<StartupRow[]>({
    queryKey: ['agents', id, 'startup'],
    queryFn: async () => (await api.get(`/api/v1/telemetry/startup?agent_id=${id}&limit=100`)).data,
    enabled: Boolean(id) && tab === 'activity',
    refetchInterval: 60_000,
  })

  const agent = agentQuery.data
  const health = useMemo(() => (isRecord(agent?.health_data) ? agent.health_data : {}), [agent?.health_data])

  if (agentQuery.isLoading) return <LoadingState label="Loading endpoint details…" className="min-h-[50vh]" />
  if (agentQuery.isError) {
    return (
      <ErrorState
        title="Endpoint unavailable"
        message={getApiError(agentQuery.error)}
        onRetry={() => void agentQuery.refetch()}
        className="min-h-[50vh]"
      />
    )
  }
  if (!agent) {
    return (
      <EmptyState
        icon={<Server className="h-10 w-10" />}
        title="Endpoint not found"
        description="This endpoint may have been unenrolled or the identifier is invalid."
        action={
          <Button asChild variant="outline">
            <Link to="/endpoints">
              <ArrowLeft className="mr-2 h-4 w-4" /> Back to endpoints
            </Link>
          </Button>
        }
        className="min-h-[50vh]"
      />
    )
  }

  const cpu = numeric(health.cpu_percent)
  const memoryPercent = numeric(health.memory_percent)
  const memoryMb = numeric(health.memory_mb)
  const diskFree = numeric(health.disk_free_gb)
  const diskTotal = numeric(health.disk_total_gb)
  const queueDepth = numeric(health.queue_depth)
  const queueBytes = numeric(health.queue_bytes)
  const batchesFailed = numeric(health.batches_failed)
  const eventsRejected = numeric(health.events_rejected)
  const diskUsedPercent = diskFree !== null && diskTotal ? Math.max(0, Math.min(100, ((diskTotal - diskFree) / diskTotal) * 100)) : null
  const collectorStats = isRecord(health.collectors) ? health.collectors : {}
  const collectorCapabilities = isRecord(health.collector_capabilities) ? health.collector_capabilities : {}
  const collectorEntries = Array.from(
    new Set([...Object.keys(collectorStats), ...Object.keys(collectorCapabilities)]),
  ).sort()

  const healthItems = [
    { label: 'CPU utilisation', value: cpu, suffix: '%', icon: Cpu, warn: 85 },
    { label: 'Memory utilisation', value: memoryPercent, suffix: '%', icon: Activity, warn: 85 },
    { label: 'Disk used', value: diskUsedPercent, suffix: '%', icon: HardDrive, warn: 90 },
    { label: 'Telemetry queue', value: queueDepth, suffix: ' records', icon: Network, warn: 1000 },
  ]

  return (
    <div>
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <Button asChild variant="ghost" size="sm">
          <Link to="/endpoints">
            <ArrowLeft className="mr-2 h-4 w-4" /> Endpoints
          </Link>
        </Button>
        <EndpointStatusBadge status={agent.status} />
        {agent.last_heartbeat && (
          <span className="text-xs text-muted-foreground">Last heartbeat {formatRelative(agent.last_heartbeat)}</span>
        )}
      </div>

      <div className="mb-6 flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <h1 className="flex items-center gap-3 text-2xl font-semibold tracking-tight md:text-3xl">
            <Server className="h-7 w-7 shrink-0 text-primary" aria-hidden="true" />
            <span className="truncate">{agent.hostname}</span>
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            {agent.os_version} · agent {agent.agent_version} · {agent.ip_address ?? 'no IP recorded'}
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void agentQuery.refetch()} disabled={agentQuery.isFetching}>
          <RefreshCw className={`mr-2 h-4 w-4 ${agentQuery.isFetching ? 'animate-spin' : ''}`} /> Refresh
        </Button>
      </div>

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList className="flex h-auto w-full flex-wrap justify-start gap-1">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="processes">Processes</TabsTrigger>
          <TabsTrigger value="services">Services</TabsTrigger>
          <TabsTrigger value="events">Windows Events</TabsTrigger>
          <TabsTrigger value="alerts">Alerts</TabsTrigger>
          <TabsTrigger value="activity">Activity</TabsTrigger>
        </TabsList>

        <TabsContent value="overview" className="space-y-4">
          <div className="grid gap-4 lg:grid-cols-3">
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="text-base">Endpoint identity</CardTitle>
              </CardHeader>
              <CardContent>
                <dl className="grid gap-4 sm:grid-cols-2">
                  <DetailItem label="Hostname">{agent.hostname}</DetailItem>
                  <DetailItem label="Endpoint ID">
                    <code className="font-mono text-xs">{agent.id}</code>
                  </DetailItem>
                  <DetailItem label="Machine GUID">
                    <code className="font-mono text-xs">{agent.machine_guid || '—'}</code>
                  </DetailItem>
                  <DetailItem label="IP address">{agent.ip_address ?? 'Not reported'}</DetailItem>
                  <DetailItem label="Operating system">{agent.os_version}</DetailItem>
                  <DetailItem label="Agent version">{agent.agent_version}</DetailItem>
                  <DetailItem label="Registered">{formatDate(agent.created_at)}</DetailItem>
                  <DetailItem label="Last seen">{formatDate(agent.last_seen)}</DetailItem>
                  <DetailItem label="Last heartbeat">{formatDate(agent.last_heartbeat)}</DetailItem>
                  <DetailItem label="Config version">
                    {agent.config_version}
                    {agent.config_applied_at ? ` · applied ${formatRelative(agent.config_applied_at)}` : ''}
                  </DetailItem>
                  <DetailItem label="Tags">{agent.tags || 'None'}</DetailItem>
                  <DetailItem label="Health alerts">
                    {agent.health_alerts && agent.health_alerts.length > 0 ? (
                      <span className="flex flex-wrap gap-1">
                        {agent.health_alerts.map((item) => (
                          <Badge key={item} className="badge-stale">
                            {item}
                          </Badge>
                        ))}
                      </span>
                    ) : (
                      'None reported'
                    )}
                  </DetailItem>
                </dl>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-base">Agent health</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                {Object.keys(health).length === 0 ? (
                  <p className="text-sm text-muted-foreground">
                    No health payload has been received from this agent yet. Health metrics are reported with heartbeats.
                  </p>
                ) : (
                  <>
                    {healthItems.map((item) => (
                      <div key={item.label}>
                        <div className="mb-1 flex items-center justify-between text-xs">
                          <span className="flex items-center gap-1.5 text-muted-foreground">
                            <item.icon className="h-3.5 w-3.5" /> {item.label}
                          </span>
                          <span className={item.value !== null && item.value >= item.warn ? 'font-medium text-amber-500' : 'font-medium'}>
                            {item.value === null ? 'Not reported' : `${item.value.toFixed(item.suffix === '%' ? 1 : 0)}${item.suffix}`}
                          </span>
                        </div>
                        {item.suffix === '%' && (
                          <div className="h-1.5 overflow-hidden rounded-full bg-muted">
                            <div
                              className={`h-full rounded-full ${item.value !== null && item.value >= item.warn ? 'bg-amber-500' : 'bg-primary'}`}
                              style={{ width: `${Math.max(0, Math.min(100, item.value ?? 0))}%` }}
                            />
                          </div>
                        )}
                      </div>
                    ))}
                    <dl className="grid grid-cols-2 gap-3 border-t pt-3 text-xs">
                      <DetailItem label="Queue size">{formatBytes(queueBytes)}</DetailItem>
                      <DetailItem label="Memory reported">{memoryMb !== null ? `${formatNumber(Math.round(memoryMb))} MB` : '—'}</DetailItem>
                      <DetailItem label="Disk free">
                        {diskFree !== null ? `${diskFree.toFixed(1)} / ${diskTotal?.toFixed(1) ?? '?'} GB` : '—'}
                      </DetailItem>
                      <DetailItem label="Batches failed">{batchesFailed ?? '—'}</DetailItem>
                      <DetailItem label="Events rejected">{eventsRejected ?? '—'}</DetailItem>
                      <DetailItem label="Network sent">{formatBytes(numeric(health.network_bytes_sent))}</DetailItem>
                      <DetailItem label="Network received">{formatBytes(numeric(health.network_bytes_recv))}</DetailItem>
                    </dl>
                    {collectorEntries.length > 0 && (
                      <div className="space-y-2 border-t pt-3">
                        <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Collectors</p>
                        {collectorEntries.map((name) => {
                          const stat = isRecord(collectorStats[name]) ? collectorStats[name] : {}
                          const capability = isRecord(collectorCapabilities[name]) ? collectorCapabilities[name] : {}
                          const status = typeof stat.status === 'string' ? stat.status : capability.available === false ? 'unavailable' : 'unknown'
                          const unsupported = capability.supported === false
                          const impaired = capability.supported === true && capability.available === false
                          const reason = typeof capability.reason === 'string' && capability.reason ? capability.reason : null
                          return (
                            <div key={name} className="text-xs">
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-medium capitalize">{name}</span>
                                <span className={unsupported || impaired || ['failed', 'error', 'degraded', 'unhealthy'].includes(status) ? 'text-amber-500' : 'text-muted-foreground'}>
                                  {status}
                                  {unsupported ? ' · unsupported on this OS' : impaired ? ' · unavailable' : ''}
                                </span>
                              </div>
                              {reason && <p className="mt-0.5 text-muted-foreground">{reason}</p>}
                            </div>
                          )
                        })}
                      </div>
                    )}
                  </>
                )}
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">Investigation shortcuts</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-2">
              <Button asChild variant="outline" size="sm">
                <Link to={`/processes?agent_id=${agent.id}`}>
                  <Cpu className="mr-2 h-4 w-4" /> Process telemetry
                </Link>
              </Button>
              <Button asChild variant="outline" size="sm">
                <Link to={`/services?agent_id=${agent.id}`}>
                  <ServerCog className="mr-2 h-4 w-4" /> Service telemetry
                </Link>
              </Button>
              <Button asChild variant="outline" size="sm">
                <Link to={`/windows-events?agent_id=${agent.id}`}>
                  <Network className="mr-2 h-4 w-4" /> Windows events
                </Link>
              </Button>
              <Button asChild variant="outline" size="sm">
                <Link to={`/alerts?agent_id=${agent.id}`}>
                  <AlertTriangle className="mr-2 h-4 w-4" /> Alerts
                </Link>
              </Button>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="processes">
          <TelemetryCard
            title="Current processes"
            isLoading={processQuery.isLoading}
            isError={processQuery.isError}
            error={processQuery.error}
            onRetry={() => void processQuery.refetch()}
            stale={processQuery.data}
            emptyLabel="No current process telemetry is available for this endpoint."
            rows={processQuery.data?.data ?? []}
            columns={['Process', 'PID / PPID', 'User', 'CPU', 'Memory', 'Executable']}
            render={(process) => (
              <TableRow key={process.id}>
                <TableCell className="font-medium">{process.name}</TableCell>
                <TableCell className="font-mono text-xs">
                  {process.pid} / {process.ppid}
                </TableCell>
                <TableCell className="text-sm">{process.username ?? '—'}</TableCell>
                <TableCell className="text-sm">{process.cpu_percent?.toFixed(1) ?? '—'}%</TableCell>
                <TableCell className="text-sm">
                  {process.memory_rss_mb !== null ? `${process.memory_rss_mb.toFixed(1)} MB` : '—'}
                </TableCell>
                <TableCell className="max-w-[320px]">
                  <code className="block truncate text-xs text-muted-foreground" title={process.exe ?? undefined}>
                    {process.exe ?? '—'}
                  </code>
                </TableCell>
              </TableRow>
            )}
          />
        </TabsContent>

        <TabsContent value="services">
          <TelemetryCard
            title="Windows services"
            isLoading={serviceQuery.isLoading}
            isError={serviceQuery.isError}
            error={serviceQuery.error}
            onRetry={() => void serviceQuery.refetch()}
            stale={serviceQuery.data}
            emptyLabel="No service telemetry is available for this endpoint."
            rows={serviceQuery.data?.data ?? []}
            columns={['Service', 'State', 'Startup', 'Account', 'Executable']}
            render={(service) => (
              <TableRow key={service.id}>
                <TableCell>
                  <Link to={serviceLink(agent.id, service.name)} className="font-medium hover:text-primary hover:underline">
                    {service.name}
                  </Link>
                  <p className="text-xs text-muted-foreground">{service.display_name ?? '—'}</p>
                </TableCell>
                <TableCell>
                  <ServiceStatusBadge status={service.status} />
                </TableCell>
                <TableCell className="text-sm">{service.start_type}</TableCell>
                <TableCell className="text-sm">{service.account ?? '—'}</TableCell>
                <TableCell className="max-w-[320px]">
                  <code className="block truncate text-xs text-muted-foreground" title={service.binary_path ?? undefined}>
                    {service.binary_path ?? '—'}
                  </code>
                </TableCell>
              </TableRow>
            )}
          />
        </TabsContent>

        <TabsContent value="events">
          <TelemetryCard
            title="Windows event records"
            isLoading={eventQuery.isLoading}
            isError={eventQuery.isError}
            error={eventQuery.error}
            onRetry={() => void eventQuery.refetch()}
            emptyLabel="No Windows event records have been collected for this endpoint."
            rows={eventQuery.data?.data ?? []}
            columns={['Time', 'Event', 'Level', 'Channel', 'Message']}
            render={(event) => (
              <TableRow key={event.id}>
                <TableCell className="whitespace-nowrap font-mono text-xs">{formatDate(event.event_timestamp)}</TableCell>
                <TableCell className="font-mono text-xs">{event.event_id}</TableCell>
                <TableCell>
                  <Badge className="badge-info">{event.level}</Badge>
                </TableCell>
                <TableCell className="text-xs">{event.channel ?? event.source ?? '—'}</TableCell>
                <TableCell className="max-w-md">
                  <span className="block truncate text-xs text-muted-foreground" title={event.message}>
                    {event.message || '—'}
                  </span>
                </TableCell>
              </TableRow>
            )}
          />
        </TabsContent>

        <TabsContent value="alerts">
          {alertQuery.isLoading ? (
            <LoadingState label="Loading endpoint alerts…" />
          ) : alertQuery.isError ? (
            <ErrorState message={getApiError(alertQuery.error)} onRetry={() => void alertQuery.refetch()} />
          ) : (alertQuery.data?.data.length ?? 0) === 0 ? (
            <EmptyState title="No alerts for this endpoint" description="Detection rules have not produced alerts for this endpoint." />
          ) : (
            <Card>
              <CardContent className="pt-6">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Alert</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Detected</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {alertQuery.data!.data.map((alert) => (
                      <TableRow key={alert.id}>
                        <TableCell>
                          <Link to={`/alert/${alert.id}`} className="font-medium hover:text-primary hover:underline">
                            {alert.summary}
                          </Link>
                          <p className="text-xs text-muted-foreground">{alert.rule_name ?? 'Unknown rule'}</p>
                        </TableCell>
                        <TableCell>
                          <SeverityBadge severity={alert.severity} />
                        </TableCell>
                        <TableCell>{
                          <AlertStatusBadge status={alert.status} />
                        }</TableCell>
                        <TableCell className="text-sm text-muted-foreground">{formatRelative(alert.created_at)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        <TabsContent value="activity" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Startup persistence inventory</CardTitle>
            </CardHeader>
            <CardContent>
              {startupQuery.isLoading ? (
                <LoadingState label="Loading startup inventory…" />
              ) : startupQuery.isError ? (
                <ErrorState message={getApiError(startupQuery.error)} onRetry={() => void startupQuery.refetch()} />
              ) : (startupQuery.data?.length ?? 0) === 0 ? (
                <EmptyState title="No startup entries collected" description="The agent has not reported startup persistence entries for this endpoint." />
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Name</TableHead>
                      <TableHead>Source</TableHead>
                      <TableHead>Context</TableHead>
                      <TableHead>State</TableHead>
                      <TableHead>Command</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {startupQuery.data!.map((entry) => (
                      <TableRow key={entry.id}>
                        <TableCell className="font-medium">{entry.name}</TableCell>
                        <TableCell>
                          <Badge className="badge-info">{entry.source}</Badge>
                        </TableCell>
                        <TableCell className="text-sm">{entry.user_context ?? '—'}</TableCell>
                        <TableCell>
                          <Badge className={entry.enabled ? 'badge-success' : 'badge-offline'}>
                            {entry.enabled ? 'Enabled' : 'Disabled'}
                          </Badge>
                        </TableCell>
                        <TableCell className="max-w-md">
                          <code className="block truncate text-xs text-muted-foreground" title={entry.command ?? undefined}>
                            {entry.command ?? '—'}
                          </code>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <Clock className="h-4 w-4" /> Activity history
              </CardTitle>
            </CardHeader>
            <CardContent>
              <EmptyState
                icon={<ShieldAlert className="h-10 w-10" />}
                title="No endpoint activity timeline endpoint"
                description="The backend does not expose an endpoint-scoped activity feed. Use the Audit Log for administrative actions, Windows Events for host activity, and each alert's history for analyst actions."
                action={
                  <Button asChild variant="outline" size="sm">
                    <Link to="/audit">Open audit log</Link>
                  </Button>
                }
              />
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  )
}

function TelemetryCard<T extends { id: string }>({
  title,
  isLoading,
  isError,
  error,
  onRetry,
  stale,
  emptyLabel,
  rows,
  columns,
  render,
}: {
  title: string
  isLoading: boolean
  isError: boolean
  error: unknown
  onRetry: () => void
  stale?: { is_stale?: boolean; stale_agents?: number; snapshot_at?: string | null }
  emptyLabel: string
  rows: T[]
  columns: string[]
  render: (row: T) => React.ReactNode
}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{title}</CardTitle>
      </CardHeader>
      <CardContent>
        {isLoading ? (
          <LoadingState label={`Loading ${title.toLowerCase()}…`} />
        ) : isError ? (
          <ErrorState message={getApiError(error)} onRetry={onRetry} />
        ) : (
          <>
            {stale && <StaleBanner isStale={stale.is_stale} staleAgents={stale.stale_agents} snapshotAt={stale.snapshot_at} label={title.toLowerCase()} />}
            {rows.length === 0 ? (
              <EmptyState title="No telemetry available" description={emptyLabel} />
            ) : (
              <div className="table-container">
                <Table>
                  <TableHeader>
                    <TableRow>
                      {columns.map((column) => (
                        <TableHead key={column}>{column}</TableHead>
                      ))}
                    </TableRow>
                  </TableHeader>
                  <TableBody>{rows.map(render)}</TableBody>
                </Table>
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  )
}

export default EndpointDetailPage