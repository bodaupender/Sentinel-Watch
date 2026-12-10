import { useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { AlertTriangle, ArrowLeft, Clock, Info, RefreshCw, ServerCog, Shield, ShieldAlert } from 'lucide-react'
import { useQuery } from '@tanstack/react-query'
import api from '@lib/api'
import { formatDate, isRecord } from '@lib/api-contracts'
import { Card, CardContent, CardHeader, CardTitle } from '@components/ui/card'
import { Badge } from '@components/ui/badge'
import { Button } from '@components/ui/button'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@components/ui/tabs'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@components/ui/table'
import { PageHeader } from '@components/PageHeader'
import { ServiceStatusBadge } from '@components/StatusBadge'
import { EmptyState, LoadingState } from '@components/ui/states'
import { ApiErrorState, ApiPendingState } from '@components/ApiState'
import { isQueryPaused } from '@lib/queryState'

interface ServiceDetail {
  id: string
  agent_id: string
  agent_hostname?: string | null
  collected_at: string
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

interface Indicator {
  label: string
  detail: string
  severity: 'warning' | 'review'
}

function deriveIndicators(service: ServiceDetail): Indicator[] {
  const indicators: Indicator[] = []
  const path = service.binary_path?.trim() ?? ''
  const lower = path.toLowerCase()
  if (path && /\\(users|temp|tmp|appdata|public|downloads)\\/.test(lower)) {
    indicators.push({
      label: 'User-writable executable location',
      detail: 'The executable path is under a user profile or temporary directory. Standard Windows services normally run from Program Files or System32.',
      severity: 'warning',
    })
  }
  if (path && /\\users\\public\\/.test(lower)) {
    indicators.push({
      label: 'Public profile path',
      detail: 'The service binary is in a path writable by any local user.',
      severity: 'warning',
    })
  }
  if (/^[a-z]:\\[^" ]+ [^" ]+/.test(path) && !path.startsWith('"')) {
    indicators.push({
      label: 'Unquoted path containing spaces',
      detail: 'An unquoted service path with spaces can be interpreted ambiguously by Windows. Confirm the intended executable.',
      severity: 'warning',
    })
  }
  if (service.account && /localsystem/i.test(service.account) && /\\(users|temp|appdata|public)\\/.test(lower)) {
    indicators.push({
      label: 'Privileged account with user-writable binary',
      detail: 'The service runs as LocalSystem while its executable is in a user-writable location. This combination is a common privilege-escalation pattern.',
      severity: 'warning',
    })
  }
  if (service.account && /^(\.\\)?[^\\]+$/.test(service.account) && !/localsystem|localservice|networkservice|nt authority|nt service/i.test(service.account)) {
    indicators.push({
      label: 'Custom service account',
      detail: `The service uses the account "${service.account}". Verify that this account is expected and has only the required privileges.`,
      severity: 'review',
    })
  }
  const normalizedStartType = service.start_type?.toLowerCase()
  const normalizedStatus = service.status?.toLowerCase()
  if ((normalizedStartType === 'auto' || normalizedStartType === 'automatic') && normalizedStatus === 'stopped') {
    indicators.push({
      label: 'Automatic service not running',
      detail: 'The service is configured to start automatically but is currently stopped. This may be normal during maintenance or may indicate a failed start.',
      severity: 'review',
    })
  }
  return indicators
}

function Detail({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs font-medium uppercase tracking-wide text-muted-foreground">{label}</dt>
      <dd className="mt-1 break-words text-sm">{children}</dd>
    </div>
  )
}

export function ServiceInvestigationPage() {
  const { id } = useParams<{ id: string }>()
  const [activeTab, setActiveTab] = useState('overview')

  const serviceQuery = useQuery<ServiceDetail>({
    queryKey: ['service', 'detail', id],
    queryFn: async () => (await api.get(`/api/v1/telemetry/services/${id}`)).data,
    enabled: Boolean(id),
    refetchInterval: 30_000,
    retry: 1,
  })

  const service = serviceQuery.data

  if (serviceQuery.isLoading) return <LoadingState label="Loading service telemetry…" className="min-h-[50vh]" />
  if (isQueryPaused({ data: serviceQuery.data, fetchStatus: serviceQuery.fetchStatus })) return <ApiPendingState resource="service telemetry" onRetry={() => void serviceQuery.refetch()} className="min-h-[50vh]" />
  if (serviceQuery.isError) {
    return <ApiErrorState error={serviceQuery.error} resource="service telemetry" onRetry={() => void serviceQuery.refetch()} className="min-h-[50vh]" />
  }
  if (!service) {
    return (
      <EmptyState
        icon={<ServerCog className="h-10 w-10" />}
        title="Service not found"
        description="This service telemetry record is no longer available."
        action={
          <Button asChild variant="outline">
            <Link to="/services">
              <ArrowLeft className="mr-2 h-4 w-4" /> Back to services
            </Link>
          </Button>
        }
        className="min-h-[50vh]"
      />
    )
  }

  const indicators = deriveIndicators(service)
  const dependencies = Array.isArray(service.dependencies) ? service.dependencies : []
  const raw = isRecord(service) ? service : {}

  return (
    <div>
      <div className="mb-4">
        <Button asChild variant="ghost" size="sm">
          <Link to="/services">
            <ArrowLeft className="mr-2 h-4 w-4" /> Services
          </Link>
        </Button>
      </div>

      <PageHeader
        title={service.display_name || service.name}
        description={`Service telemetry from ${service.agent_hostname ?? service.agent_id}`}
        meta={
          <>
            <ServiceStatusBadge status={service.status} />
            <Badge className="badge-info">{service.start_type}</Badge>
            <span>Collected {formatDate(service.collected_at)}</span>
          </>
        }
        actions={
          <Button variant="outline" size="sm" onClick={() => void serviceQuery.refetch()} disabled={serviceQuery.isFetching}>
            <RefreshCw className={`mr-2 h-4 w-4 ${serviceQuery.isFetching ? 'animate-spin' : ''}`} /> Refresh
          </Button>
        }
      />

      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="flex h-auto w-full flex-wrap justify-start gap-1">
          <TabsTrigger value="overview">
            <Info className="mr-2 h-4 w-4" /> Overview
          </TabsTrigger>
          <TabsTrigger value="security">
            <Shield className="mr-2 h-4 w-4" /> Security review
          </TabsTrigger>
          <TabsTrigger value="raw">
            <Clock className="mr-2 h-4 w-4" /> Raw telemetry
          </TabsTrigger>
        </TabsList>

        <TabsContent value="overview" className="space-y-4">
          <div className="grid gap-4 lg:grid-cols-3">
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="text-base">Service configuration</CardTitle>
              </CardHeader>
              <CardContent>
                <dl className="grid gap-4 sm:grid-cols-2">
                  <Detail label="Service name">
                    <code className="font-mono text-xs">{service.name}</code>
                  </Detail>
                  <Detail label="Display name">{service.display_name ?? '—'}</Detail>
                  <Detail label="State">
                    <ServiceStatusBadge status={service.status} />
                  </Detail>
                  <Detail label="Startup type">{service.start_type}</Detail>
                  <Detail label="Service account">{service.account ?? 'Not reported'}</Detail>
                  <Detail label="Process ID">{service.pid ?? 'Not running'}</Detail>
                  <Detail label="Service type">{service.service_type ?? '—'}</Detail>
                  <Detail label="Telemetry sequence">{service.sequence}</Detail>
                  <Detail label="Endpoint">{service.agent_hostname ?? service.agent_id}</Detail>
                  <Detail label="Last collected">{formatDate(service.collected_at)}</Detail>
                  <Detail label="Description">
                    <span className="text-muted-foreground">{service.description ?? 'No description provided by the service.'}</span>
                  </Detail>
                  <Detail label="Dependencies">
                    {dependencies.length ? (
                      <span className="flex flex-wrap gap-1">
                        {dependencies.map((dependency) => (
                          <Badge key={dependency} className="badge-info">
                            {dependency}
                          </Badge>
                        ))}
                      </span>
                    ) : (
                      'None reported'
                    )}
                  </Detail>
                </dl>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-base">Executable</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <div>
                  <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Binary path</p>
                  <code className="mt-1 block break-all rounded bg-muted p-2 text-xs">{service.binary_path ?? 'Not reported'}</code>
                </div>
                <div>
                  <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">SHA-256</p>
                  <code className="mt-1 block break-all rounded bg-muted p-2 font-mono text-xs">{service.exe_sha256 ?? 'Not collected'}</code>
                </div>
                <div className="rounded-md border border-amber-500/30 bg-amber-500/5 p-3 text-xs text-muted-foreground">
                  The telemetry API does not provide Authenticode signer or file-reputation data for services. No signature claim is shown here.
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="security" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Configuration indicators</CardTitle>
            </CardHeader>
            <CardContent>
              {indicators.length === 0 ? (
                <EmptyState
                  icon={<Shield className="h-10 w-10 text-emerald-500" />}
                  title="No configuration indicators"
                  description="The checks on this page did not flag the reported path, account or start configuration. This is not a guarantee that the service is benign; review endpoint alerts for detection evidence."
                />
              ) : (
                <div className="space-y-3">
                  {indicators.map((indicator) => (
                    <div
                      key={indicator.label}
                      className={`rounded-md border p-4 ${indicator.severity === 'warning' ? 'border-amber-500/40 bg-amber-500/5' : 'border-border bg-muted/30'}`}
                    >
                      <div className="flex items-start gap-3">
                        <ShieldAlert className={`mt-0.5 h-4 w-4 shrink-0 ${indicator.severity === 'warning' ? 'text-amber-500' : 'text-muted-foreground'}`} />
                        <div>
                          <p className="text-sm font-medium">{indicator.label}</p>
                          <p className="mt-1 text-sm text-muted-foreground">{indicator.detail}</p>
                          <Badge className={indicator.severity === 'warning' ? 'badge-high mt-2' : 'badge-info mt-2'}>
                            {indicator.severity === 'warning' ? 'Review recommended' : 'Context to verify'}
                          </Badge>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
              <div className="mt-4 rounded-md border bg-muted/30 p-3 text-xs text-muted-foreground">
                These indicators are derived in the browser from the service path, account and state returned by the telemetry API. They are
                configuration observations, not detection-engine findings. Confirm them against the executable, its signature and related alerts
                before taking action.
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="raw">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Raw service telemetry</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="table-container">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Field</TableHead>
                      <TableHead>Value</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {Object.entries(raw).map(([key, value]) => (
                      <TableRow key={key}>
                        <TableCell className="font-mono text-xs">{key}</TableCell>
                        <TableCell className="max-w-3xl">
                          <code className="block whitespace-pre-wrap break-all text-xs text-muted-foreground">
                            {value === null || value === undefined ? '—' : typeof value === 'object' ? JSON.stringify(value) : String(value)}
                          </code>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              <div className="mt-4 flex items-start gap-2 text-xs text-muted-foreground">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <p>
                  The backend exposes the latest service telemetry record, not a configuration-change history. Historical changes cannot be
                  reconstructed from this API.
                </p>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  )
}

export default ServiceInvestigationPage