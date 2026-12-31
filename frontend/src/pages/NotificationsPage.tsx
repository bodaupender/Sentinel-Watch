import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { Bell, CheckCheck, Mail, Send, Settings2 } from 'lucide-react'
import { toast } from 'sonner'
import api from '@lib/api'
import { asArray, formatDateTime, getApiError } from '@lib/api-contracts'
import { PageHeader } from '@components/PageHeader'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@components/ui/card'
import { Button } from '@components/ui/button'
import { Badge } from '@components/ui/badge'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@components/ui/tabs'
import { Switch } from '@components/ui/switch'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@components/ui/table'
import { EmptyState, ErrorState, LoadingState } from '@components/ui/states'
import { NotificationPreferencesPanel } from '@components/NotificationPreferencesPanel'

interface NotificationItem {
  id: string
  kind: string
  category: string
  severity: string | null
  title: string
  body: string | null
  action_url: string | null
  read_at: string | null
  created_at: string
}

interface NotificationList {
  data: NotificationItem[]
  unread_count: number
  total: number
}

interface OutboxItem {
  id: string
  kind: string
  category: string
  severity: string | null
  subject: string
  status: string
  attempts: number
  max_attempts: number
  last_error: string | null
  delivery_status: string | null
  created_at: string
}

interface Policy {
  email_enabled: boolean
  critical_alerts: boolean
  high_alerts: boolean
  endpoint_events: boolean
  membership_events: boolean
  cooldown_seconds: number
  max_emails_per_hour: number
  digest_frequency: string
  digest_hour_utc: number
  digest_weekday: number
}

interface Stats {
  by_status: Record<string, number>
  by_kind: Record<string, number>
  email_enabled: boolean
  provider: string
  provider_configured: boolean
  soc_alert_email_delivery_enabled: boolean
}

interface OrganizationSummary {
  id: string
  name: string
  role: string
}

const EMPTY_POLICY: Policy = {
  email_enabled: false,
  critical_alerts: true,
  high_alerts: false,
  endpoint_events: true,
  membership_events: true,
  cooldown_seconds: 300,
  max_emails_per_hour: 20,
  digest_frequency: 'daily',
  digest_hour_utc: 7,
  digest_weekday: 1,
}

function statusBadge(status: string) {
  if (status === 'sent') return 'badge-success'
  if (status === 'failed') return 'badge-critical'
  if (status === 'suppressed') return 'badge-stale'
  return 'badge-info'
}

export function NotificationsPage() {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()
  const tab = searchParams.get('tab') || 'inbox'
  const [unreadOnly, setUnreadOnly] = useState(false)

  const organizationsQuery = useQuery({
    queryKey: ['organizations'],
    queryFn: async () => asArray<OrganizationSummary>((await api.get('/api/v1/organizations')).data),
  })
  const organizations = organizationsQuery.data ?? []

  const inboxQuery = useQuery({
    queryKey: ['notifications', 'inbox', unreadOnly],
    queryFn: async () => (await api.get<NotificationList>('/api/v1/notifications', { params: { limit: 50, unread_only: unreadOnly } })).data,
    refetchInterval: 30_000,
  })

  const markRead = useMutation({
    mutationFn: async (id: string) => api.post(`/api/v1/notifications/${id}/read`),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['notifications'] })
    },
    onError: (error) => toast.error(getApiError(error)),
  })
  const markAllRead = useMutation({
    mutationFn: async () => api.post('/api/v1/notifications/read-all'),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['notifications'] })
      toast.success('All notifications marked as read')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const openNotification = (item: NotificationItem) => {
    if (!item.read_at) markRead.mutate(item.id)
    if (!item.action_url) return
    try {
      const target = new URL(item.action_url, window.location.origin)
      // Notifications may only navigate inside this application. External
      // links are ignored instead of becoming an open redirect.
      if (target.origin === window.location.origin) {
        navigate(target.pathname + target.search + target.hash)
      }
    } catch {
      // Ignore malformed legacy links.
    }
  }

  return (
    <div>
      <PageHeader
        title="Notifications"
        description="In-app notification center, delivery preferences and administrative email history."
        meta={<span>Notifications are scoped to your account and selected organization.</span>}
      />
      <Tabs value={tab} onValueChange={(value) => setSearchParams({ tab: value })}>
        <TabsList className="flex h-auto flex-wrap justify-start">
          <TabsTrigger value="inbox"><Bell className="mr-2 h-4 w-4" /> Inbox</TabsTrigger>
          <TabsTrigger value="preferences"><Settings2 className="mr-2 h-4 w-4" /> Preferences</TabsTrigger>
          {organizations.some((org) => org.role === 'owner' || org.role === 'admin') && (
            <TabsTrigger value="administration"><Mail className="mr-2 h-4 w-4" /> Delivery administration</TabsTrigger>
          )}
        </TabsList>

        <TabsContent value="inbox">
          <Card>
            <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <CardTitle className="text-base">Notification center</CardTitle>
                <CardDescription>
                  {inboxQuery.data ? `${inboxQuery.data.unread_count} unread of ${inboxQuery.data.total} notifications` : 'Loading your notifications.'}
                </CardDescription>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <label className="flex items-center gap-2 text-sm text-muted-foreground">
                  <Switch checked={unreadOnly} onCheckedChange={setUnreadOnly} aria-label="Show unread only" /> Unread only
                </label>
                <Button variant="outline" size="sm" disabled={markAllRead.isPending || !inboxQuery.data?.unread_count} onClick={() => markAllRead.mutate()}>
                  <CheckCheck className="mr-2 h-4 w-4" /> Mark all read
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              {inboxQuery.isLoading ? <LoadingState label="Loading notifications…" /> : inboxQuery.isError ? (
                <ErrorState message={getApiError(inboxQuery.error)} onRetry={() => void inboxQuery.refetch()} />
              ) : (inboxQuery.data?.data ?? []).length === 0 ? (
                <EmptyState title="No notifications" description={unreadOnly ? 'All notifications have been read.' : 'Account, security and SOC notifications will appear here.'} />
              ) : (
                <div className="space-y-2">
                  {(inboxQuery.data?.data ?? []).map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => openNotification(item)}
                      className={`flex w-full items-start gap-3 rounded-md border p-3 text-left transition-colors hover:bg-accent ${item.read_at ? 'bg-card' : 'border-primary/40 bg-primary/5'}`}
                    >
                      <Bell className={`mt-0.5 h-4 w-4 shrink-0 ${item.severity === 'critical' ? 'text-red-500' : item.severity === 'high' ? 'text-orange-500' : 'text-primary'}`} />
                      <span className="min-w-0 flex-1">
                        <span className="flex flex-wrap items-center gap-2">
                          <span className="font-medium">{item.title}</span>
                          {!item.read_at && <Badge variant="outline">Unread</Badge>}
                          <Badge variant="outline" className="capitalize">{item.category}</Badge>
                        </span>
                        {item.body && <span className="mt-1 block text-sm text-muted-foreground">{item.body}</span>}
                        <span className="mt-1 block text-xs text-muted-foreground">{formatDateTime(item.created_at)}</span>
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="preferences">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Notification preferences</CardTitle>
              <CardDescription>Choose channels, categories and severity thresholds for your account in this organization.</CardDescription>
            </CardHeader>
            <CardContent><NotificationPreferencesPanel /></CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="administration">
          <AdminPanel organizations={organizations} />
        </TabsContent>
      </Tabs>
    </div>
  )
}

function AdminPanel({ organizations }: { organizations: OrganizationSummary[] }) {
  const isAdmin = organizations.some((org) => org.role === 'owner' || org.role === 'admin')
  const queryClient = useQueryClient()
  const [statusFilter, setStatusFilter] = useState('all')
  const [policy, setPolicy] = useState<Policy>(EMPTY_POLICY)

  const statsQuery = useQuery({
    queryKey: ['notifications', 'stats'],
    queryFn: async () => (await api.get<Stats>('/api/v1/notifications/stats')).data,
    enabled: isAdmin,
  })
  const policyQuery = useQuery({
    queryKey: ['notifications', 'policy'],
    queryFn: async () => (await api.get<Policy>('/api/v1/notifications/policy')).data,
    enabled: isAdmin,
  })
  useEffect(() => { if (policyQuery.data) setPolicy(policyQuery.data) }, [policyQuery.data])

  const outboxQuery = useQuery({
    queryKey: ['notifications', 'outbox', statusFilter],
    queryFn: async () => (await api.get<{ data: OutboxItem[]; total: number }>('/api/v1/notifications/outbox', {
      params: { limit: 100, ...(statusFilter !== 'all' ? { status: statusFilter } : {}) },
    })).data,
    enabled: isAdmin,
  })

  const savePolicy = useMutation({
    mutationFn: async () => (await api.put<Policy>('/api/v1/notifications/policy', policy)).data,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['notifications', 'policy'] })
      toast.success('Organization notification policy saved')
    },
    onError: (error) => toast.error(getApiError(error)),
  })
  const retry = useMutation({
    mutationFn: async (id: string) => api.post(`/api/v1/notifications/outbox/${id}/retry`),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['notifications'] })
      toast.success('Delivery queued for retry')
    },
    onError: (error) => toast.error(getApiError(error)),
  })
  const runReport = useMutation({
    mutationFn: async (reportType: string) => api.post('/api/v1/notifications/reports/run', { report_type: reportType }),
    onSuccess: (response) => {
      void queryClient.invalidateQueries({ queryKey: ['notifications'] })
      toast.success(`Report generation queued (${response.data?.queued ?? 0} recipients)`)
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  if (!isAdmin) return <EmptyState title="Administrator access required" description="Only organization owners and administrators can manage delivery settings." />

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Delivery status</CardTitle>
          <CardDescription>
            Email delivery is {statsQuery.data?.email_enabled ? 'enabled' : 'disabled'}. Automatic SOC alert emails are{' '}
            {statsQuery.data?.soc_alert_email_delivery_enabled ? 'enabled' : 'disabled (validated gate)'}. Provider: {statsQuery.data?.provider ?? '—'}.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {statsQuery.isLoading ? <LoadingState label="Loading delivery statistics…" /> : statsQuery.isError ? (
            <ErrorState message={getApiError(statsQuery.error)} onRetry={() => void statsQuery.refetch()} />
          ) : (
            <div className="flex flex-wrap gap-2">
              {Object.entries(statsQuery.data?.by_status ?? {}).map(([status, count]) => (
                <Badge key={status} variant="outline" className="capitalize">{status}: {count}</Badge>
              ))}
              {Object.keys(statsQuery.data?.by_status ?? {}).length === 0 && <span className="text-sm text-muted-foreground">No delivery attempts yet.</span>}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Organization policy</CardTitle>
          <CardDescription>Controls email eligibility, cooldowns, storm protection and scheduled reports for this organization.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {policyQuery.isLoading ? <LoadingState label="Loading policy…" /> : policyQuery.isError ? (
            <ErrorState message={getApiError(policyQuery.error)} onRetry={() => void policyQuery.refetch()} />
          ) : (
            <>
              <div className="grid gap-3 sm:grid-cols-2">
                {([
                  ['email_enabled', 'Allow organization email delivery'],
                  ['critical_alerts', 'Email critical alerts'],
                  ['high_alerts', 'Email high severity alerts'],
                  ['endpoint_events', 'Email endpoint health events'],
                  ['membership_events', 'Email membership changes'],
                ] as Array<[keyof Policy, string]>).map(([key, label]) => (
                  <div key={key} className="flex items-center justify-between gap-3 rounded-md border p-3">
                    <span className="text-sm">{label}</span>
                    <Switch aria-label={label} checked={Boolean(policy[key])} onCheckedChange={(checked) => setPolicy((current) => ({ ...current, [key]: checked }))} />
                  </div>
                ))}
              </div>
              <div className="grid gap-3 sm:grid-cols-4">
                <label className="space-y-1 text-sm">
                  <span className="text-xs text-muted-foreground">Cooldown (seconds)</span>
                  <input type="number" min={0} max={86400} className="h-9 w-full rounded-md border border-input bg-background px-2" value={policy.cooldown_seconds} onChange={(event) => setPolicy((current) => ({ ...current, cooldown_seconds: Number(event.target.value) || 0 }))} />
                </label>
                <label className="space-y-1 text-sm">
                  <span className="text-xs text-muted-foreground">Max emails / hour</span>
                  <input type="number" min={1} max={1000} className="h-9 w-full rounded-md border border-input bg-background px-2" value={policy.max_emails_per_hour} onChange={(event) => setPolicy((current) => ({ ...current, max_emails_per_hour: Number(event.target.value) || 1 }))} />
                </label>
                <div className="space-y-1">
                  <span className="text-xs text-muted-foreground">Report schedule</span>
                  <Select value={policy.digest_frequency} onValueChange={(value) => setPolicy((current) => ({ ...current, digest_frequency: value }))}>
                    <SelectTrigger aria-label="Report schedule"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {['off', 'daily', 'weekly', 'monthly'].map((value) => <SelectItem key={value} value={value} className="capitalize">{value}</SelectItem>)}
                    </SelectContent>
                  </Select>
                </div>
                <label className="space-y-1 text-sm">
                  <span className="text-xs text-muted-foreground">Report hour (UTC)</span>
                  <input type="number" min={0} max={23} className="h-9 w-full rounded-md border border-input bg-background px-2" value={policy.digest_hour_utc} onChange={(event) => setPolicy((current) => ({ ...current, digest_hour_utc: Math.min(23, Math.max(0, Number(event.target.value) || 0)) }))} />
                </label>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button onClick={() => savePolicy.mutate()} disabled={savePolicy.isPending}>{savePolicy.isPending ? 'Saving…' : 'Save policy'}</Button>
                {['daily', 'weekly', 'monthly'].map((reportType) => (
                  <Button key={reportType} variant="outline" disabled={runReport.isPending} onClick={() => runReport.mutate(reportType)}>
                    <Send className="mr-2 h-4 w-4" /> Run {reportType} report
                  </Button>
                ))}
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="text-base">Delivery history</CardTitle>
            <CardDescription>Durable outbox records for this organization. Suppressed entries show the policy reason.</CardDescription>
          </div>
          <Select value={statusFilter} onValueChange={setStatusFilter}>
            <SelectTrigger className="w-40" aria-label="Delivery status filter"><SelectValue /></SelectTrigger>
            <SelectContent>
              {['all', 'pending', 'processing', 'sent', 'retry', 'failed', 'suppressed'].map((value) => <SelectItem key={value} value={value} className="capitalize">{value}</SelectItem>)}
            </SelectContent>
          </Select>
        </CardHeader>
        <CardContent>
          {outboxQuery.isLoading ? <LoadingState label="Loading delivery history…" /> : outboxQuery.isError ? (
            <ErrorState message={getApiError(outboxQuery.error)} onRetry={() => void outboxQuery.refetch()} />
          ) : (outboxQuery.data?.data ?? []).length === 0 ? (
            <EmptyState title="No delivery records" description="Queued, sent, failed and suppressed emails appear here." />
          ) : (
            <div className="table-container">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Notification</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Attempts</TableHead>
                    <TableHead>Reason</TableHead>
                    <TableHead>Queued</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(outboxQuery.data?.data ?? []).map((item) => (
                    <TableRow key={item.id}>
                      <TableCell>
                        <p className="text-sm font-medium">{item.subject}</p>
                        <p className="text-xs text-muted-foreground">{item.kind}</p>
                      </TableCell>
                      <TableCell><Badge className={statusBadge(item.status)}>{item.delivery_status || item.status}</Badge></TableCell>
                      <TableCell className="text-sm">{item.attempts}/{item.max_attempts}</TableCell>
                      <TableCell className="max-w-48 truncate text-xs text-muted-foreground" title={item.last_error ?? ''}>{item.last_error ?? '—'}</TableCell>
                      <TableCell className="text-sm text-muted-foreground">{formatDateTime(item.created_at)}</TableCell>
                      <TableCell className="text-right">
                        {item.status === 'failed' || item.status === 'retry' ? (
                          <Button variant="ghost" size="sm" disabled={retry.isPending} onClick={() => retry.mutate(item.id)}>Retry</Button>
                        ) : null}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
