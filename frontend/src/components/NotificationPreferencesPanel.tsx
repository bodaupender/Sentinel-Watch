import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import api from '@lib/api'
import { getApiError } from '@lib/api-contracts'
import { Button } from '@components/ui/button'
import { Label } from '@components/ui/label'
import { Switch } from '@components/ui/switch'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@components/ui/select'
import { ErrorState, LoadingState } from '@components/ui/states'

interface NotificationPreferences {
  email_enabled: boolean
  in_app_enabled: boolean
  security_enabled: boolean
  organization_enabled: boolean
  soc_enabled: boolean
  reports_enabled: boolean
  min_severity: string
  digest_frequency: string
}

const DEFAULTS: NotificationPreferences = {
  email_enabled: true,
  in_app_enabled: true,
  security_enabled: true,
  organization_enabled: true,
  soc_enabled: true,
  reports_enabled: true,
  min_severity: 'high',
  digest_frequency: 'daily',
}

export function NotificationPreferencesPanel() {
  const queryClient = useQueryClient()
  const [form, setForm] = useState<NotificationPreferences>(DEFAULTS)
  const query = useQuery({
    queryKey: ['notifications', 'preferences'],
    queryFn: async () => (await api.get<NotificationPreferences>('/api/v1/notifications/preferences')).data,
  })

  useEffect(() => {
    if (query.data) setForm(query.data)
  }, [query.data])

  const save = useMutation({
    mutationFn: async () => (await api.put<NotificationPreferences>('/api/v1/notifications/preferences', form)).data,
    onSuccess: (data) => {
      setForm(data)
      void queryClient.invalidateQueries({ queryKey: ['notifications', 'preferences'] })
      toast.success('Notification preferences saved')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  if (query.isLoading) return <LoadingState label="Loading notification preferences…" />
  if (query.isError) {
    return <ErrorState message={getApiError(query.error)} onRetry={() => void query.refetch()} />
  }

  const channels: Array<{ key: keyof NotificationPreferences; label: string; description: string }> = [
    { key: 'in_app_enabled', label: 'In-app notifications', description: 'Show notifications in the header and notification center.' },
    { key: 'email_enabled', label: 'Email notifications', description: 'Receive eligible notifications at your account email address.' },
    { key: 'security_enabled', label: 'Account security', description: 'Password resets, sign-in warnings and account lockouts.' },
    { key: 'organization_enabled', label: 'Organization updates', description: 'Invitations and membership changes.' },
    { key: 'soc_enabled', label: 'SOC operations', description: 'Alerts, assignments, escalations and endpoint health.' },
    { key: 'reports_enabled', label: 'Scheduled reports', description: 'Daily digests, weekly SOC reports and monthly summaries.' },
  ]

  return (
    <div className="space-y-4">
      {channels.map((item) => (
        <div key={item.key} className="flex items-center justify-between gap-4 rounded-md border p-4">
          <div>
            <p className="text-sm font-medium">{item.label}</p>
            <p className="text-xs text-muted-foreground">{item.description}</p>
          </div>
          <Switch
            aria-label={item.label}
            checked={Boolean(form[item.key])}
            onCheckedChange={(checked) => setForm((current) => ({ ...current, [item.key]: checked }))}
          />
        </div>
      ))}
      <div className="grid gap-4 rounded-md border p-4 sm:grid-cols-2">
        <div className="space-y-2">
          <Label htmlFor="notification-min-severity">Email alert threshold</Label>
          <Select value={form.min_severity} onValueChange={(value) => setForm((current) => ({ ...current, min_severity: value }))}>
            <SelectTrigger id="notification-min-severity"><SelectValue /></SelectTrigger>
            <SelectContent>
              {['critical', 'high', 'medium', 'low', 'info'].map((value) => (
                <SelectItem key={value} value={value} className="capitalize">{value}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          <p className="text-xs text-muted-foreground">Applies to SOC alert emails allowed by your organization policy.</p>
        </div>
        <div className="space-y-2">
          <Label htmlFor="notification-digest">Preferred report frequency</Label>
          <Select value={form.digest_frequency} onValueChange={(value) => setForm((current) => ({ ...current, digest_frequency: value }))}>
            <SelectTrigger id="notification-digest"><SelectValue /></SelectTrigger>
            <SelectContent>
              {['off', 'daily', 'weekly', 'monthly'].map((value) => (
                <SelectItem key={value} value={value} className="capitalize">{value}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          <p className="text-xs text-muted-foreground">Schedule timing is controlled by the organization notification policy.</p>
        </div>
      </div>
      <Button onClick={() => save.mutate()} disabled={save.isPending}>
        {save.isPending ? 'Saving…' : 'Save preferences'}
      </Button>
    </div>
  )
}
