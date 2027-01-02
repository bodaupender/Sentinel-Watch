import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import api from '@lib/api'
import { Button } from '@components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@components/ui/card'

interface Policy {
  enabled: boolean
  selected: boolean
  permitted: boolean
  storage_ready: boolean
  delivery_configured: boolean
}

const path = '/api/v1/auth/registration/settings'

export function RegistrationSettings({ userId }: { userId: string }) {
  const client = useQueryClient()
  const queryKey = ['registration-settings', userId]
  const settings = useQuery({
    queryKey,
    queryFn: async () => (await api.get<Policy>(path, { timeout: 10000 })).data,
    retry: false,
    staleTime: 0,
  })
  const change = useMutation({
    mutationFn: async (enabled: boolean) => (await api.put<Policy>(path, { enabled }, { timeout: 10000 })).data,
    onSuccess: data => client.setQueryData(queryKey, data),
    onSettled: () => {
      void client.invalidateQueries({ queryKey: ['registration-status'] })
      void settings.refetch()
    },
  })
  const policy = settings.data
  return (
    <Card>
      <CardHeader>
        <CardTitle>Account registration</CardTitle>
        <CardDescription>
          This setting applies to both the local and online dashboards. Each verified user starts
          in a separate organization with no access to your devices or alerts.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {settings.isError ? (
          <p role="alert">Could not read the registration policy. <Button variant="outline" onClick={() => void settings.refetch()}>Retry</Button></p>
        ) : !policy ? <p>Checking registration settings…</p> : (
          <>
            <p role="status">Registration is {policy.enabled ? 'open' : 'closed'}.</p>
            {!policy.permitted && <p>The server has disabled public registration.</p>}
            {!policy.storage_ready && <p>Check the private policy directory on the backend.</p>}
            {!policy.delivery_configured && <p>Configure Brevo and enable the email worker on the backend.</p>}
            <Button type="button" variant={policy.selected ? 'outline' : 'default'}
              disabled={settings.isFetching || change.isPending || !policy.storage_ready ||
                (!policy.selected && (!policy.permitted || !policy.delivery_configured))}
              onClick={() => {
                if (policy.selected || window.confirm('Allow anyone with a verified email to create a new organization on this server?')) {
                  change.mutate(!policy.selected)
                }
              }}>
              {change.isPending ? 'Saving…' : policy.selected ? 'Pause registration' : 'Open registration'}
            </Button>
          </>
        )}
        {change.isError && <p role="alert">Could not confirm the change. Check the server settings and try again.</p>}
      </CardContent>
    </Card>
  )
}
