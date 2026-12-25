import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import api from '@lib/api'
import { asArray, formatDateTime, getApiError } from '@lib/api-contracts'
import { Button } from '@components/ui/button'
import { Input } from '@components/ui/input'
import { Label } from '@components/ui/label'
import { Badge } from '@components/ui/badge'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@components/ui/table'
import { EmptyState, ErrorState, LoadingState } from '@components/ui/states'

interface Invitation {
  id: string
  email: string
  role: string
  status: string
  expires_at: string
  created_at: string
  last_sent_at: string | null
}

export function OrganizationInvitationsPanel({ organizationId }: { organizationId: string }) {
  const queryClient = useQueryClient()
  const [email, setEmail] = useState('')
  const [role, setRole] = useState('viewer')
  const query = useQuery({
    queryKey: ['organizations', organizationId, 'invitations'],
    queryFn: async () => asArray<Invitation>((await api.get(`/api/v1/organizations/${organizationId}/invitations`)).data),
    enabled: Boolean(organizationId),
  })

  const invalidate = () => void queryClient.invalidateQueries({ queryKey: ['organizations', organizationId, 'invitations'] })
  const create = useMutation({
    mutationFn: async () => api.post(`/api/v1/organizations/${organizationId}/invitations`, { email: email.trim(), role }),
    onSuccess: () => {
      setEmail('')
      setRole('viewer')
      invalidate()
      toast.success('Invitation queued for delivery')
    },
    onError: (error) => toast.error(getApiError(error)),
  })
  const resend = useMutation({
    mutationFn: async (id: string) => api.post(`/api/v1/organizations/${organizationId}/invitations/${id}/resend`),
    onSuccess: () => { invalidate(); toast.success('Invitation resent') },
    onError: (error) => toast.error(getApiError(error)),
  })
  const revoke = useMutation({
    mutationFn: async (id: string) => api.delete(`/api/v1/organizations/${organizationId}/invitations/${id}`),
    onSuccess: () => { invalidate(); toast.success('Invitation revoked') },
    onError: (error) => toast.error(getApiError(error)),
  })

  return (
    <div className="space-y-4">
      <form
        className="grid gap-3 rounded-md border p-4 sm:grid-cols-[1fr_auto_auto] sm:items-end"
        onSubmit={(event) => { event.preventDefault(); create.mutate() }}
      >
        <div className="space-y-2">
          <Label htmlFor="invite-email">Invite by email</Label>
          <Input id="invite-email" type="email" required placeholder="analyst@example.com" value={email} onChange={(event) => setEmail(event.target.value)} />
        </div>
        <div className="space-y-2">
          <Label htmlFor="invite-role">Role</Label>
          <Select value={role} onValueChange={setRole}>
            <SelectTrigger id="invite-role" className="w-32"><SelectValue /></SelectTrigger>
            <SelectContent>
              {['viewer', 'analyst', 'admin'].map((value) => <SelectItem key={value} value={value} className="capitalize">{value}</SelectItem>)}
            </SelectContent>
          </Select>
        </div>
        <Button type="submit" disabled={create.isPending || !email.trim()}>{create.isPending ? 'Sending…' : 'Send invitation'}</Button>
      </form>

      {query.isLoading ? <LoadingState label="Loading invitations…" /> : query.isError ? (
        <ErrorState message={getApiError(query.error)} onRetry={() => void query.refetch()} />
      ) : (query.data ?? []).length === 0 ? (
        <EmptyState title="No invitations" description="Invite a colleague by email to join this organization." />
      ) : (
        <div className="table-container">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Email</TableHead>
                <TableHead>Role</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Expires</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(query.data ?? []).map((invitation) => (
                <TableRow key={invitation.id}>
                  <TableCell className="text-sm">{invitation.email}</TableCell>
                  <TableCell className="capitalize">{invitation.role}</TableCell>
                  <TableCell><Badge variant="outline" className="capitalize">{invitation.status}</Badge></TableCell>
                  <TableCell className="text-sm text-muted-foreground">{formatDateTime(invitation.expires_at)}</TableCell>
                  <TableCell className="text-right">
                    <div className="flex justify-end gap-1">
                      {invitation.status === 'pending' || invitation.status === 'expired' ? (
                        <Button variant="ghost" size="sm" disabled={resend.isPending} onClick={() => resend.mutate(invitation.id)}>Resend</Button>
                      ) : null}
                      {invitation.status !== 'accepted' && invitation.status !== 'revoked' ? (
                        <Button variant="ghost" size="sm" className="text-destructive" disabled={revoke.isPending} onClick={() => revoke.mutate(invitation.id)}>Revoke</Button>
                      ) : null}
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  )
}
