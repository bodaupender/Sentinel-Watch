import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Ban, Plus, ShieldOff } from 'lucide-react'
import { toast } from 'sonner'
import api from '@lib/api'
import { asArray, formatDateTime, getApiError } from '@lib/api-contracts'
import { Badge } from '@components/ui/badge'
import { Button } from '@components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@components/ui/dialog'
import { Input } from '@components/ui/input'
import { Label } from '@components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@components/ui/table'
import { Textarea } from '@components/ui/textarea'
import { EmptyState, ErrorState, LoadingState } from '@components/ui/states'

interface SuppressionRule {
  id: string
  name: string
  description: string | null
  rule_type: string
  target_id: string | null
  target_type: string | null
  condition: string | null
  severity: string | null
  is_active: boolean
  expires_at: string | null
  created_at: string
  updated_at: string
  created_by: string
}

interface OrganizationSummary {
  id: string
  role: string
}

const RULE_TYPES = ['alert', 'rule', 'agent', 'global'] as const
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const

function emptyForm() {
  return {
    name: '',
    description: '',
    rule_type: 'agent',
    target_id: '',
    condition: '',
    severity: 'any',
    expires_at: '',
    is_active: true,
  }
}

function expiryState(rule: SuppressionRule): 'expired' | 'active' | 'inactive' {
  if (!rule.is_active) return 'inactive'
  if (rule.expires_at && new Date(rule.expires_at).getTime() <= Date.now()) return 'expired'
  return 'active'
}

export function SuppressionPanel() {
  const queryClient = useQueryClient()
  const [createOpen, setCreateOpen] = useState(false)
  const [form, setForm] = useState(emptyForm)
  const [revokeTarget, setRevokeTarget] = useState<SuppressionRule | null>(null)

  const organizationsQuery = useQuery({
    queryKey: ['organizations', 'mine'],
    queryFn: async () => asArray<OrganizationSummary>((await api.get('/api/v1/organizations')).data),
  })
  const isAdmin = (organizationsQuery.data ?? []).some((org) => org.role === 'owner' || org.role === 'admin')

  const listQuery = useQuery<SuppressionRule[]>({
    queryKey: ['suppressions', 'list'],
    queryFn: async () => asArray<SuppressionRule>((await api.get('/api/v1/suppressions?limit=200')).data),
    enabled: isAdmin,
    retry: false,
  })

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ['suppressions'] })
  }

  const createMutation = useMutation({
    mutationFn: async () => {
      const payload: Record<string, unknown> = {
        name: form.name.trim(),
        description: form.description.trim() || null,
        rule_type: form.rule_type,
        target_id: form.target_id.trim() || null,
        condition: form.condition.trim(),
        severity: form.severity === 'any' ? null : form.severity,
        expires_at: form.expires_at ? new Date(form.expires_at).toISOString() : null,
        is_active: form.is_active,
      }
      return api.post('/api/v1/suppressions', payload)
    },
    onSuccess: () => {
      refresh()
      setCreateOpen(false)
      setForm(emptyForm())
      toast.success('Suppression rule created')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const toggleMutation = useMutation({
    mutationFn: async (rule: SuppressionRule) =>
      api.put(`/api/v1/suppressions/${rule.id}`, { is_active: !rule.is_active }),
    onSuccess: (_data, rule) => {
      refresh()
      toast.success(rule.is_active ? 'Suppression deactivated' : 'Suppression activated')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const revokeMutation = useMutation({
    mutationFn: async (rule: SuppressionRule) => api.delete(`/api/v1/suppressions/${rule.id}`),
    onSuccess: () => {
      refresh()
      setRevokeTarget(null)
      toast.success('Suppression revoked')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  if (organizationsQuery.isLoading) return <LoadingState label="Checking organization role…" />
  if (!isAdmin) {
    return (
      <EmptyState
        title="Organization administrator access required"
        description="Suppression rules are scoped to the selected organization and can only be viewed or changed by its owners and administrators."
      />
    )
  }

  const expiresLocal = (iso: string | null) => {
    if (!iso) return ''
    const date = new Date(iso)
    if (Number.isNaN(date.getTime())) return iso
    return formatDateTime(date)
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldOff className="h-4 w-4 text-primary" /> Organization suppression rules
            </CardTitle>
            <CardDescription>
              Suppressions are tenant-scoped and audited. Prefer a specific endpoint, rule, condition or expiry; unfiltered tenant-wide suppressions require an expiry.
            </CardDescription>
          </div>
          <Button size="sm" onClick={() => setCreateOpen(true)}>
            <Plus className="mr-2 h-4 w-4" /> New suppression
          </Button>
        </CardHeader>
        <CardContent>
          {listQuery.isLoading ? (
            <LoadingState label="Loading suppression rules…" />
          ) : listQuery.isError ? (
            <ErrorState message={getApiError(listQuery.error)} onRetry={() => void listQuery.refetch()} />
          ) : (listQuery.data ?? []).length === 0 ? (
            <EmptyState
              title="No suppression rules"
              description="Suppressed detections stay visible in the audit log. Create a rule only for approved, reviewed exclusions."
            />
          ) : (
            <div className="table-container">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Reason / name</TableHead>
                    <TableHead>Scope</TableHead>
                    <TableHead>Condition</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>State</TableHead>
                    <TableHead>Expires</TableHead>
                    <TableHead>Created by</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(listQuery.data ?? []).map((rule) => {
                    const state = expiryState(rule)
                    return (
                      <TableRow key={rule.id}>
                        <TableCell className="max-w-xs">
                          <p className="font-medium">{rule.name}</p>
                          {rule.description && <p className="text-xs text-muted-foreground">{rule.description}</p>}
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline" className="capitalize">{rule.rule_type}</Badge>
                          {rule.target_id && <p className="mt-1 break-all font-mono text-[11px] text-muted-foreground">{rule.target_id}</p>}
                        </TableCell>
                        <TableCell className="max-w-xs break-all font-mono text-xs">{rule.condition || '—'}</TableCell>
                        <TableCell className="capitalize">{rule.severity || 'any'}</TableCell>
                        <TableCell>
                          <Badge
                            className={
                              state === 'active' ? 'badge-success' : state === 'expired' ? 'badge-medium' : 'badge-offline'
                            }
                          >
                            {state}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          {rule.expires_at ? expiresLocal(rule.expires_at) : 'No expiry'}
                        </TableCell>
                        <TableCell className="text-sm">{rule.created_by}</TableCell>
                        <TableCell className="text-right">
                          <div className="flex justify-end gap-1">
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={toggleMutation.isPending}
                              onClick={() => toggleMutation.mutate(rule)}
                            >
                              {rule.is_active ? 'Deactivate' : 'Activate'}
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              className="text-destructive hover:text-destructive"
                              onClick={() => setRevokeTarget(rule)}
                            >
                              <Ban className="mr-1 h-3.5 w-3.5" /> Revoke
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>New suppression rule</DialogTitle>
            <DialogDescription>
              Scoped to the selected organization. Every create, update and revoke is written to the audit log.
            </DialogDescription>
          </DialogHeader>
          <form
            className="space-y-4"
            onSubmit={(event) => {
              event.preventDefault()
              createMutation.mutate()
            }}
          >
            <div className="space-y-2">
              <Label htmlFor="suppression-name">Reason / name</Label>
              <Input
                id="suppression-name"
                value={form.name}
                onChange={(event) => setForm({ ...form, name: event.target.value })}
                placeholder="Approved maintenance window for endpoint…"
                required
                maxLength={255}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="suppression-description">Justification (optional)</Label>
              <Textarea
                id="suppression-description"
                value={form.description}
                onChange={(event) => setForm({ ...form, description: event.target.value })}
                rows={2}
                placeholder="Change ticket or approval reference"
              />
              <p className="text-xs text-muted-foreground">The audit entry stores the description, or the name when no description is given.</p>
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="suppression-type">Scope</Label>
                <Select value={form.rule_type} onValueChange={(value) => setForm({ ...form, rule_type: value })}>
                  <SelectTrigger id="suppression-type"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {RULE_TYPES.map((type) => (
                      <SelectItem key={type} value={type} className="capitalize">{type}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label htmlFor="suppression-severity">Severity filter</Label>
                <Select value={form.severity} onValueChange={(value) => setForm({ ...form, severity: value })}>
                  <SelectTrigger id="suppression-severity"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="any">Any severity</SelectItem>
                    {SEVERITIES.map((severity) => (
                      <SelectItem key={severity} value={severity} className="capitalize">{severity}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
            {(form.rule_type === 'rule' || form.rule_type === 'agent') && (
              <div className="space-y-2">
                <Label htmlFor="suppression-target">{form.rule_type === 'agent' ? 'Endpoint ID' : 'Rule ID'}</Label>
                <Input
                  id="suppression-target"
                  value={form.target_id}
                  onChange={(event) => setForm({ ...form, target_id: event.target.value })}
                  placeholder={form.rule_type === 'agent' ? 'Endpoint UUID' : 'e.g. PR-009'}
                  className="font-mono"
                  required
                />
              </div>
            )}
            <div className="space-y-2">
              <Label htmlFor="suppression-condition">Condition (optional)</Label>
              <Input
                id="suppression-condition"
                value={form.condition}
                onChange={(event) => setForm({ ...form, condition: event.target.value })}
                placeholder='e.g. process_name = "powershell.exe"'
                className="font-mono"
              />
              <p className="text-xs text-muted-foreground">
                Do not create broad allowlists for Windows executable names. Leave empty to match by scope and severity only.
              </p>
            </div>
            <div className="space-y-2">
              <Label htmlFor="suppression-expires">Expires (local time, optional)</Label>
              <Input
                id="suppression-expires"
                type="datetime-local"
                value={form.expires_at}
                onChange={(event) => setForm({ ...form, expires_at: event.target.value })}
              />
              <p className="text-xs text-muted-foreground">
                Required for an unfiltered tenant-wide suppression. Expired suppressions stop matching even before you revoke them.
              </p>
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setCreateOpen(false)}>Cancel</Button>
              <Button type="submit" disabled={createMutation.isPending || !form.name.trim()}>
                {createMutation.isPending ? 'Creating…' : 'Create suppression'}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog open={Boolean(revokeTarget)} onOpenChange={(open) => !open && setRevokeTarget(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Revoke suppression</DialogTitle>
            <DialogDescription>
              Revoke <span className="font-medium">{revokeTarget?.name}</span>? Detections matching this rule will no longer be suppressed.
              The revoke action is recorded in the audit log.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setRevokeTarget(null)}>Cancel</Button>
            <Button
              variant="destructive"
              disabled={revokeMutation.isPending}
              onClick={() => revokeTarget && revokeMutation.mutate(revokeTarget)}
            >
              {revokeMutation.isPending ? 'Revoking…' : 'Revoke suppression'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}

export default SuppressionPanel
