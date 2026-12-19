import { useMemo, useState } from 'react'
import { Check, Copy, KeyRound, Plus, ShieldOff, Trash2 } from 'lucide-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import api from '@lib/api'
import { asArray, formatDateTime, formatRelative, getApiError } from '@lib/api-contracts'
import { Card, CardContent, CardHeader, CardTitle } from '@components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@components/ui/table'
import { Input } from '@components/ui/input'
import { Badge } from '@components/ui/badge'
import { Button } from '@components/ui/button'
import { Label } from '@components/ui/label'
import { Textarea } from '@components/ui/textarea'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@components/ui/select'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@components/ui/dialog'
import { PageHeader } from '@components/PageHeader'
import { EmptyState, ErrorState, LoadingState } from '@components/ui/states'
import { ApiPendingState } from '@components/ApiState'
import { isQueryPaused } from '@lib/queryState'

interface EnrollmentToken {
  id: string
  name: string
  description: string | null
  token_prefix: string
  status: string
  expires_at: string | null
  used_count: number
  max_uses: number
  used_at: string | null
  used_by_agent_id: string | null
  revoked_at: string | null
  revoked_by: string | null
  revoked_reason: string | null
  created_by: string | null
  created_at: string
  updated_at: string
}

const PAGE_SIZE = 20
const MAX_TTL_DAYS = 30

function statusBadge(status: string) {
  if (status === 'active') return <Badge className="badge-success">Active</Badge>
  if (status === 'used') return <Badge className="badge-info">Used</Badge>
  if (status === 'expired') return <Badge className="badge-stale">Expired</Badge>
  if (status === 'revoked') return <Badge className="badge-critical">Revoked</Badge>
  return <Badge className="badge-info">{status}</Badge>
}

async function copyText(value: string, successMessage: string) {
  try {
    if (!navigator.clipboard?.writeText) throw new Error('Clipboard access is unavailable in this browser context')
    await navigator.clipboard.writeText(value)
    toast.success(successMessage)
  } catch (error) {
    toast.error(error instanceof Error ? error.message : 'Could not copy to clipboard')
  }
}

export function EnrollmentTokensPage() {
  const queryClient = useQueryClient()
  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState('all')
  const [page, setPage] = useState(1)
  const [createOpen, setCreateOpen] = useState(false)
  const [revokeTarget, setRevokeTarget] = useState<EnrollmentToken | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<EnrollmentToken | null>(null)
  const [revokeReason, setRevokeReason] = useState('')
  const [createdToken, setCreatedToken] = useState<{ token: string; prefix: string } | null>(null)
  const [copiedCreatedToken, setCopiedCreatedToken] = useState(false)
  const [draft, setDraft] = useState({ name: '', description: '', expires_in_days: 7, max_uses: 1 })

  const tokensQuery = useQuery({
    queryKey: ['enrollment-tokens'],
    queryFn: async () => asArray<EnrollmentToken>((await api.get('/api/v1/enrollment-tokens?limit=1000')).data),
    refetchInterval: 60_000,
  })

  const createMutation = useMutation({
    mutationFn: async () =>
      (
        await api.post<{ id: string; token: string; token_prefix: string; message: string }>('/api/v1/enrollment-tokens', {
          name: draft.name.trim(),
          description: draft.description.trim() || null,
          expires_in_days: draft.expires_in_days,
          max_uses: draft.max_uses,
        })
      ).data,
    onSuccess: (data) => {
      void queryClient.invalidateQueries({ queryKey: ['enrollment-tokens'] })
      setCreatedToken({ token: data.token, prefix: data.token_prefix })
      setCopiedCreatedToken(false)
      setCreateOpen(false)
      setDraft({ name: '', description: '', expires_in_days: 7, max_uses: 1 })
      toast.success('Enrollment token created')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const revokeMutation = useMutation({
    mutationFn: async ({ id, reason }: { id: string; reason: string }) => api.post(`/api/v1/enrollment-tokens/${id}/revoke`, { reason }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['enrollment-tokens'] })
      setRevokeTarget(null)
      setRevokeReason('')
      toast.success('Enrollment token revoked')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => api.delete(`/api/v1/enrollment-tokens/${id}`),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['enrollment-tokens'] })
      setDeleteTarget(null)
      toast.success('Enrollment token deleted')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase()
    return (tokensQuery.data ?? []).filter((token) => {
      if (statusFilter !== 'all' && token.status !== statusFilter) return false
      if (!term) return true
      return token.name.toLowerCase().includes(term) || token.token_prefix.toLowerCase().includes(term) || (token.description ?? '').toLowerCase().includes(term)
    })
  }, [tokensQuery.data, search, statusFilter])

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE))
  const currentPage = Math.min(page, totalPages)
  const rows = filtered.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE)

  return (
    <div>
      <PageHeader
        title="Enrollment Tokens"
        description="Organisation-scoped tokens used to enroll Windows agents."
        meta={
          <>
            <span>Tokens expire after 7 days by default; maximum {MAX_TTL_DAYS} days</span>
            <span aria-hidden="true">·</span>
            <span>The full token is returned only once at creation</span>
            <span aria-hidden="true">·</span>
            <span>Administrator privileges required</span>
          </>
        }
        actions={
          <Button onClick={() => setCreateOpen(true)}>
            <Plus className="mr-2 h-4 w-4" /> Create token
          </Button>
        }
      />

      <Card className="mb-4 border-border bg-muted/30">
        <CardContent className="space-y-2 pt-4 text-sm text-muted-foreground">
          <p className="font-medium text-foreground">How to enroll an endpoint</p>
          <ol className="list-decimal space-y-1 pl-5">
            <li>
              <strong className="text-foreground">Step 1:</strong> Create a token on this page. Copy the token. You can see it only
              once.
            </li>
            <li>
              <strong className="text-foreground">Step 2:</strong> On the endpoint PC, set{' '}
              <code className="rounded bg-muted px-1">SW_AGENT_BACKEND__URL</code> to this backend and{' '}
              <code className="rounded bg-muted px-1">SW_AGENT_AGENT__ENROLLMENT_TOKEN</code> to the token. Then start the agent.
            </li>
            <li>The endpoint appears on the Endpoints page after it registers.</li>
          </ol>
          <p className="text-xs">
            For this PC, <code className="rounded bg-muted px-1">.\scripts\start.ps1</code> enrolls it for you. Use a token on
            this page for another PC.
          </p>
        </CardContent>
      </Card>

      {createdToken && (
        <Card className="mb-4 border-emerald-500/50 bg-emerald-500/5">
          <CardHeader className="flex flex-row items-start justify-between space-y-0">
            <div>
              <CardTitle className="text-base text-emerald-500">New enrollment token created</CardTitle>
              <p className="mt-1 text-sm text-muted-foreground">Copy and store this token now. It will not be shown again after you dismiss this panel.</p>
            </div>
            <Button variant="ghost" size="sm" onClick={() => setCreatedToken(null)}>
              Dismiss
            </Button>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-col gap-2 sm:flex-row">
              <Input readOnly value={createdToken.token} className="flex-1 font-mono text-xs" aria-label="New enrollment token" onFocus={(event) => event.target.select()} />
              <Button
                onClick={() => {
                  void copyText(createdToken.token, 'Enrollment token copied to clipboard').then(() => setCopiedCreatedToken(true))
                }}
              >
                {copiedCreatedToken ? <Check className="mr-2 h-4 w-4" /> : <Copy className="mr-2 h-4 w-4" />}
                {copiedCreatedToken ? 'Copied' : 'Copy token'}
              </Button>
            </div>
            <p className="text-xs text-muted-foreground">
              Token prefix: <code className="font-mono">{createdToken.prefix}</code>. Store the full value in a secrets manager or deploy it
              directly to the agent configuration; do not commit it to source control.
            </p>
            <div className="rounded-md border border-border bg-background/60 p-3 text-xs">
              <p className="font-medium text-foreground">Next: use this token on the endpoint PC</p>
              <ol className="mt-1 list-decimal space-y-1 pl-5">
                <li>Install SentinelWatch on the endpoint PC.</li>
                <li>
                  Set <code className="rounded bg-muted px-1">SW_AGENT_BACKEND__URL=http://&lt;backend-address&gt;:8001</code>.
                </li>
                <li>
                  Set <code className="rounded bg-muted px-1">SW_AGENT_AGENT__ENROLLMENT_TOKEN</code> to the token above.
                </li>
                <li>Start the agent. The endpoint appears on the Endpoints page.</li>
              </ol>
            </div>
          </CardContent>
        </Card>
      )}

      <Card className="mb-4">
        <CardContent className="pt-6">
          <div className="flex flex-col gap-3 sm:flex-row">
            <Input aria-label="Search enrollment tokens" placeholder="Search name, prefix or description…" value={search} onChange={(event) => { setSearch(event.target.value); setPage(1) }} className="sm:max-w-sm" />
            <Select value={statusFilter} onValueChange={(value) => { setStatusFilter(value); setPage(1) }}>
              <SelectTrigger className="sm:w-44" aria-label="Filter by token status"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All statuses</SelectItem>
                {['active', 'used', 'expired', 'revoked'].map((item) => (
                  <SelectItem key={item} value={item} className="capitalize">{item}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Tokens {tokensQuery.data ? `(${filtered.length})` : ''}</CardTitle>
        </CardHeader>
        <CardContent>
          {tokensQuery.isLoading ? (
            <LoadingState label="Loading enrollment tokens…" />
          ) : isQueryPaused({ data: tokensQuery.data, fetchStatus: tokensQuery.fetchStatus }) ? (
            <ApiPendingState resource="enrollment tokens" onRetry={() => void tokensQuery.refetch()} />
          ) : tokensQuery.isError ? (
            <ErrorState message={getApiError(tokensQuery.error)} onRetry={() => void tokensQuery.refetch()} />
          ) : rows.length === 0 ? (
            <EmptyState
              icon={<KeyRound className="h-10 w-10" />}
              title={tokensQuery.data?.length ? 'No tokens match the filters' : 'No enrollment tokens'}
              description={tokensQuery.data?.length ? 'Adjust the search or status filter.' : 'Create a token to enroll a Windows agent with the backend.'}
              action={!tokensQuery.data?.length ? <Button onClick={() => setCreateOpen(true)}><Plus className="mr-2 h-4 w-4" /> Create token</Button> : undefined}
            />
          ) : (
            <>
              <div className="table-container">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Name</TableHead>
                      <TableHead>Prefix</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Uses</TableHead>
                      <TableHead>Expires</TableHead>
                      <TableHead>Created</TableHead>
                      <TableHead className="text-right">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rows.map((token) => (
                      <TableRow key={token.id}>
                        <TableCell className="max-w-xs">
                          <p className="truncate font-medium" title={token.name}>{token.name}</p>
                          {token.description && <p className="truncate text-xs text-muted-foreground" title={token.description}>{token.description}</p>}
                        </TableCell>
                        <TableCell>
                          <button
                            type="button"
                            className="inline-flex items-center gap-1.5 font-mono text-xs hover:text-primary"
                            title="Copy token prefix"
                            onClick={() => void copyText(token.token_prefix, 'Token prefix copied')}
                          >
                            {token.token_prefix}
                            <Copy className="h-3 w-3" />
                          </button>
                        </TableCell>
                        <TableCell>
                          {statusBadge(token.status)}
                          {token.revoked_reason && <p className="mt-1 max-w-[180px] truncate text-[11px] text-muted-foreground" title={token.revoked_reason}>{token.revoked_reason}</p>}
                        </TableCell>
                        <TableCell className="text-sm">{token.used_count} / {token.max_uses}</TableCell>
                        <TableCell className="text-sm text-muted-foreground">
                          {token.expires_at ? (
                            <span title={formatDateTime(token.expires_at)}>{formatRelative(token.expires_at)}</span>
                          ) : (
                            'Never'
                          )}
                        </TableCell>
                        <TableCell className="text-sm text-muted-foreground">
                          <span title={formatDateTime(token.created_at)}>{formatRelative(token.created_at)}</span>
                          {token.created_by && <p className="text-[11px]">by {token.created_by}</p>}
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex justify-end gap-1">
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => { setRevokeTarget(token); setRevokeReason('') }}
                              disabled={token.status !== 'active'}
                              title={token.status === 'active' ? 'Revoke token' : 'Only active tokens can be revoked'}
                            >
                              <ShieldOff className="mr-1.5 h-3.5 w-3.5" /> Revoke
                            </Button>
                            <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive" onClick={() => setDeleteTarget(token)}>
                              <Trash2 className="h-3.5 w-3.5" />
                              <span className="sr-only">Delete token</span>
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <p className="text-sm text-muted-foreground">
                  Showing {(currentPage - 1) * PAGE_SIZE + 1}–{Math.min(currentPage * PAGE_SIZE, filtered.length)} of {filtered.length} tokens
                </p>
                <div className="flex items-center gap-2">
                  <Button variant="outline" size="sm" onClick={() => setPage((value) => Math.max(1, value - 1))} disabled={currentPage <= 1}>Previous</Button>
                  <span className="text-sm text-muted-foreground">Page {currentPage} of {totalPages}</span>
                  <Button variant="outline" size="sm" onClick={() => setPage((value) => Math.min(totalPages, value + 1))} disabled={currentPage >= totalPages}>Next</Button>
                </div>
              </div>
            </>
          )}
        </CardContent>
      </Card>

      {/* Create token */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>Create enrollment token</DialogTitle>
            <DialogDescription>The full token value is displayed once after creation. Choose the shortest practical expiry and use limit.</DialogDescription>
          </DialogHeader>
          <form
            onSubmit={(event) => {
              event.preventDefault()
              createMutation.mutate()
            }}
          >
            <div className="space-y-4 py-2">
              <div className="space-y-2">
                <Label htmlFor="token-name">Name</Label>
                <Input id="token-name" value={draft.name} onChange={(event) => setDraft({ ...draft, name: event.target.value })} placeholder="Windows workstations — December 2026" required maxLength={255} />
              </div>
              <div className="space-y-2">
                <Label htmlFor="token-description">Description</Label>
                <Textarea id="token-description" value={draft.description} onChange={(event) => setDraft({ ...draft, description: event.target.value })} rows={2} maxLength={1000} />
              </div>
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-2">
                  <Label htmlFor="token-expiry">Expires in (days)</Label>
                  <Input
                    id="token-expiry"
                    type="number"
                    min={1}
                    max={MAX_TTL_DAYS}
                    value={draft.expires_in_days}
                    onChange={(event) => setDraft({ ...draft, expires_in_days: Math.min(MAX_TTL_DAYS, Math.max(1, Number(event.target.value) || 1)) })}
                    required
                  />
                  <p className="text-xs text-muted-foreground">1–{MAX_TTL_DAYS} days. Defaults to 7 when omitted by API clients.</p>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="token-uses">Maximum uses</Label>
                  <Input
                    id="token-uses"
                    type="number"
                    min={1}
                    max={1000}
                    value={draft.max_uses}
                    onChange={(event) => setDraft({ ...draft, max_uses: Math.min(1000, Math.max(1, Number(event.target.value) || 1)) })}
                    required
                  />
                </div>
              </div>
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setCreateOpen(false)}>Cancel</Button>
              <Button type="submit" disabled={createMutation.isPending || !draft.name.trim()}>
                {createMutation.isPending ? 'Creating…' : 'Create token'}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Revoke token */}
      <Dialog open={Boolean(revokeTarget)} onOpenChange={(open) => !open && setRevokeTarget(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Revoke enrollment token</DialogTitle>
            <DialogDescription>
              Revoking <span className="font-mono">{revokeTarget?.token_prefix}</span> prevents new enrollments. Agents already enrolled are not removed.
            </DialogDescription>
          </DialogHeader>
          <form
            onSubmit={(event) => {
              event.preventDefault()
              if (revokeTarget) revokeMutation.mutate({ id: revokeTarget.id, reason: revokeReason.trim() })
            }}
          >
            <div className="space-y-2 py-2">
              <Label htmlFor="revoke-reason">Reason</Label>
              <Textarea id="revoke-reason" value={revokeReason} onChange={(event) => setRevokeReason(event.target.value)} rows={3} required placeholder="Why is this token being revoked?" />
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setRevokeTarget(null)}>Cancel</Button>
              <Button type="submit" variant="destructive" disabled={revokeMutation.isPending || !revokeReason.trim()}>
                {revokeMutation.isPending ? 'Revoking…' : 'Revoke token'}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Delete confirmation */}
      <Dialog open={Boolean(deleteTarget)} onOpenChange={(open) => !open && setDeleteTarget(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Delete enrollment token</DialogTitle>
            <DialogDescription>
              Permanently delete <span className="font-medium">{deleteTarget?.name}</span> (<span className="font-mono">{deleteTarget?.token_prefix}</span>)? This cannot be undone.
              Prefer revocation when you need to preserve the audit history of an active token.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>Cancel</Button>
            <Button variant="destructive" onClick={() => deleteTarget && deleteMutation.mutate(deleteTarget.id)} disabled={deleteMutation.isPending}>
              {deleteMutation.isPending ? 'Deleting…' : 'Delete permanently'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}

export default EnrollmentTokensPage