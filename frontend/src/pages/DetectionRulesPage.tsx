import { useMemo, useState } from 'react'
import { AlertTriangle, CheckCircle2, ChevronRight, FileCode2, FlaskConical, PauseCircle, PlayCircle, Plus, Search, XCircle } from 'lucide-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import api from '@lib/api'
import { asArray, formatRelative, getApiError } from '@lib/api-contracts'
import { Card, CardContent, CardHeader, CardTitle } from '@components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@components/ui/table'
import { Input } from '@components/ui/input'
import { Badge } from '@components/ui/badge'
import { Button } from '@components/ui/button'
import { Label } from '@components/ui/label'
import { Textarea } from '@components/ui/textarea'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@components/ui/select'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@components/ui/tabs'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@components/ui/dialog'
import { PageHeader } from '@components/PageHeader'
import { SeverityBadge } from '@components/StatusBadge'
import { EmptyState, LoadingState } from '@components/ui/states'
import { ApiErrorState, ApiPendingState } from '@components/ApiState'
import { isQueryPaused } from '@lib/queryState'
import { useAuthStore } from '@hooks/useAuthStore'
import { SuppressionPanel } from '@components/SuppressionPanel'

interface CustomRule {
  condition?: string
  id: string
  name: string
  display_name: string
  description: string | null
  rule_type: string
  severity: string
  status: string
  mitre_techniques: string[] | null
  tags: string[] | null
  version: number
  created_at: string
  updated_at: string
}

interface BuiltinRule {
  rule_id: string
  rule_name: string
  description: string
  category: string
  severity: string
  confidence: number
  condition: string
  mitre_techniques: string[] | null
  evidence_requirements: string[] | null
  investigation_guidance: string | null
  false_positive_rate: number
  enabled: boolean
}

type AnyRule = { kind: 'custom'; rule: CustomRule } | { kind: 'builtin'; rule: BuiltinRule }

interface RuleTestResult {
  rule_id: string
  rule_name: string
  matched: boolean
  result: Record<string, unknown> | null
}

const RULE_TYPES = ['process', 'service', 'startup', 'eventlog', 'correlation']
const STATUSES = ['draft', 'staging', 'active', 'disabled', 'deprecated']
const CATEGORIES = ['process', 'service', 'startup', 'eventlog', 'correlation']

const SAMPLE_TELEMETRY = JSON.stringify(
  {
    hostname: 'DEMO-ENDPOINT',
    process: {
      name: 'powershell.exe',
      pid: 4242,
      ppid: 1024,
      parent_name: 'winword.exe',
      cmdline: 'powershell.exe -enc SQBFAFgA',
      exe: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      username: 'DEMO\\analyst',
    },
  },
  null,
  2,
)

function ruleStatusBadge(status: string) {
  const className =
    status === 'active' ? 'badge-success' : status === 'staging' ? 'badge-stale' : status === 'disabled' || status === 'deprecated' ? 'badge-offline' : 'badge-info'
  return <Badge className={className}>{status}</Badge>
}

export function DetectionRulesPage() {
  const [tab, setTab] = useState('builtin')
  const [search, setSearch] = useState('')
  const [category, setCategory] = useState('all')
  const [severity, setSeverity] = useState('all')
  const [customStatus, setCustomStatus] = useState('all')
  const [selected, setSelected] = useState<AnyRule | null>(null)
  const [testTarget, setTestTarget] = useState<AnyRule | null>(null)
  const [testTelemetry, setTestTelemetry] = useState(SAMPLE_TELEMETRY)
  const [testExpected, setTestExpected] = useState(true)
  const [testResult, setTestResult] = useState<RuleTestResult | null>(null)
  const [createOpen, setCreateOpen] = useState(false)
  const [editOpen, setEditOpen] = useState(false)
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null)
  const [draft, setDraft] = useState({
    name: '',
    display_name: '',
    description: '',
    rule_type: 'process',
    condition: '',
    severity: 'medium',
    status: 'draft',
    mitre_techniques: '',
  })
  const queryClient = useQueryClient()
  const isAdmin = useAuthStore((state) => state.user?.role === 'admin')

  const builtinQuery = useQuery({
    queryKey: ['rules', 'builtin'],
    queryFn: async () => asArray<BuiltinRule>((await api.get('/api/v1/rules/builtin')).data),
    staleTime: 5 * 60_000,
  })

  const customQuery = useQuery({
    queryKey: ['rules', 'custom'],
    queryFn: async () => asArray<CustomRule>((await api.get('/api/v1/rules?limit=1000')).data),
    refetchInterval: 60_000,
  })

  const testMutation = useMutation({
    mutationFn: async ({ ruleId, telemetry, expected }: { ruleId: string; telemetry: Record<string, unknown>; expected: boolean }) =>
      (await api.post<RuleTestResult>(`/api/v1/rules/${ruleId}/test`, { telemetry, expected })).data,
    onSuccess: (result) => {
      setTestResult(result)
      toast.success(result.matched ? 'Rule matched the supplied telemetry' : 'Rule did not match the supplied telemetry')
    },
    onError: (error) => {
      setTestResult(null)
      toast.error(getApiError(error))
    },
  })

  const updateMutation = useMutation({
    mutationFn: async ({ id, status }: { id: string; status: string }) => (await api.put(`/api/v1/rules/${id}`, { status })).data,
    onSuccess: (_data, variables) => {
      void queryClient.invalidateQueries({ queryKey: ['rules'] })
      toast.success(`Rule status set to ${variables.status}`)
    },
    onError: (error) => toast.error(getApiError(error)),
  })


  const editMutation = useMutation({
    mutationFn: async () => {
      if (!editingRuleId) throw new Error('Select a custom rule before editing.')
      return (await api.put(`/api/v1/rules/${editingRuleId}`, {
        name: draft.name.trim(), display_name: draft.display_name.trim(), description: draft.description.trim() || null,
        rule_type: draft.rule_type, condition: draft.condition, severity: draft.severity, status: draft.status,
        mitre_techniques: draft.mitre_techniques.split(',').map((item) => item.trim()).filter(Boolean),
      })).data
    },
    onSuccess: () => { void queryClient.invalidateQueries({ queryKey: ['rules'] }); setEditOpen(false); setSelected(null); toast.success('Custom rule updated') },
    onError: (error) => toast.error(getApiError(error)),
  })
  const openEdit = (rule: CustomRule) => {
    setEditingRuleId(rule.id)
    setDraft({ name: rule.name, display_name: rule.display_name, description: rule.description ?? '', rule_type: rule.rule_type,
      condition: rule.condition ?? '', severity: rule.severity, status: rule.status, mitre_techniques: rule.mitre_techniques?.join(', ') ?? '' })
    setEditOpen(true)
  }

  const promoteMutation = useMutation({
    mutationFn: async (id: string) => (await api.post(`/api/v1/rules/${id}/promote`)).data,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['rules'] })
      toast.success('Rule promoted to active')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const demoteMutation = useMutation({
    mutationFn: async (id: string) => (await api.post(`/api/v1/rules/${id}/demote`)).data,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['rules'] })
      toast.success('Rule demoted to staging')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => api.delete(`/api/v1/rules/${id}`),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['rules'] })
      setSelected(null)
      toast.success('Rule deleted')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const createMutation = useMutation({
    mutationFn: async () =>
      (await api.post('/api/v1/rules', {
        name: draft.name.trim(),
        display_name: draft.display_name.trim(),
        description: draft.description.trim() || null,
        rule_type: draft.rule_type,
        condition: draft.condition,
        severity: draft.severity,
        status: draft.status,
        mitre_techniques: draft.mitre_techniques
          .split(',')
          .map((item) => item.trim())
          .filter(Boolean),
      })).data,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['rules'] })
      setCreateOpen(false)
      setDraft({ name: '', display_name: '', description: '', rule_type: 'process', condition: '', severity: 'medium', status: 'draft', mitre_techniques: '' })
      toast.success('Draft rule created')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const filteredBuiltins = useMemo(() => {
    const term = search.trim().toLowerCase()
    return (builtinQuery.data ?? []).filter((rule) => {
      if (category !== 'all' && rule.category !== category) return false
      if (severity !== 'all' && rule.severity !== severity) return false
      if (!term) return true
      return (
        rule.rule_name.toLowerCase().includes(term) ||
        rule.rule_id.toLowerCase().includes(term) ||
        rule.description.toLowerCase().includes(term) ||
        (rule.mitre_techniques ?? []).some((technique) => technique.toLowerCase().includes(term))
      )
    })
  }, [builtinQuery.data, search, category, severity])

  const filteredCustom = useMemo(() => {
    const term = search.trim().toLowerCase()
    return (customQuery.data ?? []).filter((rule) => {
      if (category !== 'all' && rule.rule_type !== category) return false
      if (severity !== 'all' && rule.severity !== severity) return false
      if (customStatus !== 'all' && rule.status !== customStatus) return false
      if (!term) return true
      return (
        rule.display_name.toLowerCase().includes(term) ||
        rule.name.toLowerCase().includes(term) ||
        (rule.description ?? '').toLowerCase().includes(term) ||
        (rule.mitre_techniques ?? []).some((technique) => technique.toLowerCase().includes(term))
      )
    })
  }, [customQuery.data, search, category, severity, customStatus])

  const openTest = (rule: AnyRule) => {
    setTestTarget(rule)
    setTestResult(null)
    setTestTelemetry(SAMPLE_TELEMETRY)
    setTestExpected(true)
  }

  const runTest = () => {
    if (!testTarget) return
    let telemetry: Record<string, unknown>
    try {
      const parsed: unknown = JSON.parse(testTelemetry)
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw new Error('Telemetry must be a JSON object')
      telemetry = parsed as Record<string, unknown>
    } catch (error) {
      toast.error(error instanceof Error ? error.message : 'Telemetry must be valid JSON')
      return
    }
    const ruleId = testTarget.kind === 'builtin' ? testTarget.rule.rule_id : testTarget.rule.id
    testMutation.mutate({ ruleId, telemetry, expected: testExpected })
  }

  const totalEnabledBuiltins = (builtinQuery.data ?? []).filter((rule) => rule.enabled).length

  return (
    <div>
      <PageHeader
        title="Detection Rules"
        description="Built-in detection logic shipped with the backend and organisation-specific custom rules."
        meta={
          <>
            <span>{totalEnabledBuiltins} built-in rules enabled</span>
            <span aria-hidden="true">·</span>
            <span>Rule tests run against telemetry you provide</span>
            <span aria-hidden="true">·</span>
            <span>Changes require administrator privileges</span>
          </>
        }
        actions={
          isAdmin ? (
            <Button onClick={() => setCreateOpen(true)}>
              <Plus className="mr-2 h-4 w-4" /> New custom rule
            </Button>
          ) : undefined
        }
      />

      <Card className="mb-4">
        <CardContent className="pt-6">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input aria-label="Search rules" placeholder="Search name, ID, description or MITRE technique…" value={search} onChange={(event) => setSearch(event.target.value)} className="pl-9" />
            </div>
            <Select value={category} onValueChange={setCategory}>
              <SelectTrigger className="lg:w-44" aria-label="Filter by category">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All categories</SelectItem>
                {CATEGORIES.map((item) => (
                  <SelectItem key={item} value={item} className="capitalize">
                    {item}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={severity} onValueChange={setSeverity}>
              <SelectTrigger className="lg:w-40" aria-label="Filter by severity">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All severities</SelectItem>
                {['critical', 'high', 'medium', 'low', 'info'].map((item) => (
                  <SelectItem key={item} value={item} className="capitalize">
                    {item}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {tab === 'custom' && (
              <Select value={customStatus} onValueChange={setCustomStatus}>
                <SelectTrigger className="lg:w-40" aria-label="Filter by status">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All statuses</SelectItem>
                  {STATUSES.map((item) => (
                    <SelectItem key={item} value={item} className="capitalize">
                      {item}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}
          </div>
        </CardContent>
      </Card>

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList className="flex h-auto flex-wrap justify-start">
          <TabsTrigger value="builtin">Built-in rules ({builtinQuery.data?.length ?? '…'})</TabsTrigger>
          <TabsTrigger value="custom">Custom rules ({customQuery.data?.length ?? '…'})</TabsTrigger>
          <TabsTrigger value="suppressions">Suppressions</TabsTrigger>
        </TabsList>

        <TabsContent value="builtin">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Backend detection catalogue</CardTitle>
            </CardHeader>
            <CardContent>
              {builtinQuery.isLoading ? (
                <LoadingState label="Loading built-in rules…" />
              ) : isQueryPaused({ data: builtinQuery.data, fetchStatus: builtinQuery.fetchStatus }) ? (
                  <ApiPendingState resource="built-in rules" onRetry={() => void builtinQuery.refetch()} />
                ) : builtinQuery.isError ? (
                <ApiErrorState error={builtinQuery.error} resource="built-in rules" onRetry={() => void builtinQuery.refetch()} />
              ) : filteredBuiltins.length === 0 ? (
                <EmptyState title="No built-in rules match" description="Adjust the search, category or severity filter." />
              ) : (
                <div className="table-container">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Rule</TableHead>
                        <TableHead>Category</TableHead>
                        <TableHead>Severity</TableHead>
                        <TableHead>Confidence</TableHead>
                        <TableHead>MITRE</TableHead>
                        <TableHead>State</TableHead>
                        <TableHead className="text-right">Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredBuiltins.map((rule) => (
                        <TableRow key={rule.rule_id}>
                          <TableCell className="max-w-md">
                            <button type="button" className="text-left font-medium hover:text-primary hover:underline" onClick={() => setSelected({ kind: 'builtin', rule })}>
                              {rule.rule_name}
                            </button>
                            <p className="font-mono text-[11px] text-muted-foreground">{rule.rule_id}</p>
                          </TableCell>
                          <TableCell>
                            <Badge className="badge-info">{rule.category}</Badge>
                          </TableCell>
                          <TableCell>
                            <SeverityBadge severity={rule.severity} />
                          </TableCell>
                          <TableCell className="text-sm">{rule.confidence}%</TableCell>
                          <TableCell>
                            <code className="text-xs text-muted-foreground">{rule.mitre_techniques?.join(', ') || '—'}</code>
                          </TableCell>
                          <TableCell>
                            {rule.enabled ? <Badge className="badge-success">Enabled</Badge> : <Badge className="badge-offline">Disabled</Badge>}
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="flex justify-end gap-1">
                              <Button variant="ghost" size="sm" onClick={() => setSelected({ kind: 'builtin', rule })}>
                                Details <ChevronRight className="ml-1 h-3.5 w-3.5" />
                              </Button>
                              <Button
                                variant="outline"
                                size="sm"
                                disabled
                                title="The backend rule-test endpoint only resolves custom rule IDs in this build"
                                onClick={() => openTest({ kind: 'builtin', rule })}
                              >
                                <FlaskConical className="mr-1.5 h-3.5 w-3.5" /> Test unavailable
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
              <p className="mt-4 text-xs text-muted-foreground">
                Built-in rules are defined by the backend detection engine. The API does not expose a supported operation to change their enabled
                state, and its rule-test route only resolves organization custom-rule IDs in this build. Built-in state is therefore displayed
                read-only and the test action is disabled rather than presented as a working capability.
              </p>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="custom">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Organisation custom rules</CardTitle>
            </CardHeader>
            <CardContent>
              {customQuery.isLoading ? (
                <LoadingState label="Loading custom rules…" />
              ) : isQueryPaused({ data: customQuery.data, fetchStatus: customQuery.fetchStatus }) ? (
                  <ApiPendingState resource="custom rules" onRetry={() => void customQuery.refetch()} />
                ) : customQuery.isError ? (
                <ApiErrorState error={customQuery.error} resource="custom rules" onRetry={() => void customQuery.refetch()} />
              ) : filteredCustom.length === 0 ? (
                <EmptyState
                  icon={<FileCode2 className="h-10 w-10" />}
                  title={customQuery.data?.length ? 'No custom rules match' : 'No custom rules defined'}
                  description={
                    customQuery.data?.length
                      ? 'Adjust the filters to see more rules.'
                      : 'Create a draft custom rule to version organisation-specific detection logic. Rules must be reviewed before activation.'
                  }
                  action={
                    isAdmin && !customQuery.data?.length ? (
                      <Button onClick={() => setCreateOpen(true)}>
                        <Plus className="mr-2 h-4 w-4" /> Create draft rule
                      </Button>
                    ) : undefined
                  }
                />
              ) : (
                <div className="table-container">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Rule</TableHead>
                        <TableHead>Type</TableHead>
                        <TableHead>Severity</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>Version</TableHead>
                        <TableHead>Updated</TableHead>
                        <TableHead className="text-right">Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredCustom.map((rule) => (
                        <TableRow key={rule.id}>
                          <TableCell className="max-w-md">
                            <button type="button" className="text-left font-medium hover:text-primary hover:underline" onClick={() => setSelected({ kind: 'custom', rule })}>
                              {rule.display_name}
                            </button>
                            <p className="font-mono text-[11px] text-muted-foreground">{rule.name}</p>
                          </TableCell>
                          <TableCell>
                            <Badge className="badge-info">{rule.rule_type}</Badge>
                          </TableCell>
                          <TableCell>
                            <SeverityBadge severity={rule.severity} />
                          </TableCell>
                          <TableCell>{ruleStatusBadge(rule.status)}</TableCell>
                          <TableCell className="text-sm">v{rule.version}</TableCell>
                          <TableCell className="text-sm text-muted-foreground">{formatRelative(rule.updated_at)}</TableCell>
                          <TableCell className="text-right">
                            <div className="flex justify-end gap-1">
                              <Button variant="ghost" size="sm" onClick={() => setSelected({ kind: 'custom', rule })}>
                                Details
                              </Button>
                              <Button variant="outline" size="sm" onClick={() => openTest({ kind: 'custom', rule })}>
                                <FlaskConical className="mr-1.5 h-3.5 w-3.5" /> Test
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="suppressions">
          <SuppressionPanel />
        </TabsContent>
      </Tabs>

      {/* Rule detail dialog */}
      <Dialog open={Boolean(selected)} onOpenChange={(open) => !open && setSelected(null)}>
        <DialogContent className="max-h-[85vh] max-w-3xl overflow-y-auto">
          {selected?.kind === 'builtin' && (
            <>
              <DialogHeader>
                <DialogTitle>{selected.rule.rule_name}</DialogTitle>
                <DialogDescription className="font-mono text-xs">{selected.rule.rule_id}</DialogDescription>
              </DialogHeader>
              <div className="space-y-4">
                <div className="flex flex-wrap gap-2">
                  <Badge className="badge-info">{selected.rule.category}</Badge>
                  <SeverityBadge severity={selected.rule.severity} />
                  <Badge className="badge-info">Confidence {selected.rule.confidence}%</Badge>
                  {selected.rule.enabled ? <Badge className="badge-success">Enabled</Badge> : <Badge className="badge-offline">Disabled</Badge>}
                  <Badge className="badge-info">Expected FP rate {(selected.rule.false_positive_rate * 100).toFixed(1)}%</Badge>
                </div>
                <p className="text-sm">{selected.rule.description}</p>
                <Section title="Detection condition">
                  <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-md border bg-muted/40 p-3 font-mono text-xs">
                    {selected.rule.condition || 'No condition expression exposed'}
                  </pre>
                </Section>
                <Section title="MITRE ATT&CK techniques">
                  <p className="font-mono text-sm">{selected.rule.mitre_techniques?.join(', ') || 'None mapped'}</p>
                </Section>
                <Section title="Required evidence">
                  {selected.rule.evidence_requirements?.length ? (
                    <ul className="list-disc space-y-1 pl-5 text-sm">
                      {selected.rule.evidence_requirements.map((item) => (
                        <li key={item}>{item}</li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-sm text-muted-foreground">No explicit evidence requirements published.</p>
                  )}
                </Section>
                <Section title="Investigation guidance">
                  <p className="whitespace-pre-wrap text-sm">{selected.rule.investigation_guidance || 'No guidance published for this rule.'}</p>
                </Section>
              </div>
              <DialogFooter>
                <Button variant="outline" disabled title="The backend rule-test endpoint only resolves custom rule IDs in this build">
                  <FlaskConical className="mr-2 h-4 w-4" /> Test unavailable for built-in rules
                </Button>
              </DialogFooter>
            </>
          )}

          {selected?.kind === 'custom' && (
            <>
              <DialogHeader>
                <DialogTitle>{selected.rule.display_name}</DialogTitle>
                <DialogDescription className="font-mono text-xs">{selected.rule.name}</DialogDescription>
              </DialogHeader>
              <div className="space-y-4">
                <div className="flex flex-wrap gap-2">
                  <Badge className="badge-info">{selected.rule.rule_type}</Badge>
                  <SeverityBadge severity={selected.rule.severity} />
                  {ruleStatusBadge(selected.rule.status)}
                  <Badge className="badge-info">Version {selected.rule.version}</Badge>
                </div>
                <p className="text-sm">{selected.rule.description || 'No description provided.'}</p>
                <Section title="MITRE ATT&CK techniques">
                  <p className="font-mono text-sm">{selected.rule.mitre_techniques?.join(', ') || 'None mapped'}</p>
                </Section>
                <Section title="Tags">
                  <p className="text-sm">{selected.rule.tags?.join(', ') || 'None'}</p>
                </Section>
                <Section title="Condition">
                  <CustomRuleCondition ruleId={selected.rule.id} />
                </Section>
                {isAdmin && (
                  <Section title="Lifecycle actions">
                    <div className="flex flex-wrap gap-2">
                      <Button size="sm" variant="outline" onClick={() => openEdit(selected.rule)} disabled={editMutation.isPending}>Edit custom rule</Button>
                      {selected.rule.status === 'staging' && (
                        <Button size="sm" onClick={() => promoteMutation.mutate(selected.rule.id)} disabled={promoteMutation.isPending}>
                          <PlayCircle className="mr-2 h-4 w-4" /> Promote to active
                        </Button>
                      )}
                      {selected.rule.status === 'active' && (
                        <Button size="sm" variant="outline" onClick={() => demoteMutation.mutate(selected.rule.id)} disabled={demoteMutation.isPending}>
                          <PauseCircle className="mr-2 h-4 w-4" /> Demote to staging
                        </Button>
                      )}
                      {selected.rule.status !== 'disabled' && (
                        <Button size="sm" variant="outline" onClick={() => updateMutation.mutate({ id: selected.rule.id, status: 'disabled' })} disabled={updateMutation.isPending}>
                          Disable
                        </Button>
                      )}
                      {selected.rule.status === 'disabled' && (
                        <Button size="sm" variant="outline" onClick={() => updateMutation.mutate({ id: selected.rule.id, status: 'draft' })} disabled={updateMutation.isPending}>
                          Move to draft
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="destructive"
                        onClick={() => {
                          if (window.confirm(`Delete custom rule "${selected.rule.display_name}"? This cannot be undone.`)) {
                            deleteMutation.mutate(selected.rule.id)
                          }
                        }}
                        disabled={deleteMutation.isPending}
                      >
                        Delete
                      </Button>
                    </div>
                    <p className="mt-2 text-xs text-muted-foreground">
                      The backend enforces administrator authorization on lifecycle operations. Activation of a draft rule is done by editing its
                      status through the API; this interface exposes only the supported transitions.
                    </p>
                  </Section>
                )}
              </div>
              <DialogFooter>
                <Button variant="outline" onClick={() => openTest(selected)}>
                  <FlaskConical className="mr-2 h-4 w-4" /> Test rule
                </Button>
              </DialogFooter>
            </>
          )}
        </DialogContent>
      </Dialog>

      {/* Rule test dialog */}
      <Dialog open={Boolean(testTarget)} onOpenChange={(open) => !open && setTestTarget(null)}>
        <DialogContent className="max-h-[90vh] max-w-3xl overflow-y-auto">
          <DialogHeader>
            <DialogTitle>Test rule against sample telemetry</DialogTitle>
            <DialogDescription>
              {testTarget?.kind === 'builtin' ? testTarget.rule.rule_name : testTarget?.rule.display_name}. This calls the backend rule-test
              endpoint with the JSON object below. It does not run against live endpoint telemetry or create an alert.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-3">
              <Label htmlFor="rule-test-telemetry">Telemetry JSON</Label>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={testExpected} onChange={(event) => setTestExpected(event.target.checked)} className="h-4 w-4 rounded border-input" />
                Expect a match
              </label>
            </div>
            <Textarea
              id="rule-test-telemetry"
              value={testTelemetry}
              onChange={(event) => setTestTelemetry(event.target.value)}
              rows={12}
              className="font-mono text-xs"
              spellCheck={false}
            />
            <p className="text-xs text-muted-foreground">
              The sample values are illustrative placeholders for testing a condition only. They are not collected telemetry and are clearly
              labelled as demo input. Replace them with the fields your rule condition references.
            </p>

            {testResult && (
              <div className={`rounded-md border p-4 ${testResult.matched ? 'border-emerald-500/40 bg-emerald-500/5' : 'border-border bg-muted/30'}`}>
                <div className="flex items-center gap-2">
                  {testResult.matched ? <CheckCircle2 className="h-5 w-5 text-emerald-500" /> : <XCircle className="h-5 w-5 text-muted-foreground" />}
                  <p className="text-sm font-semibold">{testResult.matched ? 'Condition matched' : 'Condition did not match'}</p>
                  <Badge className={testResult.matched === testExpected ? 'badge-success' : 'badge-high'}>
                    {testResult.matched === testExpected ? 'Matches expectation' : 'Differs from expectation'}
                  </Badge>
                </div>
                {testResult.result && (
                  <pre className="mt-3 max-h-56 overflow-auto whitespace-pre-wrap break-all rounded border bg-background p-3 font-mono text-xs">
                    {JSON.stringify(testResult.result, null, 2)}
                  </pre>
                )}
              </div>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setTestTarget(null)}>
              Close
            </Button>
            <Button onClick={runTest} disabled={testMutation.isPending}>
              <FlaskConical className="mr-2 h-4 w-4" />
              {testMutation.isPending ? 'Evaluating…' : 'Run test'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Create rule dialog */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="max-h-[90vh] max-w-2xl overflow-y-auto">
          <DialogHeader>
            <DialogTitle>Create custom rule</DialogTitle>
            <DialogDescription>
              New rules should begin as drafts. Review the condition and test it before an administrator promotes it to active.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-2">
              <Label htmlFor="rule-name">Rule name (unique)</Label>
              <Input id="rule-name" value={draft.name} onChange={(event) => setDraft({ ...draft, name: event.target.value })} placeholder="custom_suspicious_powershell" />
            </div>
            <div className="space-y-2">
              <Label htmlFor="rule-display-name">Display name</Label>
              <Input id="rule-display-name" value={draft.display_name} onChange={(event) => setDraft({ ...draft, display_name: event.target.value })} placeholder="Suspicious PowerShell invocation" />
            </div>
            <div className="space-y-2 sm:col-span-2">
              <Label htmlFor="rule-description">Description</Label>
              <Textarea id="rule-description" value={draft.description} onChange={(event) => setDraft({ ...draft, description: event.target.value })} rows={2} />
            </div>
            <div className="space-y-2">
              <Label>Type</Label>
              <Select value={draft.rule_type} onValueChange={(value) => setDraft({ ...draft, rule_type: value })}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {RULE_TYPES.map((item) => (
                    <SelectItem key={item} value={item} className="capitalize">
                      {item}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label>Severity</Label>
              <Select value={draft.severity} onValueChange={(value) => setDraft({ ...draft, severity: value })}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {['critical', 'high', 'medium', 'low', 'info'].map((item) => (
                    <SelectItem key={item} value={item} className="capitalize">
                      {item}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label>Initial status</Label>
              <Select value={draft.status} onValueChange={(value) => setDraft({ ...draft, status: value })}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="draft">Draft</SelectItem>
                  <SelectItem value="staging">Staging</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label htmlFor="rule-mitre">MITRE techniques (comma separated)</Label>
              <Input id="rule-mitre" value={draft.mitre_techniques} onChange={(event) => setDraft({ ...draft, mitre_techniques: event.target.value })} placeholder="T1059.001, T1027" />
            </div>
            <div className="space-y-2 sm:col-span-2">
              <Label htmlFor="rule-condition">Condition expression</Label>
              <Textarea
                id="rule-condition"
                value={draft.condition}
                onChange={(event) => setDraft({ ...draft, condition: event.target.value })}
                rows={5}
                className="font-mono text-xs"
                placeholder="process.name == 'powershell.exe' && process.parent_name == 'winword.exe'"
              />
            </div>
            <div className="sm:col-span-2">
              <p className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/5 p-3 text-xs text-muted-foreground">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-500" />
                The backend does not publish a condition-language reference through this API. Use an existing built-in rule condition as a
                syntax reference and test your draft before activation.
              </p>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button
              onClick={() => createMutation.mutate()}
              disabled={createMutation.isPending || !draft.name.trim() || !draft.display_name.trim() || !draft.condition.trim()}
            >
              {createMutation.isPending ? 'Creating…' : 'Create rule'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Edit rule dialog */}
      <Dialog open={editOpen} onOpenChange={setEditOpen}>
        <DialogContent className="max-h-[90vh] max-w-2xl overflow-y-auto">
          <DialogHeader>
            <DialogTitle>Edit custom rule</DialogTitle>
            <DialogDescription>
              Changes are versioned by the backend. Review fields and test the rule after saving.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-2">
              <Label htmlFor="edit-rule-name">Rule name (unique)</Label>
              <Input id="edit-rule-name" value={draft.name} onChange={(event) => setDraft({ ...draft, name: event.target.value })} placeholder="custom_suspicious_powershell" />
            </div>
            <div className="space-y-2">
              <Label htmlFor="edit-rule-display-name">Display name</Label>
              <Input id="edit-rule-display-name" value={draft.display_name} onChange={(event) => setDraft({ ...draft, display_name: event.target.value })} placeholder="Suspicious PowerShell invocation" />
            </div>
            <div className="space-y-2 sm:col-span-2">
              <Label htmlFor="edit-rule-description">Description</Label>
              <Textarea id="edit-rule-description" value={draft.description} onChange={(event) => setDraft({ ...draft, description: event.target.value })} rows={2} />
            </div>
            <div className="space-y-2">
              <Label>Type</Label>
              <Select value={draft.rule_type} onValueChange={(value) => setDraft({ ...draft, rule_type: value })}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {RULE_TYPES.map((item) => (
                    <SelectItem key={item} value={item} className="capitalize">
                      {item}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label>Severity</Label>
              <Select value={draft.severity} onValueChange={(value) => setDraft({ ...draft, severity: value })}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {['critical', 'high', 'medium', 'low', 'info'].map((item) => (
                    <SelectItem key={item} value={item} className="capitalize">
                      {item}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label>Status</Label>
              <Select value={draft.status} onValueChange={(value) => setDraft({ ...draft, status: value })}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="draft">Draft</SelectItem>
                  <SelectItem value="staging">Staging</SelectItem>
                  <SelectItem value="active">Active</SelectItem>
                  <SelectItem value="disabled">Disabled</SelectItem>
                  <SelectItem value="deprecated">Deprecated</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label htmlFor="edit-rule-mitre">MITRE techniques (comma separated)</Label>
              <Input id="edit-rule-mitre" value={draft.mitre_techniques} onChange={(event) => setDraft({ ...draft, mitre_techniques: event.target.value })} placeholder="T1059.001, T1027" />
            </div>
            <div className="space-y-2 sm:col-span-2">
              <Label htmlFor="edit-rule-condition">Condition expression</Label>
              <Textarea
                id="edit-rule-condition"
                value={draft.condition}
                onChange={(event) => setDraft({ ...draft, condition: event.target.value })}
                rows={5}
                className="font-mono text-xs"
                placeholder="process.name == 'powershell.exe' && process.parent_name == 'winword.exe'"
              />
            </div>
            <div className="sm:col-span-2">
              <p className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/5 p-3 text-xs text-muted-foreground">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-500" />
                The backend does not publish a condition-language reference through this API. Use an existing built-in rule condition as a
                syntax reference and test your draft before activation.
              </p>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEditOpen(false)}>
              Cancel
            </Button>
            <Button
              onClick={() => editMutation.mutate()}
              disabled={editMutation.isPending || !draft.name.trim() || !draft.display_name.trim() || !draft.condition.trim()}
            >
              {editMutation.isPending ? 'Saving…' : 'Save changes'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section>
      <h4 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-muted-foreground">{title}</h4>
      {children}
    </section>
  )
}

function CustomRuleCondition({ ruleId }: { ruleId: string }) {
  const query = useQuery({
    queryKey: ['rules', 'detail', ruleId],
    queryFn: async () => (await api.get(`/api/v1/rules/${ruleId}`)).data as { condition?: string },
    staleTime: 30_000,
  })
  if (query.isLoading) return <p className="text-sm text-muted-foreground">Loading condition…</p>
  if (query.isError) return <p className="text-sm text-destructive">Could not load condition: {getApiError(query.error)}</p>
  return (
    <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-md border bg-muted/40 p-3 font-mono text-xs">
      {query.data?.condition || 'No condition expression available'}
    </pre>
  )
}

export default DetectionRulesPage