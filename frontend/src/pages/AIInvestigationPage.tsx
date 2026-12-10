
import { useMemo, useState } from 'react'
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  ExternalLink,
  LoaderCircle,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  XCircle,
} from 'lucide-react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { toast } from 'sonner'
import api from '@lib/api'
import { asArray, formatDateTime, getApiError } from '@lib/api-contracts'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@components/ui/card'
import { Badge } from '@components/ui/badge'
import { Button } from '@components/ui/button'
import { Input } from '@components/ui/input'
import { Label } from '@components/ui/label'
import { PageHeader } from '@components/PageHeader'
import { SeverityBadge } from '@components/StatusBadge'
import {
  ApiEmptyState,
  ApiErrorState,
  ApiLoadingState,
  ApiPendingState,
} from '@components/ApiState'
import { isQueryPaused } from '@lib/queryState'

interface Alert {
  id: string
  severity: string
  status: string
  summary: string
  rule_name?: string | null
  agent_hostname?: string | null
  created_at: string
}

interface InvestigationReport {
  summary: string
  findings: string[]
  timeline: string[]
  evidence_ids: string[]
  confidence: 'low' | 'medium' | 'high'
  recommended_steps: string[]
  limitations: string[]
  provider?: string
  model: string
}

interface AiStatus {
  provider?: string
  model?: string
  available?: boolean
  loaded?: boolean
  message?: string
  installed_models?: string[]
}

function confidenceBadge(confidence: string) {
  if (confidence === 'high') {
    return <Badge className="badge-success">High confidence</Badge>
  }
  if (confidence === 'medium') {
    return <Badge className="badge-stale">Medium confidence</Badge>
  }
  return <Badge className="badge-info">Low confidence</Badge>
}

function isFallbackReport(report: InvestigationReport) {
  return report.limitations.some((item) =>
    /unavailable|No AI model was consulted/i.test(item)
  )
}

export function AIInvestigationPage() {
  const [report, setReport] = useState<InvestigationReport | null>(null)
  const [investigatedAlert, setInvestigatedAlert] = useState<Alert | null>(null)
  const [manualAlertId, setManualAlertId] = useState('')

  const statusQuery = useQuery({
    queryKey: ['ai', 'status'],
    queryFn: async () =>
      (await api.get('/api/v1/ai/status')).data as AiStatus,
    refetchInterval: 30_000,
    retry: 1,
  })

  const alertsQuery = useQuery({
    queryKey: ['ai-investigation-alerts'],
    queryFn: async () =>
      asArray<Alert>(
        (await api.get('/api/v1/alerts?limit=100&sort=created_at&order=desc')).data
      ),
    refetchInterval: 30_000,
  })

  const investigate = useMutation({
    mutationFn: async (alert: Alert) =>
      (await api.post(
        `/api/v1/alerts/${alert.id}/investigate`
      )).data as InvestigationReport,

    onSuccess: (data, alert) => {
      setReport(data)
      setInvestigatedAlert(alert)

      if (isFallbackReport(data)) {
        toast.warning(
          'The backend returned its deterministic fallback report; no AI model conclusion is claimed.'
        )
      } else {
        toast.success('Investigation report generated')
      }
    },

    onError: (error) => {
      setReport(null)
      setInvestigatedAlert(null)
      toast.error(getApiError(error))
    },
  })

  const ai = statusQuery.data
  const alerts = alertsQuery.data ?? []

  const investigatingId = investigate.isPending
    ? investigate.variables?.id
    : null

  const alertsPaused = isQueryPaused({
    data: alertsQuery.data,
    error: alertsQuery.error,
    fetchStatus: alertsQuery.fetchStatus,
  })

  const runManualInvestigation = () => {
    const id = manualAlertId.trim()

    if (!id) {
      toast.error('Enter an alert ID')
      return
    }

    const existing = alerts.find((alert) => alert.id === id)

    investigate.mutate(
      existing ?? {
        id,
        severity: 'unknown',
        status: 'unknown',
        summary: 'Investigation requested by alert ID',
        created_at: new Date().toISOString(),
      }
    )
  }

  const statusUnavailable =
    statusQuery.isError || ai?.available === false

  const fallback = report ? isFallbackReport(report) : false

  const reportSections = useMemo(
    () =>
      report
        ? [
            { title: 'Findings', rows: report.findings },
            { title: 'Timeline', rows: report.timeline },
            {
              title: 'Recommended analyst steps',
              rows: report.recommended_steps,
            },
            { title: 'Limitations', rows: report.limitations },
          ]
        : [],
    [report]
  )

  return (
    <div>
      <PageHeader
        title="AI Investigation"
        description="Read-only, evidence-grounded assistance for alert triage using the backend's configured AI provider."
        meta={
          <>
            <span>Analyst role or above required</span>
            <span aria-hidden="true">·</span>
            <span>Recommendations require analyst review</span>
            <span aria-hidden="true">·</span>
            <span>No response actions are executed</span>
          </>
        }
      />

      <Card className="mb-4">
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="text-base">
              Local AI provider status
            </CardTitle>
            <CardDescription>
              Status is reported by the backend AI status endpoint.
            </CardDescription>
          </div>

          <Button
            variant="outline"
            size="sm"
            onClick={() => void statusQuery.refetch()}
            disabled={statusQuery.isFetching}
          >
            <RefreshCw
              className={`mr-2 h-4 w-4 ${
                statusQuery.isFetching ? 'animate-spin' : ''
              }`}
            />
            Refresh
          </Button>
        </CardHeader>

        <CardContent>
          {statusQuery.isLoading ? (
            <ApiLoadingState label="Checking AI availability…" />
          ) : statusQuery.isError ? (
            <ApiErrorState
              error={statusQuery.error}
              resource="AI service status"
              onRetry={() => void statusQuery.refetch()}
            />
          ) : (
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
              {ai?.available ? (
                <Badge className="badge-success">
                  <CheckCircle2 className="mr-1 h-3 w-3" />
                  {ai.loaded ? 'Model loaded' : 'Model installed'}
                </Badge>
              ) : (
                <Badge className="badge-critical">
                  <XCircle className="mr-1 h-3 w-3" />
                  Unavailable
                </Badge>
              )}

              <div>
                <p className="text-sm font-medium">
                  {ai?.provider || 'Configured provider'} ·{' '}
                  <span className="font-mono">
                    {ai?.model || 'Configured model'}
                  </span>
                </p>
                <p className="text-sm text-muted-foreground">
                  {ai?.message || 'No status message returned.'}
                </p>
              </div>
            </div>
          )}

          {ai?.installed_models && ai.installed_models.length > 0 && (
            <p className="mt-3 text-xs text-muted-foreground">
              Installed models: {ai.installed_models.join(', ')}
            </p>
          )}

          <p className="mt-3 flex items-start gap-2 rounded-md border border-border bg-muted/30 p-3 text-xs text-muted-foreground">
            <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-primary" />
            If the AI provider is unavailable, the backend may return a
            deterministic fallback report based on observed telemetry.
            Such reports are never presented as AI-generated conclusions.
          </p>
        </CardContent>
      </Card>

      <Card className="mb-4">
        <CardHeader>
          <CardTitle className="text-base">
            Investigate by alert ID
          </CardTitle>
          <CardDescription>
            Use this for an alert that is not in the recent list.
          </CardDescription>
        </CardHeader>

        <CardContent>
          <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
            <div className="flex-1 space-y-1.5">
              <Label htmlFor="ai-alert-id">Alert ID</Label>
              <Input
                id="ai-alert-id"
                value={manualAlertId}
                onChange={(event) => setManualAlertId(event.target.value)}
                placeholder="Paste an alert UUID"
                className="font-mono"
              />
            </div>

            <Button
              onClick={runManualInvestigation}
              disabled={investigate.isPending || !manualAlertId.trim()}
            >
              {investigate.isPending &&
              investigate.variables?.id === manualAlertId.trim() ? (
                <LoaderCircle className="mr-2 h-4 w-4 animate-spin" />
              ) : (
                <Bot className="mr-2 h-4 w-4" />
              )}
              Investigate
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card className="mb-4">
        <CardHeader>
          <CardTitle className="text-base">Recent alerts</CardTitle>
          <CardDescription>
            {alerts.length} recent alerts available for investigation.
          </CardDescription>
        </CardHeader>

        <CardContent>
          {alertsQuery.isLoading ? (
            <ApiLoadingState label="Loading alerts…" />
          ) : alertsQuery.isError ? (
            <ApiErrorState
              error={alertsQuery.error}
              resource="recent alerts"
              onRetry={() => void alertsQuery.refetch()}
            />
          ) : alertsPaused ? (
            <ApiPendingState
              resource="recent alerts"
              onRetry={() => void alertsQuery.refetch()}
            />
          ) : alerts.length === 0 ? (
            <ApiEmptyState
              title="No alerts available"
              description="Investigations become available when detection rules create alerts from endpoint telemetry."
            />
          ) : (
            <div className="space-y-2">
              {alerts.map((alert) => (
                <div
                  key={alert.id}
                  className="flex flex-col gap-3 rounded-md border p-3 lg:flex-row lg:items-center lg:justify-between"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={alert.severity} />
                      <span className="truncate text-sm font-medium">
                        {alert.summary}
                      </span>
                    </div>

                    <p className="mt-1 text-xs text-muted-foreground">
                      {alert.agent_hostname || 'Unknown endpoint'} ·{' '}
                      {alert.rule_name || 'No rule name'} · {alert.status} ·{' '}
                      {formatDateTime(alert.created_at)}
                    </p>

                    <p className="font-mono text-[11px] text-muted-foreground">
                      {alert.id}
                    </p>
                  </div>

                  <div className="flex shrink-0 gap-2">
                    <Button variant="outline" size="sm" asChild>
                      <Link to={`/alert/${alert.id}`}>
                        <ExternalLink className="mr-2 h-4 w-4" />
                        Details
                      </Link>
                    </Button>

                    <Button
                      size="sm"
                      onClick={() => investigate.mutate(alert)}
                      disabled={investigate.isPending}
                    >
                      {investigatingId === alert.id ? (
                        <LoaderCircle className="mr-2 h-4 w-4 animate-spin" />
                      ) : (
                        <Bot className="mr-2 h-4 w-4" />
                      )}
                      {investigatingId === alert.id
                        ? 'Investigating…'
                        : 'Investigate'}
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {statusUnavailable && !investigate.isPending && (
            <p className="mt-3 flex items-start gap-2 text-xs text-muted-foreground">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-500" />
              The AI provider is not ready. The backend may return its
              deterministic fallback report.
            </p>
          )}
        </CardContent>
      </Card>

      {investigate.isPending && (
        <Card className="mb-4">
          <CardContent className="flex items-center gap-3 py-8">
            <LoaderCircle className="h-5 w-5 animate-spin text-primary" />
            <div>
              <p className="text-sm font-medium">
                Investigating alert…
              </p>
              <p className="text-xs text-muted-foreground">
                The backend may take time to query the configured AI model.
              </p>
            </div>
          </CardContent>
        </Card>
      )}

      {report && investigatedAlert && (
        <Card className={fallback ? 'border-amber-500/40' : 'border-primary/40'}>
          <CardHeader>
            <div className="flex flex-wrap items-center gap-2">
              {fallback ? (
                <Badge className="badge-stale">
                  <AlertTriangle className="mr-1 h-3 w-3" />
                  Deterministic fallback
                </Badge>
              ) : (
                <Badge className="badge-success">
                  <Sparkles className="mr-1 h-3 w-3" />
                  Model-assisted report
                </Badge>
              )}

              {confidenceBadge(report.confidence)}

              <Badge className="badge-info">
                {report.provider || 'AI provider'} · {report.model}
              </Badge>
            </div>

            <CardTitle className="mt-3 text-base">
              Investigation report
            </CardTitle>

            <CardDescription>
              Alert{' '}
              <Link
                to={`/alert/${investigatedAlert.id}`}
                className="font-mono text-primary hover:underline"
              >
                {investigatedAlert.id}
              </Link>
              {' · '}
              {investigatedAlert.summary}
            </CardDescription>
          </CardHeader>

          <CardContent className="space-y-5">
            {fallback && (
              <p className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/5 p-3 text-sm">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
                This is not an AI-generated conclusion. The findings are
                derived from observed telemetry metadata.
              </p>
            )}

            <section>
              <h3 className="mb-1.5 text-sm font-semibold">Summary</h3>
              <p className="whitespace-pre-wrap text-sm text-muted-foreground">
                {report.summary}
              </p>
            </section>

            {reportSections.map((section) => (
              <section key={section.title}>
                <h3 className="mb-1.5 text-sm font-semibold">
                  {section.title}
                </h3>

                {section.rows.length === 0 ? (
                  <p className="text-sm text-muted-foreground">
                    None reported.
                  </p>
                ) : (
                  <ul className="list-disc space-y-1 pl-5 text-sm text-muted-foreground">
                    {section.rows.map((row, index) => (
                      <li key={`${section.title}-${index}`}>{row}</li>
                    ))}
                  </ul>
                )}
              </section>
            ))}

            <section>
              <h3 className="mb-1.5 text-sm font-semibold">
                Cited evidence records
              </h3>

              {report.evidence_ids.length === 0 ? (
                <p className="text-sm text-muted-foreground">
                  No evidence records were cited.
                </p>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {report.evidence_ids.map((id) => (
                    <code
                      key={id}
                      className="rounded border bg-muted/40 px-1.5 py-0.5 font-mono text-[11px]"
                    >
                      {id}
                    </code>
                  ))}
                </div>
              )}
            </section>

            <div className="flex flex-wrap gap-2 border-t pt-4">
              <Button variant="outline" asChild>
                <Link to={`/alert/${investigatedAlert.id}`}>
                  Open alert investigation
                </Link>
              </Button>

              <Button variant="outline" asChild>
                <Link to="/investigations">
                  Open investigation queue
                </Link>
              </Button>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  )
}

export default AIInvestigationPage
