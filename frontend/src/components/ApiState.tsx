import { AlertTriangle, Clock, Inbox, Loader2, RotateCw, ShieldAlert, WifiOff } from 'lucide-react'
import { Button } from '@components/ui/button'
import { Card, CardContent } from '@components/ui/card'
import { cn } from '@lib/utils'
import { describeApiError, type ApiErrorInfo } from '@lib/apiError'

interface ApiErrorStateProps {
  error: unknown
  resource: string
  onRetry?: () => void
  compact?: boolean
  className?: string
}

function ErrorIcon({ info }: { info: ApiErrorInfo }) {
  if (info.kind === 'backend_unavailable' || info.kind === 'timeout') {
    return <WifiOff className="h-5 w-5" />
  }
  if (info.kind === 'forbidden' || info.kind === 'unauthorized') {
    return <ShieldAlert className="h-5 w-5" />
  }
  return <AlertTriangle className="h-5 w-5" />
}

export function ApiErrorState({ error, resource, onRetry, compact, className }: ApiErrorStateProps) {
  const info = describeApiError(error, resource)
  return (
    <div
      role="alert"
      className={cn(
        'flex flex-col items-center justify-center gap-3 rounded-lg border border-destructive/30 bg-destructive/5 p-6 text-center',
        compact && 'flex-row justify-start p-3 text-left',
        className,
      )}
    >
      <span className="text-destructive"><ErrorIcon info={info} /></span>
      <div className={cn('space-y-1', compact && 'flex-1')}>
        <p className="text-sm font-semibold">{info.title}</p>
        <p className="text-sm text-muted-foreground">{info.message}</p>
      </div>
      {info.retryable && onRetry && (
        <Button variant="outline" size="sm" onClick={onRetry}>
          <RotateCw className="mr-2 h-4 w-4" /> Retry
        </Button>
      )}
    </div>
  )
}

interface ApiEmptyStateProps {
  title: string
  description?: string
  className?: string
}

export function ApiEmptyState({ title, description, className }: ApiEmptyStateProps) {
  return (
    <div className={cn('flex flex-col items-center justify-center gap-2 py-8 text-center', className)}>
      <Inbox className="h-8 w-8 text-muted-foreground" />
      <p className="text-sm font-medium">{title}</p>
      {description && <p className="max-w-md text-sm text-muted-foreground">{description}</p>}
    </div>
  )
}

export function ApiLoadingState({ label = 'Loading…', className }: { label?: string; className?: string }) {
  return (
    <div className={cn('flex items-center justify-center gap-2 py-8 text-sm text-muted-foreground', className)}>
      <Loader2 className="h-4 w-4 animate-spin" />
      {label}
    </div>
  )
}

interface ApiPendingStateProps {
  resource: string
  onRetry?: () => void
  className?: string
}

/**
 * A query that has neither data nor an error: TanStack Query pauses retries while
 * the window is unfocused or the browser is offline, leaving `status: 'pending'`,
 * `fetchStatus: 'paused'`, `error: null` and `data: undefined`.
 *
 * Rendering this state instead of an empty table keeps an unresolved request from
 * looking like a successful empty result.
 */
export function ApiPendingState({ resource, onRetry, className }: ApiPendingStateProps) {
  return (
    <div
      role="status"
      className={cn(
        'flex flex-col items-center justify-center gap-3 rounded-lg border border-muted-foreground/20 bg-muted/30 p-6 text-center',
        className,
      )}
    >
      <span className="text-muted-foreground"><Clock className="h-5 w-5" /></span>
      <div className="space-y-1">
        <p className="text-sm font-semibold">Waiting to retry</p>
        <p className="text-sm text-muted-foreground">
          Loading {resource} has not completed. The request is paused because this window is
          inactive or the connection is offline, and it resumes automatically. Nothing is shown
          as an empty result while it is unresolved.
        </p>
      </div>
      {onRetry && (
        <Button variant="outline" size="sm" onClick={onRetry}>
          <RotateCw className="mr-2 h-4 w-4" /> Retry now
        </Button>
      )}
    </div>
  )
}

interface ApiErrorBannerProps {
  failures: Array<{ source: string; error: unknown }>
  onRetry?: () => void
}

/** Summarises one or more failed dashboard queries without hiding partial data. */
export function ApiErrorBanner({ failures, onRetry }: ApiErrorBannerProps) {
  if (failures.length === 0) return null
  return (
    <Card className="border-destructive/40">
      <CardContent className="space-y-2 p-4">
        <div className="flex items-center gap-2 text-destructive">
          <AlertTriangle className="h-5 w-5" />
          <p className="font-semibold">Some dashboard data could not be loaded</p>
        </div>
        <ul className="space-y-1 text-sm text-muted-foreground">
          {failures.map(({ source, error }) => {
            const info = describeApiError(error, source)
            return <li key={source}>{source}: {info.message}</li>
          })}
        </ul>
        {onRetry && (
          <Button variant="outline" size="sm" onClick={onRetry}>
            <RotateCw className="mr-2 h-4 w-4" /> Retry all
          </Button>
        )}
      </CardContent>
    </Card>
  )
}
