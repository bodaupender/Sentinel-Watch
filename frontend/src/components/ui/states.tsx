import type { ReactNode } from 'react'
import { AlertTriangle, Inbox, Loader2, RefreshCw, WifiOff } from 'lucide-react'
import { Button } from '@components/ui/button'
import { Card, CardContent } from '@components/ui/card'
import { cn } from '@lib/utils'

export function LoadingState({
  label = 'Loading data…',
  className,
}: {
  label?: string
  className?: string
}) {
  return (
    <div
      role="status"
      aria-live="polite"
      className={cn('flex flex-col items-center justify-center gap-3 py-12 text-muted-foreground', className)}
    >
      <Loader2 className="h-6 w-6 animate-spin text-primary" aria-hidden="true" />
      <span className="text-sm">{label}</span>
    </div>
  )
}

export function EmptyState({
  title,
  description,
  icon,
  action,
  className,
}: {
  title: string
  description?: string
  icon?: ReactNode
  action?: ReactNode
  className?: string
}) {
  return (
    <div className={cn('flex flex-col items-center justify-center gap-2 px-4 py-12 text-center', className)}>
      <div className="mb-1 text-muted-foreground" aria-hidden="true">
        {icon ?? <Inbox className="h-10 w-10" />}
      </div>
      <h3 className="text-sm font-semibold">{title}</h3>
      {description && <p className="max-w-md text-sm text-muted-foreground">{description}</p>}
      {action && <div className="mt-3">{action}</div>}
    </div>
  )
}

export function ErrorState({
  title = 'Unable to load data',
  message,
  onRetry,
  className,
}: {
  title?: string
  message: string
  onRetry?: () => void
  className?: string
}) {
  return (
    <div className={cn('flex flex-col items-center justify-center gap-2 px-4 py-12 text-center', className)}>
      <AlertTriangle className="mb-1 h-10 w-10 text-destructive" aria-hidden="true" />
      <h3 className="text-sm font-semibold">{title}</h3>
      <p className="max-w-md text-sm text-muted-foreground">{message}</p>
      {onRetry && (
        <Button variant="outline" size="sm" className="mt-3" onClick={onRetry}>
          <RefreshCw className="mr-2 h-4 w-4" />
          Retry
        </Button>
      )}
    </div>
  )
}

export function StaleBanner({
  isStale,
  staleAgents,
  snapshotAt,
  label,
}: {
  isStale?: boolean
  staleAgents?: number
  snapshotAt?: string | null
  label: string
}) {
  if (!isStale && !(staleAgents && staleAgents > 0)) return null
  return (
    <div
      role="status"
      className="mb-4 flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm text-amber-700 dark:text-amber-300"
    >
      <WifiOff className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      <div>
        <p className="font-medium">
          {isStale
            ? `No recent ${label} telemetry is available.`
            : `${staleAgents} endpoint${staleAgents === 1 ? '' : 's'} have stale ${label} telemetry.`}
        </p>
        <p className="text-xs opacity-90">
          {snapshotAt ? `Latest snapshot: ${new Date(snapshotAt).toLocaleString()}. ` : ''}
          Reconnect the SentinelWatch agent to refresh current data. Values below may be historical.
        </p>
      </div>
    </div>
  )
}

export function InlineError({ message }: { message: string }) {
  return (
    <Card className="border-destructive/40">
      <CardContent className="flex items-center gap-3 py-4 text-sm">
        <AlertTriangle className="h-4 w-4 shrink-0 text-destructive" aria-hidden="true" />
        <span>{message}</span>
      </CardContent>
    </Card>
  )
}