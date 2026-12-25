import { AlertCircle, CheckCircle2, HelpCircle, Wifi, WifiOff } from 'lucide-react'
import { Badge } from '@components/ui/badge'
import { cn } from '@lib/utils'

const severityClasses: Record<string, string> = {
  critical: 'badge-critical',
  high: 'badge-high',
  medium: 'badge-medium',
  low: 'badge-low',
  info: 'badge-info',
}

const statusClasses: Record<string, string> = {
  new: 'badge-high',
  investigating: 'badge-medium',
  true_positive: 'badge-success',
  false_positive: 'badge-low',
  benign: 'badge-low',
  resolved: 'badge-success',
  suppressed: 'badge-info',
}

export function SeverityBadge({ severity, className }: { severity: string; className?: string }) {
  const key = severity.toLowerCase()
  return (
    <Badge className={cn('capitalize', severityClasses[key] ?? 'badge-info', className)}>
      {severity}
    </Badge>
  )
}

export function AlertStatusBadge({ status, className }: { status: string; className?: string }) {
  const key = status.toLowerCase()
  return (
    <Badge className={cn(statusClasses[key] ?? 'badge-info', className)}>
      {status.replace(/_/g, ' ')}
    </Badge>
  )
}

export function EndpointStatusBadge({ status, className }: { status: string; className?: string }) {
  const key = status.toLowerCase()
  if (key === 'online') {
    return (
      <Badge className={cn('badge-online', className)}>
        <Wifi className="mr-1 h-3 w-3" /> Online
      </Badge>
    )
  }
  if (key === 'offline') {
    return (
      <Badge className={cn('badge-offline', className)}>
        <WifiOff className="mr-1 h-3 w-3" /> Offline
      </Badge>
    )
  }
  if (key === 'stale' || key === 'degraded') {
    return (
      <Badge className={cn('badge-stale', className)}>
        <AlertCircle className="mr-1 h-3 w-3" /> Degraded
      </Badge>
    )
  }
  if (key === 'pending' || key === 'unregistered') {
    return (
      <Badge className={cn('badge-info', className)}>
        <HelpCircle className="mr-1 h-3 w-3" /> Pending
      </Badge>
    )
  }
  if (key === 'unknown') {
    return (
      <Badge className={cn('badge-info', className)}>
        <HelpCircle className="mr-1 h-3 w-3" /> Unknown
      </Badge>
    )
  }
  return (
    <Badge className={cn('badge-info', className)}>
      <HelpCircle className="mr-1 h-3 w-3" /> {status || 'Unknown'}
    </Badge>
  )
}

export function ServiceStatusBadge({ status, className }: { status: string; className?: string }) {
  const key = status.toUpperCase()
  if (key === 'RUNNING') {
    return (
      <Badge className={cn('badge-success', className)}>
        <CheckCircle2 className="mr-1 h-3 w-3" /> Running
      </Badge>
    )
  }
  if (key === 'STOPPED') return <Badge className={cn('badge-offline', className)}>Stopped</Badge>
  if (key === 'PAUSED') return <Badge className={cn('badge-stale', className)}>Paused</Badge>
  if (key.endsWith('_PENDING')) return <Badge className={cn('badge-stale', className)}>Pending</Badge>
  return <Badge className={cn('badge-info', className)}>{status || 'Unknown'}</Badge>
}