import type { ReactNode } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { ChevronRight, Home } from 'lucide-react'
import { cn } from '@lib/utils'

const routeLabels: Record<string, string> = {
  '': 'Dashboard',
  alerts: 'Alerts',
  endpoints: 'Endpoints',
  agents: 'Endpoints',
  investigations: 'Investigations',
  processes: 'Processes',
  'process-explorer': 'Process Explorer',
  'windows-events': 'Windows Events',
  services: 'Services',
  rules: 'Detection Rules',
  reports: 'Reports',
  audit: 'Audit Log',
  'enrollment-tokens': 'Enrollment Tokens',
  'ai-investigation': 'AI Investigation',
  settings: 'Settings',
  alert: 'Alert Investigation',
  service: 'Service Details',
}

export function Breadcrumbs({ className }: { className?: string }) {
  const location = useLocation()
  const segments = location.pathname.split('/').filter(Boolean)
  if (segments.length === 0) return null

  const crumbs = segments.map((segment, index) => {
    if (index === 0 && segment === 'service') {
      return { href: '/services', label: 'Services', isLast: false }
    }
    if (index === 1 && segments[0] === 'services' && segment === 'inspect') {
      return { href: '/services/inspect', label: 'Service details', isLast: true }
    }
    const href = `/${segments.slice(0, index + 1).join('/')}`
    const isLast = index === segments.length - 1
    const label = routeLabels[segment] ?? (segment.length > 12 ? `${segment.slice(0, 8)}…` : segment)
    return { href, label, isLast }
  })

  return (
    <nav aria-label="Breadcrumb" className={cn('mb-4 flex items-center gap-1 text-sm text-muted-foreground', className)}>
      <Link to="/" className="flex items-center gap-1 hover:text-foreground" aria-label="Dashboard home">
        <Home className="h-3.5 w-3.5" />
      </Link>
      {crumbs.map((crumb) => (
        <span key={crumb.href} className="flex items-center gap-1">
          <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
          {crumb.isLast ? (
            <span className="font-medium text-foreground" aria-current="page">
              {crumb.label}
            </span>
          ) : (
            <Link to={crumb.href} className="hover:text-foreground">
              {crumb.label}
            </Link>
          )}
        </span>
      ))}
    </nav>
  )
}

export function PageHeader({
  title,
  description,
  actions,
  meta,
}: {
  title: string
  description?: string
  actions?: ReactNode
  meta?: ReactNode
}) {
  return (
    <div className="mb-6 flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
      <div className="min-w-0">
        <h1 className="text-2xl font-semibold tracking-tight md:text-3xl">{title}</h1>
        {description && <p className="mt-1 text-sm text-muted-foreground">{description}</p>}
        {meta && <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">{meta}</div>}
      </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}