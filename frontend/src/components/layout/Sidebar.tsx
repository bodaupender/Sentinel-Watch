import { NavLink, useLocation } from 'react-router-dom'
import {
  AlertTriangle,
  BarChart3,
  Bell,
  Bot,
  ChevronLeft,
  ChevronRight,
  Cpu,
  FileCode2,
  KeyRound,
  LayoutDashboard,
  Network,
  ScrollText,
  Search,
  Server,
  ServerCog,
  Settings,
  Shield,
  ShieldCheck,
  X,
} from 'lucide-react'
import { cn } from '@lib/utils'

interface NavItem {
  name: string
  href: string
  icon: typeof LayoutDashboard
  description?: string
}

interface NavGroup {
  label: string
  items: NavItem[]
}

const navigation: NavGroup[] = [
  {
    label: 'Overview',
    items: [
      { name: 'Dashboard', href: '/', icon: LayoutDashboard, description: 'Security posture and activity' },
      { name: 'Alerts', href: '/alerts', icon: AlertTriangle, description: 'Triage security alerts' },
      { name: 'Investigations', href: '/investigations', icon: ShieldCheck, description: 'Active incident workspaces' },
    ],
  },
  {
    label: 'Assets & Telemetry',
    items: [
      { name: 'Endpoints', href: '/endpoints', icon: Server, description: 'Enrolled endpoint inventory' },
      { name: 'Processes', href: '/processes', icon: Cpu, description: 'Current process telemetry' },
      { name: 'Process Explorer', href: '/process-explorer', icon: Search, description: 'Inspect process trees' },
      { name: 'Services', href: '/services', icon: ServerCog, description: 'Windows service inventory' },
      { name: 'Windows Events', href: '/windows-events', icon: Network, description: 'Windows event log records' },
    ],
  },
  {
    label: 'Detection & Response',
    items: [
      { name: 'Detection Rules', href: '/rules', icon: FileCode2, description: 'Built-in and custom rules' },
      { name: 'AI Investigation', href: '/ai-investigation', icon: Bot, description: 'Evidence-grounded AI support' },
      { name: 'Enrollment Tokens', href: '/enrollment-tokens', icon: KeyRound, description: 'Agent enrollment credentials' },
    ],
  },
  {
    label: 'Administration',
    items: [
      { name: 'Reports', href: '/reports', icon: BarChart3, description: 'Security and health reports' },
      { name: 'Notifications', href: '/notifications', icon: Bell, description: 'Notification center and delivery' },
      { name: 'Audit Log', href: '/audit', icon: ScrollText, description: 'Administrative activity' },
      { name: 'Settings', href: '/settings', icon: Settings, description: 'Account and preferences' },
    ],
  },
]

interface SidebarProps {
  collapsed: boolean
  onToggle: () => void
  mobileOpen: boolean
  onMobileClose: () => void
}

function isItemActive(pathname: string, href: string): boolean {
  if (href === '/') return pathname === '/'
  if (href === '/endpoints') return pathname === '/endpoints' || pathname === '/agents' || pathname.startsWith('/endpoints/')
  if (href === '/alerts') return pathname === '/alerts' || pathname.startsWith('/alert/')
  if (href === '/investigations') return pathname === '/investigations'
  return pathname === href || pathname.startsWith(`${href}/`)
}

function NavigationContent({ collapsed, onNavigate }: { collapsed: boolean; onNavigate?: () => void }) {
  const location = useLocation()
  return (
    <nav className="flex-1 space-y-5 overflow-y-auto scrollbar-thin px-3 py-4" aria-label="Main navigation">
      {navigation.map((group) => (
        <div key={group.label}>
          {!collapsed && (
            <p className="mb-1.5 px-3 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground/70">
              {group.label}
            </p>
          )}
          <div className="space-y-0.5">
            {group.items.map((item) => {
              const active = isItemActive(location.pathname, item.href)
              return (
                <NavLink
                  key={item.href}
                  to={item.href}
                  onClick={onNavigate}
                  title={collapsed ? item.name : undefined}
                  aria-current={active ? 'page' : undefined}
                  className={cn(
                    'group flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors',
                    'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                    active
                      ? 'bg-primary/10 text-primary'
                      : 'text-muted-foreground hover:bg-accent hover:text-foreground',
                    collapsed && 'justify-center px-2',
                  )}
                >
                  <item.icon
                    className={cn('h-[18px] w-[18px] shrink-0', active ? 'text-primary' : 'text-muted-foreground group-hover:text-foreground')}
                    aria-hidden="true"
                  />
                  {!collapsed && <span className="truncate">{item.name}</span>}
                </NavLink>
              )
            })}
          </div>
        </div>
      ))}
    </nav>
  )
}

export function Sidebar({ collapsed, onToggle, mobileOpen, onMobileClose }: SidebarProps) {
  return (
    <>
      {/* Desktop sidebar */}
      <aside
        className={cn(
          'hidden h-full shrink-0 flex-col border-r bg-card transition-[width] duration-200 md:flex',
          collapsed ? 'w-[68px]' : 'w-64',
        )}
        aria-label="Sidebar"
      >
        <div className={cn('flex h-16 shrink-0 items-center gap-2.5 border-b px-4', collapsed && 'justify-center px-2')}>
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-primary/10">
            <Shield className="h-5 w-5 text-primary" aria-hidden="true" />
          </div>
          {!collapsed && (
            <div className="min-w-0">
              <p className="truncate text-sm font-semibold leading-tight">SentinelWatch</p>
              <p className="truncate text-[11px] text-muted-foreground">Security Operations</p>
            </div>
          )}
        </div>
        <NavigationContent collapsed={collapsed} />
        <div className="shrink-0 border-t p-3">
          <button
            type="button"
            onClick={onToggle}
            className={cn(
              'flex w-full items-center gap-2 rounded-md px-3 py-2 text-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground',
              collapsed && 'justify-center px-2',
            )}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            aria-expanded={!collapsed}
          >
            {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
            {!collapsed && <span>Collapse</span>}
          </button>
        </div>
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 md:hidden" role="dialog" aria-modal="true" aria-label="Navigation menu">
          <button
            type="button"
            className="absolute inset-0 bg-black/60"
            aria-label="Close navigation"
            onClick={onMobileClose}
          />
          <aside className="absolute inset-y-0 left-0 flex w-72 flex-col border-r bg-card shadow-xl">
            <div className="flex h-16 shrink-0 items-center justify-between border-b px-4">
              <div className="flex items-center gap-2.5">
                <div className="flex h-8 w-8 items-center justify-center rounded-md bg-primary/10">
                  <Shield className="h-5 w-5 text-primary" aria-hidden="true" />
                </div>
                <span className="text-sm font-semibold">SentinelWatch</span>
              </div>
              <button
                type="button"
                onClick={onMobileClose}
                className="inline-flex h-9 w-9 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-foreground"
                aria-label="Close navigation"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <NavigationContent collapsed={false} onNavigate={onMobileClose} />
          </aside>
        </div>
      )}
    </>
  )
}
