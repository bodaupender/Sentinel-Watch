import { useEffect, useMemo, useRef, useState } from 'react'
import { serviceLink } from '@lib/serviceLink'
import { useNavigate } from 'react-router-dom'
import {
  AlertTriangle,
  Bell,
  Bot,
  Cpu,
  Loader2,
  Menu,
  Moon,
  Search,
  Server,
  ServerCog,
  Settings,
  Shield,
  Sun,
  User,
  Wifi,
  WifiOff,
} from 'lucide-react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import api from '@lib/api'
import { deriveBackendStatus, STARTUP_GRACE_MS, type SystemStatusPayload } from '@lib/apiStatus'
import { asArray, formatRelative, getApiError } from '@lib/api-contracts'
import { useAuthStore } from '@hooks/useAuthStore'
import { useThemeStore } from '@hooks/useThemeStore'
import { Button } from '@components/ui/button'
import { SeverityBadge } from '@components/StatusBadge'
import { cn } from '@lib/utils'

interface Organization {
  id: string
  name: string
  role: string
}

interface AlertSummary {
  id: string
  summary: string
  severity: string
  status: string
  agent_hostname?: string | null
  created_at: string
}

interface NotificationSummary {
  id: string
  title: string
  body: string | null
  category: string
  severity: string | null
  action_url: string | null
  read_at: string | null
  created_at: string
}

interface AgentSummary {
  id: string
  hostname: string
  status: string
}

interface ProcessSummary {
  id: string
  name: string
  pid: number
  agent_hostname: string | null
}

interface ServiceSummary {
  agent_id: string
  id: string
  name: string
  display_name: string | null
  agent_hostname: string | null
}

function useDebounced<T>(value: T, delay = 250): T {
  const [debounced, setDebounced] = useState(value)
  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(value), delay)
    return () => window.clearTimeout(timer)
  }, [value, delay])
  return debounced
}

export function Header({
  collapsed,
  onToggleSidebar,
  onOpenMobileSidebar,
}: {
  collapsed: boolean
  onToggleSidebar: () => void
  onOpenMobileSidebar: () => void
}) {
  const [showUserMenu, setShowUserMenu] = useState(false)
  const [showNotifications, setShowNotifications] = useState(false)
  const [searchTerm, setSearchTerm] = useState('')
  const [searchOpen, setSearchOpen] = useState(false)
  const searchRef = useRef<HTMLDivElement>(null)
  const navigate = useNavigate()
  const { user, logout } = useAuthStore()
  const isAuthenticated = useAuthStore((state) => state.isAuthenticated)
  const selectedOrganizationId = useAuthStore((state) => state.selectedOrganizationId)
  const setSelectedOrganizationId = useAuthStore((state) => state.setSelectedOrganizationId)
  const queryClient = useQueryClient()
  const { theme, setTheme, resolvedTheme } = useThemeStore()
  const debouncedSearch = useDebounced(searchTerm.trim(), 300)
  const searchEnabled = isAuthenticated && searchOpen && debouncedSearch.length >= 2

  const organizationsQuery = useQuery({
    queryKey: ['organizations'],
    queryFn: async () => (await api.get<Organization[]>('/api/v1/organizations')).data,
    enabled: isAuthenticated,
  })
  const organizations = useMemo(
    () => organizationsQuery.data ?? [],
    [organizationsQuery.data]
  )

  // Safety net for selections that became invalid after login (membership revoked,
  // organization deactivated, or a stale value restored from storage). The login flow
  // already resolves a valid tenant, so this only fires when the server disagrees.
  useEffect(() => {
    if (organizationsQuery.isLoading) return
    const firstOrganization = organizations[0]
    const selectionIsValid = organizations.some((organization) => organization.id === selectedOrganizationId)

    if (!selectionIsValid && firstOrganization) {
      setSelectedOrganizationId(firstOrganization.id)
      // Requests already sent with the stale header failed (403/400); refetch them with
      // the corrected tenant so the user is not left on an unrecoverable error page.
      void queryClient.invalidateQueries({
        predicate: (query) => query.queryKey[0] !== 'organizations',
      })
    } else if (!firstOrganization && selectedOrganizationId) {
      // No authorized organization at all: drop the stale id instead of retrying with it.
      setSelectedOrganizationId(null)
    }
  }, [organizationsQuery.isLoading, organizations, selectedOrganizationId, setSelectedOrganizationId, queryClient])

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setSearchOpen(false)
        setShowNotifications(false)
        setShowUserMenu(false)
      }
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        searchRef.current?.querySelector('input')?.focus()
        setSearchOpen(true)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  const healthQuery = useQuery({
    queryKey: ['system', 'health'],
    queryFn: async () => (await api.get<{ status: string; version?: string; timestamp?: string }>('/health')).data,
    enabled: isAuthenticated,
    refetchInterval: (query) => (query.state.status === 'error' ? 5_000 : 30_000),
    retry: 2,
    retryDelay: (attempt) => Math.min(1_000 * 2 ** attempt, 4_000),
  })

  const systemStatusQuery = useQuery({
    queryKey: ['system', 'status'],
    queryFn: async () => (await api.get<SystemStatusPayload>('/api/v1/system/status')).data,
    enabled: isAuthenticated && healthQuery.isSuccess,
    refetchInterval: 30_000,
    retry: 1,
    retryDelay: 1_000,
  })

  const [startupGraceExpired, setStartupGraceExpired] = useState(false)
  useEffect(() => {
    if (!healthQuery.isError) {
      setStartupGraceExpired(false)
      return
    }
    const timer = window.setTimeout(() => setStartupGraceExpired(true), STARTUP_GRACE_MS)
    return () => window.clearTimeout(timer)
  }, [healthQuery.isError])

  const backendStatus = deriveBackendStatus({
    healthIsLoading: healthQuery.isLoading,
    healthIsError: healthQuery.isError,
    healthData: healthQuery.data,
    startupGraceExpired,
    statusIsLoading: systemStatusQuery.isLoading,
    statusIsError: systemStatusQuery.isError,
    statusData: systemStatusQuery.data,
  })

  const notificationsQuery = useQuery({
    queryKey: ['notifications', 'header', selectedOrganizationId],
    queryFn: async () =>
      (await api.get<{ data: NotificationSummary[]; unread_count: number; total: number }>(
        '/api/v1/notifications?limit=8&unread_only=true',
      )).data,
    enabled: isAuthenticated,
    refetchInterval: 30_000,
  })
  const notifications = notificationsQuery.data?.data ?? []
  const unreadNotificationCount = notificationsQuery.data?.unread_count ?? 0

  const openNotification = async (item: NotificationSummary) => {
    setShowNotifications(false)
    try {
      await api.post(`/api/v1/notifications/${item.id}/read`)
    } catch {
      // Opening the target is still useful if the read receipt fails.
    }
    void queryClient.invalidateQueries({ queryKey: ['notifications'] })
    if (!item.action_url) return
    try {
      const target = new URL(item.action_url, window.location.origin)
      if (target.origin === window.location.origin) navigate(target.pathname + target.search + target.hash)
      else if (target.protocol === 'https:' || target.protocol === 'http:') window.location.assign(target.toString())
    } catch {
      // Ignore malformed legacy links.
    }
  }

  const alertsSearch = useQuery({
    queryKey: ['global-search', 'alerts', debouncedSearch],
    queryFn: async () => asArray<AlertSummary>((await api.get(`/api/v1/alerts?search=${encodeURIComponent(debouncedSearch)}&limit=5`)).data),
    enabled: searchEnabled,
  })
  const agentsSearch = useQuery({
    queryKey: ['global-search', 'agents', debouncedSearch],
    queryFn: async () => {
      const payload = (await api.get(`/api/v1/agents?search=${encodeURIComponent(debouncedSearch)}&limit=5`)).data
      return asArray<AgentSummary>(payload)
    },
    enabled: searchEnabled,
  })
  const processesSearch = useQuery({
    queryKey: ['global-search', 'processes', debouncedSearch],
    queryFn: async () => {
      const payload = (await api.get(`/api/v1/telemetry/processes?search=${encodeURIComponent(debouncedSearch)}&limit=5`)).data
      return asArray<ProcessSummary>(payload)
    },
    enabled: searchEnabled,
  })
  const servicesSearch = useQuery({
    queryKey: ['global-search', 'services', debouncedSearch],
    queryFn: async () => {
      const payload = (await api.get(`/api/v1/telemetry/services?name=${encodeURIComponent(debouncedSearch)}&limit=5`)).data
      return asArray<ServiceSummary>(payload)
    },
    enabled: searchEnabled,
  })

  const searchLoading =
    searchEnabled && (alertsSearch.isFetching || agentsSearch.isFetching || processesSearch.isFetching || servicesSearch.isFetching)
  const searchFailed = searchEnabled && alertsSearch.isError && agentsSearch.isError && processesSearch.isError && servicesSearch.isError
  const hasSearchResults =
    (alertsSearch.data?.length ?? 0) + (agentsSearch.data?.length ?? 0) + (processesSearch.data?.length ?? 0) + (servicesSearch.data?.length ?? 0) > 0

  const goTo = (path: string) => {
    setSearchOpen(false)
    setShowNotifications(false)
    setSearchTerm('')
    navigate(path)
  }

  const statusMeta = {
    checking: { label: 'Checking API', className: 'text-muted-foreground', dot: 'bg-muted-foreground' },
    starting: { label: 'API starting', className: 'text-sky-600 dark:text-sky-400', dot: 'bg-sky-500' },
    healthy: { label: 'API healthy', className: 'text-emerald-600 dark:text-emerald-400', dot: 'bg-emerald-500' },
    degraded: { label: 'API degraded', className: 'text-amber-600 dark:text-amber-400', dot: 'bg-amber-500' },
    unavailable: { label: 'API unavailable', className: 'text-red-600 dark:text-red-400', dot: 'bg-red-500' },
  }[backendStatus]

  return (
    <header className="flex h-16 shrink-0 items-center gap-3 border-b bg-card px-3 md:px-4">
      <Button
        variant="ghost"
        size="icon"
        className="md:hidden"
        onClick={onOpenMobileSidebar}
        aria-label="Open navigation"
      >
        <Menu className="h-5 w-5" />
      </Button>
      <Button
        variant="ghost"
        size="icon"
        className="hidden md:inline-flex"
        onClick={onToggleSidebar}
        aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
      >
        <Menu className="h-5 w-5" />
      </Button>

      <div className="hidden items-center gap-2 md:flex lg:hidden">
        <Shield className="h-5 w-5 text-primary" aria-hidden="true" />
        <span className="font-semibold">SentinelWatch</span>
      </div>

      {/* Global search */}
      <div className="relative flex-1 md:max-w-xl" ref={searchRef}>
        <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
        <input
          type="search"
          role="combobox"
          aria-expanded={searchOpen && debouncedSearch.length >= 2}
          aria-controls="global-search-results"
          aria-label="Global search"
          placeholder="Search endpoints, alerts, processes, services…"
          value={searchTerm}
          onChange={(event) => {
            setSearchTerm(event.target.value)
            setSearchOpen(true)
          }}
          onFocus={() => setSearchOpen(true)}
          className="h-10 w-full rounded-md border border-input bg-background pl-10 pr-16 text-sm placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        />
        <kbd className="pointer-events-none absolute right-3 top-1/2 hidden -translate-y-1/2 rounded border bg-muted px-1.5 py-0.5 text-[10px] text-muted-foreground sm:block">
          Ctrl K
        </kbd>

        {searchOpen && debouncedSearch.length >= 2 && (
          <>
            <button
              type="button"
              className="fixed inset-0 z-30 cursor-default"
              aria-hidden="true"
              tabIndex={-1}
              onClick={() => setSearchOpen(false)}
            />
            <div
              id="global-search-results"
              role="listbox"
              className="absolute left-0 right-0 top-12 z-40 max-h-[70vh] overflow-y-auto rounded-md border bg-popover p-2 shadow-lg"
            >
              {searchLoading && (
                <div className="flex items-center gap-2 px-3 py-4 text-sm text-muted-foreground">
                  <Loader2 className="h-4 w-4 animate-spin" /> Searching…
                </div>
              )}
              {searchFailed && !searchLoading && (
                <p className="px-3 py-4 text-sm text-destructive">Search is unavailable. {getApiError(alertsSearch.error)}</p>
              )}
              {!searchLoading && !searchFailed && !hasSearchResults && (
                <p className="px-3 py-4 text-sm text-muted-foreground">No matches for “{debouncedSearch}”.</p>
              )}

              {(alertsSearch.data?.length ?? 0) > 0 && (
                <SearchGroup label="Alerts" icon={<AlertTriangle className="h-3.5 w-3.5" />}>
                  {alertsSearch.data!.map((alert) => (
                    <SearchResult key={alert.id} onClick={() => goTo(`/alert/${alert.id}`)}>
                      <span className="min-w-0 flex-1 truncate">{alert.summary}</span>
                      <SeverityBadge severity={alert.severity} className="shrink-0" />
                    </SearchResult>
                  ))}
                </SearchGroup>
              )}
              {(agentsSearch.data?.length ?? 0) > 0 && (
                <SearchGroup label="Endpoints" icon={<Server className="h-3.5 w-3.5" />}>
                  {agentsSearch.data!.map((agent) => (
                    <SearchResult key={agent.id} onClick={() => goTo(`/endpoints/${agent.id}`)}>
                      <span className="min-w-0 flex-1 truncate font-mono text-xs">{agent.hostname}</span>
                      <span className="text-xs capitalize text-muted-foreground">{agent.status}</span>
                    </SearchResult>
                  ))}
                </SearchGroup>
              )}
              {(processesSearch.data?.length ?? 0) > 0 && (
                <SearchGroup label="Processes" icon={<Cpu className="h-3.5 w-3.5" />}>
                  {processesSearch.data!.map((process) => (
                    <SearchResult key={process.id} onClick={() => goTo(`/process-explorer?process=${process.id}`)}>
                      <span className="min-w-0 flex-1 truncate">
                        <span className="font-mono text-xs">{process.name}</span>
                        <span className="ml-2 text-xs text-muted-foreground">PID {process.pid} · {process.agent_hostname ?? 'unknown endpoint'}</span>
                      </span>
                    </SearchResult>
                  ))}
                </SearchGroup>
              )}
              {(servicesSearch.data?.length ?? 0) > 0 && (
                <SearchGroup label="Services" icon={<ServerCog className="h-3.5 w-3.5" />}>
                  {servicesSearch.data!.map((service) => (
                    <SearchResult key={service.id} onClick={() => goTo(serviceLink(service.agent_id, service.name))}>
                      <span className="min-w-0 flex-1 truncate">
                        <span className="font-mono text-xs">{service.name}</span>
                        <span className="ml-2 text-xs text-muted-foreground">{service.agent_hostname ?? 'unknown endpoint'}</span>
                      </span>
                    </SearchResult>
                  ))}
                </SearchGroup>
              )}
            </div>
          </>
        )}
      </div>

      <div className="ml-auto flex items-center gap-1.5">
        {organizations.length > 1 && (
          <select
            aria-label="Organization"
            value={selectedOrganizationId ?? ''}
            onChange={(event) => {
              setSelectedOrganizationId(event.target.value || null)
              queryClient.removeQueries({ predicate: (query) => query.queryKey[0] !== 'organizations' })
            }}
            className="h-9 max-w-44 rounded-md border border-input bg-background px-2 text-sm"
          >
            {organizations.map((organization) => (
              <option key={organization.id} value={organization.id}>
                {organization.name}
              </option>
            ))}
          </select>
        )}

        <div
          className={cn('hidden items-center gap-2 rounded-md border px-2.5 py-1.5 text-xs lg:flex', statusMeta.className)}
          title={`Backend: ${statusMeta.label}${healthQuery.data?.version ? ` · v${healthQuery.data.version}` : ''}`}
          role="status"
        >
          {backendStatus === 'unavailable' ? (
            <WifiOff className="h-3.5 w-3.5" />
          ) : backendStatus === 'starting' || backendStatus === 'checking' ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <Wifi className="h-3.5 w-3.5" />
          )}
          <span className={cn('h-1.5 w-1.5 rounded-full', statusMeta.dot)} aria-hidden="true" />
          <span>{statusMeta.label}</span>
        </div>

        {/* Notifications */}
        <div className="relative">
          <Button
            variant="ghost"
            size="icon"
            className="relative"
            aria-label={`Notifications${unreadNotificationCount ? `, ${unreadNotificationCount} unread` : ''}`}
            aria-expanded={showNotifications}
            onClick={() => setShowNotifications((value) => !value)}
          >
            <Bell className="h-5 w-5" />
            {unreadNotificationCount > 0 && (
              <span className="absolute right-1.5 top-1.5 flex h-4 min-w-4 items-center justify-center rounded-full bg-destructive px-1 text-[10px] font-semibold text-destructive-foreground">
                {unreadNotificationCount > 9 ? '9+' : unreadNotificationCount}
              </span>
            )}
          </Button>
          {showNotifications && (
            <>
              <button type="button" className="fixed inset-0 z-40 cursor-default" aria-hidden="true" tabIndex={-1} onClick={() => setShowNotifications(false)} />
              <div className="absolute right-0 top-12 z-50 w-[min(24rem,calc(100vw-2rem))] rounded-md border bg-popover shadow-lg">
                <div className="flex items-center justify-between border-b px-4 py-3">
                  <div>
                    <p className="text-sm font-semibold">Notifications</p>
                    <p className="text-xs text-muted-foreground">Unread account and SOC notifications</p>
                  </div>
                  <Button variant="ghost" size="sm" onClick={() => goTo('/notifications')}>
                    View all
                  </Button>
                </div>
                <div className="max-h-96 overflow-y-auto p-2">
                  {notificationsQuery.isLoading && <p className="px-3 py-6 text-center text-sm text-muted-foreground">Loading notifications…</p>}
                  {notificationsQuery.isError && (
                    <p className="px-3 py-6 text-center text-sm text-destructive">Could not load notifications: {getApiError(notificationsQuery.error)}</p>
                  )}
                  {!notificationsQuery.isLoading && !notificationsQuery.isError && notifications.length === 0 && (
                    <p className="px-3 py-6 text-center text-sm text-muted-foreground">No unread notifications.</p>
                  )}
                  {notifications.map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => void openNotification(item)}
                      className="flex w-full items-start gap-3 rounded-md px-3 py-2.5 text-left transition-colors hover:bg-accent"
                    >
                      <Bell
                        className={cn('mt-0.5 h-4 w-4 shrink-0', item.severity === 'critical' ? 'text-red-500' : item.severity === 'high' ? 'text-orange-500' : 'text-primary')}
                        aria-hidden="true"
                      />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-sm font-medium">{item.title}</span>
                        {item.body && <span className="mt-0.5 block line-clamp-2 text-xs text-muted-foreground">{item.body}</span>}
                        <span className="mt-0.5 block text-xs text-muted-foreground">{formatRelative(item.created_at)}</span>
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            </>
          )}
        </div>

        <Button
          variant="ghost"
          size="icon"
          onClick={() => setTheme(theme === 'dark' ? 'light' : theme === 'light' ? 'dark' : resolvedTheme === 'dark' ? 'light' : 'dark')}
          aria-label={`Switch to ${resolvedTheme === 'dark' ? 'light' : 'dark'} theme`}
          title={`Theme: ${theme}`}
        >
          {resolvedTheme === 'dark' ? <Sun className="h-5 w-5" /> : <Moon className="h-5 w-5" />}
        </Button>

        {/* User menu */}
        <div className="relative">
          <button
            type="button"
            onClick={() => setShowUserMenu((value) => !value)}
            className="flex h-9 items-center gap-2 rounded-full border bg-background pl-1 pr-2.5 transition-colors hover:bg-accent"
            aria-label="User menu"
            aria-expanded={showUserMenu}
          >
            <span className="flex h-7 w-7 items-center justify-center rounded-full bg-primary/10 text-primary">
              <User className="h-4 w-4" />
            </span>
            <span className="hidden max-w-28 truncate text-sm font-medium lg:block">{user?.username ?? 'Analyst'}</span>
          </button>

          {showUserMenu && (
            <>
              <button type="button" className="fixed inset-0 z-40 cursor-default" aria-hidden="true" tabIndex={-1} onClick={() => setShowUserMenu(false)} />
              <div className="absolute right-0 top-12 z-50 w-60 rounded-md border bg-popover p-1 shadow-lg">
                <div className="border-b px-3 py-2.5">
                  <p className="truncate text-sm font-medium">{user?.full_name || user?.username}</p>
                  <p className="truncate text-xs text-muted-foreground">{user?.email}</p>
                  <p className="mt-0.5 text-xs capitalize text-muted-foreground">{user?.role} account</p>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setShowUserMenu(false)
                    navigate('/settings')
                  }}
                  className="flex w-full items-center gap-2 rounded-md px-3 py-2 text-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
                >
                  <Settings className="h-4 w-4" /> Settings
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setShowUserMenu(false)
                    navigate('/ai-investigation')
                  }}
                  className="flex w-full items-center gap-2 rounded-md px-3 py-2 text-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
                >
                  <Bot className="h-4 w-4" /> AI Investigation
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setShowUserMenu(false)
                    void logout()
                  }}
                  className="flex w-full items-center gap-2 rounded-md px-3 py-2 text-sm text-destructive transition-colors hover:bg-accent"
                >
                  <span className="h-4 w-4" aria-hidden="true">⎋</span> Sign out
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    </header>
  )
}

function SearchGroup({ label, icon, children }: { label: string; icon: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="mb-1 last:mb-0">
      <p className="flex items-center gap-1.5 px-3 py-1.5 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
        {icon}
        {label}
      </p>
      <div>{children}</div>
    </div>
  )
}

function SearchResult({ children, onClick }: { children: React.ReactNode; onClick: () => void }) {
  return (
    <button
      type="button"
      role="option"
      aria-selected="false"
      onClick={onClick}
      className="flex w-full items-center gap-2 rounded-md px-3 py-2 text-left text-sm transition-colors hover:bg-accent"
    >
      {children}
    </button>
  )
}