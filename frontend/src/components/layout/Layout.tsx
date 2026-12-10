
import { useEffect, useState } from 'react'
import { Outlet, useLocation } from 'react-router-dom'
import { Header } from './Header'
import { Sidebar } from './Sidebar'
import { LiveUpdatesBridge } from '@components/LiveUpdatesBridge'
import { RouteErrorBoundary } from '@components/RouteErrorBoundary'
import { Breadcrumbs } from '@components/PageHeader'

export function Layout() {
  const [collapsed, setCollapsed] = useState(() => {
    if (typeof window === 'undefined') return false
    return window.localStorage.getItem('sentinelwatch-sidebar-collapsed') === 'true'
  })

  const [mobileOpen, setMobileOpen] = useState(false)
  const location = useLocation()

  useEffect(() => {
    window.localStorage.setItem(
      'sentinelwatch-sidebar-collapsed',
      String(collapsed)
    )
  }, [collapsed])

  useEffect(() => {
    setMobileOpen(false)
  }, [location.pathname])

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-background">
      <LiveUpdatesBridge />

      <Header
        collapsed={collapsed}
        onToggleSidebar={() => setCollapsed((value) => !value)}
        onOpenMobileSidebar={() => setMobileOpen(true)}
      />

      <div className="flex min-h-0 flex-1">
        <Sidebar
          collapsed={collapsed}
          onToggle={() => setCollapsed((value) => !value)}
          mobileOpen={mobileOpen}
          onMobileClose={() => setMobileOpen(false)}
        />

        <main className="min-w-0 flex-1 overflow-y-auto scrollbar-thin">
          <div className="mx-auto w-full max-w-[1600px] p-4 md:p-6">
            <Breadcrumbs />
            <RouteErrorBoundary key={location.pathname}>
              <Outlet />
            </RouteErrorBoundary>
          </div>
        </main>
      </div>
    </div>
  )
}
