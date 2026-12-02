import { Outlet, useLocation } from 'react-router-dom'
import { Header } from './Header'
import { Sidebar } from './Sidebar'
import { LiveUpdatesBridge } from '@components/LiveUpdatesBridge'
import { RouteErrorBoundary } from '@components/RouteErrorBoundary'

export function Layout() {
  const location = useLocation()

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-background">
      <LiveUpdatesBridge />
      <Header />
      <div className="flex min-h-0 flex-1">
        <Sidebar />
        <main className="min-w-0 flex-1 overflow-auto p-4 md:p-6">
          {/* Keyed by pathname: a crashed route resets as soon as the user navigates away. */}
          <RouteErrorBoundary key={location.pathname}>
            <Outlet />
          </RouteErrorBoundary>
        </main>
      </div>
    </div>
  )
}
