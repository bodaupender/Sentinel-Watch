import { lazy, Suspense } from 'react'
import type { ReactNode } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import { useAuthStore } from '@hooks/useAuthStore'
import { Layout } from '@components/layout/Layout'

// Route-level code splitting keeps the initial bundle small. Each page chunk
// loads when its route is first opened.
const LoginPage = lazy(() => import('@pages/LoginPage').then((m) => ({ default: m.LoginPage })))
const DashboardPage = lazy(() => import('@pages/DashboardPage').then((m) => ({ default: m.DashboardPage })))
const EndpointManagementPage = lazy(() => import('@pages/EndpointManagementPage').then((m) => ({ default: m.EndpointManagementPage })))
const EndpointDetailPage = lazy(() => import('@pages/EndpointDetailPage').then((m) => ({ default: m.EndpointDetailPage })))
const ProcessesPage = lazy(() => import('@pages/ProcessesPage').then((m) => ({ default: m.ProcessesPage })))
const ProcessExplorerPage = lazy(() => import('@pages/ProcessExplorerPage').then((m) => ({ default: m.ProcessExplorerPage })))
const ServicesPage = lazy(() => import('@pages/ServicesPage').then((m) => ({ default: m.ServicesPage })))
const ServiceInvestigationPage = lazy(() => import('@pages/ServiceInvestigationPage').then((m) => ({ default: m.ServiceInvestigationPage })))
const AlertsPage = lazy(() => import('@pages/AlertsPage').then((m) => ({ default: m.AlertsPage })))
const AlertInvestigationPage = lazy(() => import('@pages/AlertInvestigationPage').then((m) => ({ default: m.AlertInvestigationPage })))
const InvestigationsPage = lazy(() => import('@pages/InvestigationsPage').then((m) => ({ default: m.InvestigationsPage })))
const WindowsEventsPage = lazy(() => import('@pages/WindowsEventsPage').then((m) => ({ default: m.WindowsEventsPage })))
const DetectionRulesPage = lazy(() => import('@pages/DetectionRulesPage').then((m) => ({ default: m.DetectionRulesPage })))
const ReportsPage = lazy(() => import('@pages/ReportsPage').then((m) => ({ default: m.ReportsPage })))
const AuditPage = lazy(() => import('@pages/AuditPage').then((m) => ({ default: m.AuditPage })))
const SettingsPage = lazy(() => import('@pages/SettingsPage').then((m) => ({ default: m.SettingsPage })))
const AIInvestigationPage = lazy(() => import('@pages/AIInvestigationPage').then((m) => ({ default: m.AIInvestigationPage })))
const EnrollmentTokensPage = lazy(() => import('@pages/EnrollmentTokensPage').then((m) => ({ default: m.EnrollmentTokensPage })))
const NotFoundPage = lazy(() => import('@pages/NotFoundPage').then((m) => ({ default: m.NotFoundPage })))
const NotificationsPage = lazy(() => import('@pages/NotificationsPage').then((m) => ({ default: m.NotificationsPage })))
const ForgotPasswordPage = lazy(() => import('@pages/PasswordRecoveryPages').then((m) => ({ default: m.ForgotPasswordPage })))
const InvitationAcceptPage = lazy(() => import('@pages/PasswordRecoveryPages').then((m) => ({ default: m.InvitationAcceptPage })))
const ResetPasswordPage = lazy(() => import('@pages/PasswordRecoveryPages').then((m) => ({ default: m.ResetPasswordPage })))
const VerifyEmailPage = lazy(() => import('@pages/PasswordRecoveryPages').then((m) => ({ default: m.VerifyEmailPage })))

function FullScreenStatus({ label }: { label: string }) {
  return (
    <div className="flex h-screen flex-col items-center justify-center gap-3 bg-background text-muted-foreground" role="status">
      <div className="h-8 w-8 animate-spin rounded-full border-2 border-primary border-t-transparent" />
      <p className="text-sm">{label}</p>
    </div>
  )
}

function ProtectedRoute({ children }: { children: ReactNode }) {
  const { isAuthenticated, isLoading } = useAuthStore()
  if (isLoading) return <FullScreenStatus label="Restoring your session…" />
  if (!isAuthenticated) return <Navigate to="/login" replace />
  return <>{children}</>
}

function PublicRoute({ children }: { children: ReactNode }) {
  const { isAuthenticated, isLoading } = useAuthStore()
  if (isLoading) return <FullScreenStatus label="Loading SentinelWatch…" />
  if (isAuthenticated) return <Navigate to="/" replace />
  return <>{children}</>
}

export default function App() {
  return (
    <Suspense fallback={<FullScreenStatus label="Loading SentinelWatch…" />}>
    <Routes>
      <Route
        path="/login"
        element={
          <PublicRoute>
            <LoginPage />
          </PublicRoute>
        }
      />
      <Route path="/forgot-password" element={<ForgotPasswordPage />} />
      <Route path="/reset-password" element={<ResetPasswordPage />} />
      <Route path="/verify-email" element={<VerifyEmailPage />} />
      <Route path="/invitations/accept" element={<InvitationAcceptPage />} />
      <Route
        element={
          <ProtectedRoute>
            <Layout />
          </ProtectedRoute>
        }
      >
        <Route path="/" element={<DashboardPage />} />
        <Route path="/alerts" element={<AlertsPage />} />
        <Route path="/alerts/:id" element={<AlertInvestigationPage />} />
        <Route path="/alert/:id" element={<AlertInvestigationPage />} />
        <Route path="/investigations" element={<InvestigationsPage />} />
        <Route path="/endpoints" element={<EndpointManagementPage />} />
        <Route path="/endpoints/:id" element={<EndpointDetailPage />} />
        {/* Preserve the original endpoint route as an alias, not a duplicate page. */}
        <Route path="/agents" element={<Navigate to="/endpoints" replace />} />
        <Route path="/processes" element={<ProcessesPage />} />
        <Route path="/process-explorer" element={<ProcessExplorerPage />} />
        <Route path="/services" element={<ServicesPage />} />
        <Route path="/service" element={<Navigate to="/services" replace />} />
        <Route path="/services/inspect" element={<ServiceInvestigationPage />} />
        <Route path="/service/:id" element={<ServiceInvestigationPage />} />
        <Route path="/windows-events" element={<WindowsEventsPage />} />
        <Route path="/rules" element={<DetectionRulesPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route path="/audit" element={<AuditPage />} />
        <Route path="/enrollment-tokens" element={<EnrollmentTokensPage />} />
        <Route path="/ai-investigation" element={<AIInvestigationPage />} />
        <Route path="/notifications" element={<NotificationsPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/login" replace />} />
    </Routes>
    </Suspense>
  )
}