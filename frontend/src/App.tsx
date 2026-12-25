import type { ReactNode } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import { LoginPage } from '@pages/LoginPage'
import { DashboardPage } from '@pages/DashboardPage'
import { EndpointManagementPage } from '@pages/EndpointManagementPage'
import { EndpointDetailPage } from '@pages/EndpointDetailPage'
import { ProcessesPage } from '@pages/ProcessesPage'
import { ProcessExplorerPage } from '@pages/ProcessExplorerPage'
import { ServicesPage } from '@pages/ServicesPage'
import { ServiceInvestigationPage } from '@pages/ServiceInvestigationPage'
import { AlertsPage } from '@pages/AlertsPage'
import { AlertInvestigationPage } from '@pages/AlertInvestigationPage'
import { InvestigationsPage } from '@pages/InvestigationsPage'
import { WindowsEventsPage } from '@pages/WindowsEventsPage'
import { DetectionRulesPage } from '@pages/DetectionRulesPage'
import { ReportsPage } from '@pages/ReportsPage'
import { AuditPage } from '@pages/AuditPage'
import { SettingsPage } from '@pages/SettingsPage'
import { AIInvestigationPage } from '@pages/AIInvestigationPage'
import { EnrollmentTokensPage } from '@pages/EnrollmentTokensPage'
import { NotFoundPage } from '@pages/NotFoundPage'
import { NotificationsPage } from '@pages/NotificationsPage'
import { ForgotPasswordPage, InvitationAcceptPage, ResetPasswordPage, VerifyEmailPage } from '@pages/PasswordRecoveryPages'
import { useAuthStore } from '@hooks/useAuthStore'
import { Layout } from '@components/layout/Layout'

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
  )
}