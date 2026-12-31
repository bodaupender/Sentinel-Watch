// @vitest-environment jsdom
/**
 * WP-01 (SW-003): `/agents`, `/alerts` and `/audit` must never render an
 * undefined query result as a successful empty table, and must not crash when
 * TanStack Query reports `status: 'pending', fetchStatus: 'paused', error: null`.
 *
 * WP-01 also verifies the route boundary does not disturb authentication redirects
 * or the protected shell.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider, focusManager, onlineManager } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import type { ReactElement } from 'react'

// jsdom under this Node version exposes no window.localStorage; the auth store reads
// it during module initialisation, so install a minimal one before imports run.
vi.hoisted(() => {
  const memory = new Map<string, string>()
  const storage = {
    getItem: (key: string) => memory.get(key) ?? null,
    setItem: (key: string, value: string) => void memory.set(key, String(value)),
    removeItem: (key: string) => void memory.delete(key),
    clear: () => memory.clear(),
    key: () => null,
    get length() {
      return memory.size
    },
  }
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: storage })
  if (typeof window !== 'undefined') {
    Object.defineProperty(window, 'localStorage', { configurable: true, value: storage })
  }

  // Importing App pulls the theme store (matchMedia) and chart code (ResizeObserver).
  const mediaQuery = {
    matches: false,
    media: '',
    onchange: null,
    addListener: () => undefined,
    removeListener: () => undefined,
    addEventListener: () => undefined,
    removeEventListener: () => undefined,
    dispatchEvent: () => false,
  }
  Object.defineProperty(globalThis, 'matchMedia', { configurable: true, value: () => mediaQuery })
  if (typeof window !== 'undefined') {
    Object.defineProperty(window, 'matchMedia', { configurable: true, value: () => mediaQuery })
  }
  class ResizeObserverStub {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
  Object.defineProperty(globalThis, 'ResizeObserver', { configurable: true, value: ResizeObserverStub })
})

vi.mock('@lib/api', () => ({
  default: { get: vi.fn(), post: vi.fn(), patch: vi.fn(), delete: vi.fn() },
}))
vi.mock('@components/LiveUpdatesBridge', () => ({ LiveUpdatesBridge: () => null }))
vi.mock('@components/layout/Header', () => ({ Header: () => <header>Shell header</header> }))
vi.mock('@components/layout/Sidebar', () => ({ Sidebar: () => <nav>Shell nav</nav> }))
vi.mock('@pages/LoginPage', () => ({ LoginPage: () => <div>Login screen</div> }))

import api from '@lib/api'
import { useAuthStore } from '@hooks/useAuthStore'
import App from '@/App'
import { EndpointManagementPage } from '@pages/EndpointManagementPage'
import { AlertsPage } from '@pages/AlertsPage'
import { AuditPage } from '@pages/AuditPage'

const getMock = vi.mocked(api.get)

const now = '2026-11-30T02:00:00Z'

function agentsPayload(rows = 1) {
  return {
    data: Array.from({ length: rows }, (_, i) => ({
      id: `agent-${i}`,
      hostname: i === 0 ? 'host-alpha' : `host-${i}`,
      machine_guid: `guid-${i}`,
      os_version: 'Windows 11',
      agent_version: '1.4.0',
      ip_address: `10.0.0.${i + 5}`,
      status: 'online' as const,
      last_seen: now,
      last_heartbeat: now,
      config_version: 1,
      tags: null,
      created_at: now,
      updated_at: now,
    })),
    total: rows,
    page: 1,
    page_size: 50,
    total_pages: rows === 0 ? 0 : 1,
  }
}

function alertsPayload(rows = 1) {
  return {
    data: Array.from({ length: rows }, (_, i) => ({
      id: `alert-${i}`,
      agent_id: `agent-${i}`,
      agent_hostname: i === 0 ? 'host-alpha' : `host-${i}`,
      rule_id: 'rule-1',
      rule_name: i === 0 ? 'Suspicious LSASS access' : 'Rule',
      severity: 'high' as const,
      status: 'new' as const,
      mitre_techniques: ['T1003'],
      mitre_tactics: ['credential-access'],
      correlation_key: null,
      finding_count: 1,
      summary: 'summary',
      description: null,
      evidence_id: null,
      assignee: null,
      triage_notes: null,
      triaged_at: null,
      resolution: null,
      resolution_notes: null,
      resolved_at: null,
      resolved_by: null,
      created_at: now,
      updated_at: now,
    })),
    total: rows,
    page: 1,
    page_size: 50,
    total_pages: rows === 0 ? 0 : 1,
  }
}

function auditPayload(rows = 1) {
  return {
    data: Array.from({ length: rows }, (_, i) => ({
      id: `audit-${i}`,
      timestamp: now,
      actor_type: 'user' as const,
      actor_id: 'user-1',
      actor_name: i === 0 ? 'soc.analyst' : 'other',
      action: 'alert.triage',
      resource_type: 'alert',
      resource_id: 'alert-1',
      details: null,
      ip_address: '127.0.0.1',
      user_agent: 'test',
      request_id: 'req-1',
      result: 'success' as const,
      error_message: null,
    })),
    total: rows,
    page: 1,
    page_size: 50,
    total_pages: rows === 0 ? 0 : 1,
  }
}

function renderPage(ui: ReactElement, options?: { retry?: number; retryDelay?: number }) {
  const client = new QueryClient({
    defaultOptions: {
      queries: {
        retry: options?.retry ?? false,
        retryDelay: options?.retryDelay ?? 0,
        gcTime: 0,
      },
    },
  })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  )
}

const pages = [
  { name: 'endpoints', Component: EndpointManagementPage, payload: agentsPayload, empty: 'No endpoints enrolled', populated: 'host-alpha', resource: /agents/i },
  { name: 'alerts', Component: AlertsPage, payload: alertsPayload, empty: 'No alerts yet', populated: 'Suspicious LSASS access', resource: /alerts/i },
  { name: 'audit', Component: AuditPage, payload: auditPayload, empty: 'No audit entries match', populated: 'soc.analyst', resource: /audit log/i },
]

beforeEach(() => {
  getMock.mockReset()
})

afterEach(() => {
  cleanup()
  act(() => {
    focusManager.setFocused(undefined)
    onlineManager.setOnline(true)
  })
  vi.restoreAllMocks()
})

describe.each(pages)('/$name', ({ Component, payload, empty, populated, resource }) => {
  it('shows a genuine failure as an error state, never as empty data', async () => {
    getMock.mockRejectedValue(new Error('Network Error'))

    renderPage(<Component />)

    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toMatch(/unable to load|request failed/i)
    expect(alert.textContent).toMatch(resource)
    expect(screen.getByRole('button', { name: /retry/i })).toBeTruthy()
    expect(screen.queryByText(empty)).toBeNull()
  })

  it('does not crash or show empty data while the query is paused', async () => {
    getMock.mockRejectedValue(new Error('Network Error'))
    focusManager.setFocused(false)

    renderPage(<Component />, { retry: 1 })

    const pending = await screen.findByText(/waiting to retry/i)
    expect(pending.textContent).toMatch(/waiting to retry/i)
    expect(screen.queryByText(empty)).toBeNull()
  })

  it('resumes and renders data when the window becomes focused again', async () => {
    getMock.mockRejectedValueOnce(new Error('Network Error')).mockResolvedValue({ data: payload() })
    focusManager.setFocused(false)

    renderPage(<Component />, { retry: 1 })
    await screen.findByText(/waiting to retry/i)

    await act(async () => {
      focusManager.setFocused(true)
    })

    expect(await screen.findByText(populated)).toBeTruthy()
    await waitFor(() => expect(screen.queryByRole('status')).toBeNull())
  })

  it('renders valid empty data as an empty table', async () => {
    getMock.mockResolvedValue({ data: payload(0) })

    renderPage(<Component />)

    expect(await screen.findByText(empty)).toBeTruthy()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('renders valid populated data unchanged', async () => {
    getMock.mockResolvedValue({ data: payload() })

    renderPage(<Component />)

    expect(await screen.findByText(populated)).toBeTruthy()
    expect(screen.queryByRole('alert')).toBeNull()
    expect(screen.queryByRole('status')).toBeNull()
  })
})

describe('query paused while offline', () => {
  it('never fetches and shows the waiting state instead of an empty table', async () => {
    onlineManager.setOnline(false)

    renderPage(<EndpointManagementPage />)

    const pending = await screen.findByText(/waiting to retry/i)
    expect(pending.textContent).toMatch(/waiting to retry/i)
    expect(getMock).not.toHaveBeenCalled()
    expect(screen.queryByText('No endpoints enrolled')).toBeNull()
  })

  it('recovers with a manual retry once the browser is online', async () => {
    onlineManager.setOnline(false)
    getMock.mockResolvedValue({ data: agentsPayload() })

    renderPage(<EndpointManagementPage />)
    await screen.findByText(/waiting to retry/i)

    await act(async () => {
      onlineManager.setOnline(true)
    })
    fireEvent.click(screen.getByRole('button', { name: /retry now/i }))

    expect(await screen.findByText('host-alpha')).toBeTruthy()
  })
})

describe('authentication and shell are preserved', () => {
  it('still redirects unauthenticated visitors to the login route', async () => {
    useAuthStore.setState({ isAuthenticated: false, isLoading: false })

    const client = new QueryClient()
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/agents']}>
          <App />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    // Pages are route-level lazy chunks, so the login route resolves asynchronously.
    expect(await screen.findByText('Login screen', {}, { timeout: 5000 })).toBeTruthy()
    expect(screen.queryByRole('heading', { name: 'Agents' })).toBeNull()
  })

  it('renders protected routes inside the shell and keeps navigation available', async () => {
    useAuthStore.setState({
      isAuthenticated: true,
      isLoading: false,
      user: { id: 'user-1', username: 'soc.analyst', role: 'analyst', organization_id: 'org-1' } as never,
      accessToken: 'token',
    })
    getMock.mockResolvedValue({ data: auditPayload(0) })

    const client = new QueryClient()
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/audit']}>
          <App />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    expect(await screen.findByRole('heading', { name: 'Audit Log' })).toBeTruthy()
    expect(screen.getByText('Shell nav')).toBeTruthy()
    expect(screen.queryByRole('link', { name: /back to dashboard/i })).toBeNull()
  })
})

describe('endpoint unenrollment', () => {
  it('requires confirmation and calls the backend only after confirmation', async () => {
    const deleteMock = vi.mocked(api.delete)
    getMock.mockResolvedValue({ data: agentsPayload() })
    deleteMock.mockResolvedValue({ data: null })

    renderPage(<EndpointManagementPage />)

    fireEvent.click(await screen.findByRole('button', { name: 'Unenroll host-alpha' }))
    expect(await screen.findByRole('heading', { name: 'Unenroll this endpoint?' })).toBeTruthy()
    expect(screen.getByText(/existing alerts and telemetry are retained/i)).toBeTruthy()

    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(deleteMock).not.toHaveBeenCalled()
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull())

    fireEvent.click(screen.getByRole('button', { name: 'Unenroll host-alpha' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Unenroll endpoint' }))
    await waitFor(() => expect(deleteMock).toHaveBeenCalledWith('/api/v1/agents/agent-0'))
  })
})
