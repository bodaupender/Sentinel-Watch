// @vitest-environment jsdom
/**
 * WP-07 (SW-007): background-tab query state.
 *
 * TanStack Query v5 pauses fetching/retrying in an unfocused tab or offline browser:
 * `status: 'pending'`, `fetchStatus: 'paused'`, `error: null`, `data: undefined`, and
 * crucially `isLoading === false`. Before WP-07 the pages below fell through to their
 * success markup in that state and rendered "no rows" or zeroed cards.
 *
 * Each page here is exercised through the scenario matrix the work package requires:
 * foreground success/empty/500, background paused, recovery on focus, offline recovery,
 * 401/403 and repeated focus cycles.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider, focusManager, onlineManager } from '@tanstack/react-query'
import { AxiosError, AxiosHeaders } from 'axios'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import type { ReactElement } from 'react'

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

import api from '@lib/api'
import { ProcessesPage } from '@pages/ProcessesPage'
import { WindowsEventsPage } from '@pages/WindowsEventsPage'
import { ProcessExplorerPage } from '@pages/ProcessExplorerPage'
import { EndpointManagementPage } from '@pages/EndpointManagementPage'
import { DetectionRulesPage } from '@pages/DetectionRulesPage'
import { EnrollmentTokensPage } from '@pages/EnrollmentTokensPage'
import { ReportsPage } from '@pages/ReportsPage'
import { AIInvestigationPage } from '@pages/AIInvestigationPage'
import { DashboardPage } from '@pages/DashboardPage'
import { ServiceInvestigationPage } from '@pages/ServiceInvestigationPage'
import { AlertInvestigationPage } from '@pages/AlertInvestigationPage'

const getMock = vi.mocked(api.get)
const now = '2026-12-01T02:00:00Z'

function axiosError(status?: number) {
  const config = { headers: new AxiosHeaders() }
  if (status === undefined) return new AxiosError('network', 'ERR_NETWORK', config as never)
  return new AxiosError('failed', 'ERR_BAD_RESPONSE', config as never, undefined, {
    status,
    statusText: '',
    headers: {},
    config,
  } as never)
}

function renderPage(ui: ReactElement, options?: { retry?: number }) {
  const client = new QueryClient({
    defaultOptions: {
      queries: {
        retry: options?.retry ?? 0,
        retryDelay: 0,
        gcTime: 0,
        refetchOnWindowFocus: false,
      },
    },
  })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  )
}

function renderRoute(path: string, pattern: string, element: ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: 0, retryDelay: 0, gcTime: 0, refetchOnWindowFocus: false } },
  })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path={pattern} element={element} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

const processRow = {
  id: 'proc-1',
  agent_id: 'agent-1',
  pid: 4242,
  ppid: 1,
  name: 'sentinel-agent.exe',
  exe: 'C:\\svc\\sentinel-agent.exe',
  username: 'SYSTEM',
  cpu_percent: 1.5,
  memory_percent: 2.5,
  status: 'RUNNING',
  command_line: 'sentinel-agent.exe --run',
  collected_at: now,
  sequence: 1,
}

const processesPayload = {
  data: [processRow],
  total: 1,
  page: 1,
  page_size: 20,
  total_pages: 1,
  snapshot_at: now,
  reporting_agents: 1,
  stale_agents: 0,
  is_stale: false,
}

const emptyProcessesPayload = { ...processesPayload, data: [], total: 0, total_pages: 0 }

const eventRow = {
  id: 'evt-1',
  agent_id: 'agent-1',
  channel: 'Security',
  event_id: 4624,
  level: 'Information',
  source: 'Microsoft-Windows-Security-Auditing',
  computer: 'HOST-1',
  event_timestamp: now,
  message: 'An account was successfully logged on.',
  collected_at: now,
  sequence: 1,
}

const eventsPayload = {
  data: [eventRow],
  total: 1,
  page: 1,
  page_size: 20,
  total_pages: 1,
}

const agentRow = {
  id: 'agent-1',
  hostname: 'host-alpha',
  machine_guid: 'guid-1',
  os_version: 'Windows 11',
  agent_version: '1.4.0',
  ip_address: '10.0.0.5',
  status: 'online',
  last_seen: now,
  last_heartbeat: now,
  config_version: 1,
  tags: null,
  created_at: now,
  updated_at: now,
}

const agentsPayload = {
  data: [agentRow],
  total: 1,
  page: 1,
  page_size: 20,
  total_pages: 1,
}

const rulesPayload = {
  data: [
    {
      id: 'rule-1',
      name: 'suspicious_lsass',
      display_name: 'Suspicious LSASS access',
      rule_type: 'condition',
      severity: 'high',
      status: 'active',
      mitre_techniques: ['T1003'],
      mitre_tactics: ['credential-access'],
      condition: 'process_name == "procdump.exe"',
      created_at: now,
      updated_at: now,
    },
  ],
  total: 1,
  page: 1,
  page_size: 20,
  total_pages: 1,
}

const tokensPayload = {
  data: [
    {
      id: 'token-1',
      name: 'fleet-rollout',
      token_prefix: 'sw_enroll_ab',
      status: 'active',
      used_count: 0,
      max_uses: 5,
      expires_at: now,
      created_at: now,
      created_by: 'soc.admin',
    },
  ],
  total: 1,
  page: 1,
  page_size: 20,
  total_pages: 1,
}

const alertReportPayload = {
  total_alerts: 2,
  by_severity: { high: 2 },
  by_status: { new: 2 },
  timeline: [{ hour: now, count: 2 }],
}

const endpointReportPayload = {
  total_endpoints: 1,
  enrolled_endpoints: 1,
  by_status: { online: 1 },
  by_os: { 'Windows 11': 1 },
  by_version: { '1.4.0': 1 },
  alerts_per_endpoint: {},
}

function dashboardApi(url: string) {
  if (url.startsWith('/api/v1/alerts/stats/summary')) return { total: 2, unique_alerts: 2, total_occurrences: 2, unassigned_active: 2, by_severity: { high: 2 }, by_status: { new: 2 } }
  if (url.startsWith('/api/v1/investigations/stats')) return { total: 2, active: 2, new: 2, investigating: 0, unassigned: 2, critical_active: 0, resolved: 0, suppressed: 0, mean_time_to_resolve_hours: null, resolved_sample_size: 0 }
  if (url.startsWith('/api/v1/storage/policy')) return { hosted: true, scheduled: true, dry_run: false, days: { process_days: 3 }, audit_deletion: false }
  if (url.startsWith('/api/v1/storage/status')) return { state: 'normal', bytes_and_counters: { database: 1048576 }, budget_gb: 45, reserve_gb: 25 }
  if (url.startsWith('/api/v1/telemetry/processes')) return processesPayload
  if (url.startsWith('/api/v1/telemetry/services')) return { ...processesPayload, data: [], total: 0 }
  if (url.startsWith('/api/v1/reports/endpoints')) return endpointReportPayload
  if (url.startsWith('/api/v1/reports/alerts')) return alertReportPayload
  if (url.startsWith('/api/v1/rules/builtin')) return []
  if (url.startsWith('/api/v1/rules')) return { data: [], total: 0, page: 1, page_size: 1000, total_pages: 0 }
  if (url.startsWith('/api/v1/alerts')) return { data: [], total: 0, page: 1, page_size: 5, total_pages: 0 }
  return {}
}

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

/**
 * Every page that previously rendered its success markup with `data === undefined`.
 * `empty` is the page-specific "successful empty result" copy that must NOT appear
 * while the query is paused; `resource` names the data in the paused copy.
 */
const pausedPages = [
  { name: 'processes', Component: ProcessesPage, empty: 'No processes match these filters' },
  { name: 'windows events', Component: WindowsEventsPage, empty: 'No events found' },
  { name: 'process explorer', Component: ProcessExplorerPage, empty: 'No processes match the current filters.' },
  { name: 'endpoints', Component: EndpointManagementPage, empty: 'No agents found' },
  { name: 'detection rules', Component: DetectionRulesPage, empty: 'No rules found' },
  { name: 'enrollment tokens', Component: EnrollmentTokensPage, empty: 'No enrollment tokens' },
  { name: 'reports', Component: ReportsPage, empty: 'No alert data available' },
  { name: 'ai investigation', Component: AIInvestigationPage, empty: 'No alerts to investigate yet' },
]

describe.each(pausedPages)('$name paused in a background tab', ({ Component, empty }) => {
  it('shows a waiting state instead of a successful empty result', async () => {
    // Offline at mount is the same TanStack state as an unfocused tab: fetchStatus 'paused'.
    onlineManager.setOnline(false)
    getMock.mockResolvedValue({ data: {} })

    renderPage(<Component />)

    const pending = await screen.findAllByRole('status')
    expect(pending[0]?.textContent ?? '').toMatch(/waiting to retry/i)
    expect(screen.queryByText(empty)).toBeNull()
    expect(getMock).not.toHaveBeenCalled()
  })
})

describe('dashboard in a background tab', () => {
  it('never renders zeroed cards as a successful empty result', async () => {
    onlineManager.setOnline(false)

    renderPage(<DashboardPage />)

    const pending = await screen.findAllByRole('status')
    expect(pending.some((node) => /waiting to retry/i.test(node.textContent ?? ''))).toBe(true)
    // The old behaviour showed "No alerts yet" and 0s without a single request completing.
    expect(screen.queryByText('No alerts yet')).toBeNull()
    expect(screen.queryByText('No alert data available')).toBeNull()
    expect(screen.queryByText('No endpoint data available')).toBeNull()
  })

  it('recovers all cards when the tab returns to the foreground', async () => {
    onlineManager.setOnline(false)
    getMock.mockImplementation(async (url: string) => ({ data: dashboardApi(url) }))

    renderPage(<DashboardPage />)
    await screen.findAllByRole('status')

    await act(async () => {
      onlineManager.setOnline(true)
    })

    expect(await screen.findByText('Current endpoint posture and detection activity for the selected period.')).toBeTruthy()
    await waitFor(() => expect(screen.queryByText('Waiting to retry')).toBeNull())
    expect(screen.queryByText('No alerts in this period')).toBeTruthy()
  })
})

describe('foreground behaviour is preserved', () => {
  it('renders a successful populated list', async () => {
    getMock.mockResolvedValue({ data: processesPayload })

    renderPage(<ProcessesPage />)

    expect(await screen.findByText('sentinel-agent.exe')).toBeTruthy()
    expect(screen.queryByRole('status')).toBeNull()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('preserves a valid empty result', async () => {
    getMock.mockResolvedValue({ data: emptyProcessesPayload })

    renderPage(<ProcessesPage />)

    expect(await screen.findByText('No processes match these filters')).toBeTruthy()
    expect(screen.queryByRole('status')).toBeNull()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('preserves the real API failure message', async () => {
    getMock.mockRejectedValue(axiosError(500))

    renderPage(<ProcessesPage />)

    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('Request failed')
    expect(alert.textContent).toMatch(/processes/i)
    expect(screen.getByRole('button', { name: /retry/i })).toBeTruthy()
    expect(screen.queryByText('No processes match these filters')).toBeNull()
  })

  it('preserves 403 handling without a retry storm', async () => {
    getMock.mockRejectedValue(axiosError(403))

    renderPage(<ProcessesPage />, { retry: 1 })

    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('Access denied')
    expect(screen.queryByRole('button', { name: /retry/i })).toBeNull()
    const calls = getMock.mock.calls.length
    await new Promise((resolve) => setTimeout(resolve, 150))
    expect(getMock.mock.calls.length).toBe(calls)
  })

  it('preserves 401 handling', async () => {
    getMock.mockRejectedValue(axiosError(401))

    renderPage(<ProcessesPage />)

    expect((await screen.findByRole('alert')).textContent).toContain('Session expired')
  })
})

describe('recovery paths', () => {
  it('resumes a paused retry when the tab regains focus', async () => {
    getMock.mockRejectedValueOnce(axiosError(500)).mockResolvedValue({ data: processesPayload })
    focusManager.setFocused(false)

    renderPage(<ProcessesPage />, { retry: 1 })
    await screen.findByRole('status')

    await act(async () => {
      focusManager.setFocused(true)
    })

    expect(await screen.findByText('sentinel-agent.exe')).toBeTruthy()
    await waitFor(() => expect(screen.queryByRole('status')).toBeNull())
  })

  it('recovers offline explicitly through Retry now', async () => {
    onlineManager.setOnline(false)
    getMock.mockResolvedValue({ data: processesPayload })

    renderPage(<ProcessesPage />)
    await screen.findByRole('status')

    await act(async () => {
      onlineManager.setOnline(true)
    })
    fireEvent.click(screen.getByRole('button', { name: /retry now/i }))

    expect(await screen.findByText('sentinel-agent.exe')).toBeTruthy()
  })

  it('survives repeated focus/blur cycles without a request storm', async () => {
    onlineManager.setOnline(false)
    getMock.mockResolvedValue({ data: processesPayload })

    renderPage(<ProcessesPage />)
    await screen.findByRole('status')

    for (let cycle = 0; cycle < 5; cycle += 1) {
      await act(async () => {
        focusManager.setFocused(true)
      })
      await act(async () => {
        focusManager.setFocused(false)
      })
    }

    // Offline and unfocused: TanStack keeps the fetch paused and issues no requests.
    expect(screen.getByRole('status').textContent).toMatch(/waiting to retry/i)
    expect(getMock).not.toHaveBeenCalled()

    await act(async () => {
      onlineManager.setOnline(true)
    })

    // Coming back online issues one fetch, not one per focus cycle.
    expect(await screen.findByText('sentinel-agent.exe')).toBeTruthy()
    expect(getMock.mock.calls.length).toBeGreaterThanOrEqual(1)
    expect(getMock.mock.calls.length).toBeLessThanOrEqual(3)
  })
})

describe('detail routes distinguish paused from failure', () => {
  it('service investigation shows the paused state, not an error card', async () => {
    onlineManager.setOnline(false)

    renderRoute('/service/svc-1', '/service/:id', <ServiceInvestigationPage />)

    const pending = await screen.findAllByRole('status')
    expect(pending[0]?.textContent ?? '').toMatch(/waiting to retry/i)
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('alert investigation shows the paused state, not "not found"', async () => {
    onlineManager.setOnline(false)

    renderRoute('/alert/alert-1', '/alert/:id', <AlertInvestigationPage />)

    const pending = await screen.findAllByRole('status')
    expect(pending[0]?.textContent ?? '').toMatch(/waiting to retry/i)
    expect(screen.queryByText(/not found/i)).toBeNull()
  })

  it('service investigation still reports a genuine failure', async () => {
    getMock.mockRejectedValue(axiosError(500))

    renderRoute('/service/svc-1', '/service/:id', <ServiceInvestigationPage />)

    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('Request failed')
  })
})

describe('reports and rules keep their real states', () => {
  it('reports render the populated alert report in the foreground', async () => {
    getMock.mockImplementation(async (url: string) => ({ data: dashboardApi(url) }))

    renderPage(<ReportsPage />)

    expect(await screen.findByText('Total alerts')).toBeTruthy()
    expect(screen.queryByRole('status')).toBeNull()
  })

  it('detection rules render a populated table in the foreground', async () => {
    getMock.mockImplementation(async (url: string) => ({
      data: url.startsWith('/api/v1/rules/builtin') ? [] : rulesPayload,
    }))

    renderPage(<DetectionRulesPage />)

    fireEvent.mouseDown(screen.getByRole('tab', { name: /Custom rules/ }), { button: 0 })
    expect(await screen.findByText('suspicious_lsass')).toBeTruthy()
    expect(screen.queryByRole('status')).toBeNull()
  })

  it('enrollment tokens and windows events render real data', async () => {
    getMock.mockImplementation(async (url: string) => ({
      data: url.includes('enrollment-tokens') ? tokensPayload : eventsPayload,
    }))

    renderPage(<EnrollmentTokensPage />)
    expect(await screen.findByText('fleet-rollout')).toBeTruthy()
    cleanup()

    renderPage(<WindowsEventsPage />)
    expect(await screen.findByText('Security')).toBeTruthy()
  })

  it('endpoints and process explorer render real data', async () => {
    getMock.mockResolvedValue({ data: agentsPayload })
    renderPage(<EndpointManagementPage />)
    expect(await screen.findByText('host-alpha')).toBeTruthy()
    cleanup()

    getMock.mockResolvedValue({ data: processesPayload })
    renderPage(<ProcessExplorerPage />)
    expect(await screen.findByText('sentinel-agent.exe')).toBeTruthy()
  })

  it('AI investigation renders the alert list when data arrives', async () => {
    getMock.mockImplementation(async (url: string) => ({
      data: url.includes('/ai/status')
        ? { provider: 'ollama', model: 'qwen3.5:4b', available: true, loaded: true }
        : { data: [{ id: 'a1', severity: 'high', status: 'new', summary: 'LSASS access', created_at: now }], total: 1 },
    }))

    renderPage(<AIInvestigationPage />)

    expect(await screen.findByText('LSASS access')).toBeTruthy()
    expect(screen.queryByText('No alerts to investigate yet')).toBeNull()
  })
})
