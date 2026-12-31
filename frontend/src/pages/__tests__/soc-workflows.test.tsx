// @vitest-environment jsdom
/**
 * WP-03: core SOC workflows.
 *
 * Each test starts from a real page and a deterministic API fixture, asserts on
 * accessible roles/text, and covers a journey an analyst actually performs.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import type { ReactElement } from 'react'

vi.hoisted(() => {
  // The auth store and theme store read browser APIs at import time.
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
  class ResizeObserverStub {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
  for (const target of [globalThis, typeof window === 'undefined' ? undefined : window]) {
    if (!target) continue
    Object.defineProperty(target, 'localStorage', { configurable: true, value: storage })
    Object.defineProperty(target, 'matchMedia', { configurable: true, value: () => mediaQuery })
    Object.defineProperty(target, 'ResizeObserver', { configurable: true, value: ResizeObserverStub })
  }
})

vi.mock('@lib/api', () => ({
  default: { get: vi.fn(), post: vi.fn(), patch: vi.fn(), delete: vi.fn() },
}))
vi.mock('@components/LiveUpdatesBridge', () => ({ LiveUpdatesBridge: () => null }))
vi.mock('@components/layout/Header', () => ({ Header: () => <header>Shell header</header> }))
vi.mock('@components/layout/Sidebar', () => ({ Sidebar: () => <nav>Shell nav</nav> }))

import api from '@lib/api'
import { useAuthStore } from '@hooks/useAuthStore'
import App from '@/App'
import { AlertInvestigationPage } from '@pages/AlertInvestigationPage'
import { DetectionRulesPage } from '@pages/DetectionRulesPage'
import { ProcessesPage } from '@pages/ProcessesPage'

const getMock = vi.mocked(api.get)
const now = '2026-11-30T02:00:00Z'

const alertSummary = {
  id: 'alert-a1',
  summary: 'Suspicious encoded PowerShell on host-alpha',
  severity: 'high',
  status: 'new',
  created_at: now,
  agent_hostname: 'host-alpha',
}

function dashboardFixtures() {
  return {
    '/api/v1/alerts/stats/summary': {
      total: 3,
      unique_alerts: 3,
      total_occurrences: 5,
      unassigned_active: 2,
      by_severity: { critical: 1, high: 2 },
      by_status: { new: 3 },
    },
    '/api/v1/investigations/stats': {
      total: 3,
      active: 3,
      new: 3,
      investigating: 0,
      unassigned: 2,
      critical_active: 1,
      resolved: 0,
      suppressed: 0,
      total_occurrences: 5,
      mean_time_to_resolve_hours: null,
      resolved_sample_size: 0,
    },
    '/api/v1/storage/policy': {
      hosted: true,
      scheduled: true,
      dry_run: false,
      days: { process_days: 3 },
      audit_deletion: false,
      exceptions: ['investigating', 'pinned'],
    },
    '/api/v1/storage/status': {
      state: 'normal',
      bytes_and_counters: { database: 1048576 },
      budget_gb: 45,
      reserve_gb: 25,
    },
    '/api/v1/telemetry/processes': { data: [], total: 0, snapshot_at: now, is_stale: false },
    '/api/v1/telemetry/services': { data: [], total: 0, snapshot_at: now, is_stale: false },
    '/api/v1/reports/endpoints': {
      total_endpoints: 1,
      by_status: { online: 1 },
      by_os: { 'Windows 11': 1 },
      by_version: { '1.4.0': 1 },
      alerts_per_endpoint: {},
    },
    '/api/v1/reports/alerts': { timeline: [{ hour: now, count: 2 }] },
    '/api/v1/rules/builtin': [{ enabled: true }],
    '/api/v1/rules': { data: [], total: 0, page: 1, page_size: 1000, total_pages: 0 },
    '/api/v1/alerts': { data: [alertSummary], total: 1 },
  } as Record<string, unknown>
}

function installDispatcher(fixtures: Record<string, unknown>) {
  getMock.mockImplementation((async (url: string) => {
    const key = String(url).split('?')[0] ?? ''
    if (key in fixtures) return { data: fixtures[key] }
    throw new Error(`unexpected request: ${url}`)
  }) as never)
}

function renderAt(ui: ReactElement, path = '/') {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, retryDelay: 0, gcTime: 60_000 } },
  })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  )
}

function authenticate() {
  useAuthStore.setState({
    isAuthenticated: true,
    isLoading: false,
    user: { id: 'user-1', username: 'soc.analyst', role: 'analyst', organization_id: 'org-1' } as never,
    accessToken: 'token',
  })
}

beforeEach(() => {
  getMock.mockReset()
  authenticate()
})

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe('dashboard to alerts journey', () => {
  it('advances the alert window on dashboard refresh', async () => {
    installDispatcher(dashboardFixtures())
    renderAt(<App />, '/')
    await screen.findByRole('heading', { name: 'Security Operations Dashboard' }, { timeout: 5000 })
    const endTimes = () => getMock.mock.calls
      .map(([url]) => String(url))
      .filter(url => url.startsWith('/api/v1/alerts/stats/summary?'))
      .map(url => new URL(url, 'https://example.invalid').searchParams.get('end_time'))
    await waitFor(() => expect(endTimes().length).toBeGreaterThan(0))
    const initial = endTimes()[0]
    fireEvent.click(screen.getByRole('button', { name: 'Refresh dashboard' }))
    await waitFor(() => expect(endTimes().some(end => end && initial && end > initial)).toBe(true))
  })

  it('distinguishes zero critical alerts and ongoing investigations from open alerts', async () => {
    const fixtures = dashboardFixtures()
    Reflect.deleteProperty((fixtures['/api/v1/alerts/stats/summary'] as { by_severity: object }).by_severity, 'critical')
    installDispatcher(fixtures)
    renderAt(<App />, '/')
    for (const label of ['Critical alerts', 'Investigations in progress']) {
      const title = await screen.findByText(label, {}, { timeout: 5000 })
      await waitFor(() => expect(title.parentElement?.parentElement?.querySelector('.text-2xl')?.textContent).toBe('0'))
    }
  })

  it('renders the dashboard summary and follows View all into the alerts list', async () => {
    installDispatcher(dashboardFixtures())

    renderAt(<App />, '/')

    // Dashboard and Alerts pages load as lazy route chunks.
    expect(await screen.findByRole('heading', { name: 'Security Operations Dashboard' }, { timeout: 5000 })).toBeTruthy()
    expect(screen.getByText('Endpoint inventory')).toBeTruthy()
    await waitFor(() => expect(document.body.textContent).toContain(alertSummary.summary))

    fireEvent.click(screen.getByRole('link', { name: /all alerts/i }))

    expect(await screen.findByRole('heading', { name: 'Alerts' }, { timeout: 5000 })).toBeTruthy()
    expect(screen.getByText('Triage detections, assign investigation work and record dispositions.')).toBeTruthy()
    // The destination route actually loads its own data (the list UI is covered in WP-01).
    expect(getMock.mock.calls.some((call) => String(call[0]).startsWith('/api/v1/alerts'))).toBe(true)
    expect(screen.getByText('Shell nav')).toBeTruthy()
  })
})

it('expires cached connectivity after two polling intervals', async () => {
  const { endpointExpired } = await import('@lib/queryState')
  expect(endpointExpired(1000, 60999)).toBe(false)
  expect(endpointExpired(1000, 61000)).toBe(true)
})

describe('alert investigation', () => {
  it('loads an alert detail with its history, notes and AI status', async () => {
    installDispatcher({
      '/api/v1/alerts/alert-a1': {
        id: 'alert-a1',
        agent_id: 'agent-1',
        agent_hostname: 'host-alpha',
        rule_id: 'rule-1',
        rule_name: 'Suspicious PowerShell',
        severity: 'high',
        status: 'new',
        mitre_techniques: ['T1059.001'],
        mitre_tactics: ['execution'],
        correlation_key: 'corr-1',
        finding_count: 1,
        summary: alertSummary.summary,
        description: 'Encoded command executed',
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
        evidence: null,
      },
      '/api/v1/alerts/alert-a1/history': {
        history: [
          {
            id: 'h1',
            alert_id: 'alert-a1',
            action: 'created',
            old_status: null,
            new_status: 'new',
            notes: null,
            user_id: 'system',
            user_name: 'detection-engine',
            created_at: now,
          },
        ],
      },
      '/api/v1/alerts/alert-a1/notes': { notes: [] },
      '/api/v1/ai/status': {
        provider: 'ollama',
        model: 'llama3',
        available: false,
        loaded: false,
        message: 'Ollama is not running',
      },
    })

    renderAt(
      <Routes>
        <Route path="/alert/:id" element={<AlertInvestigationPage />} />
      </Routes>,
      '/alert/alert-a1',
    )

    expect((await screen.findAllByText(alertSummary.summary)).length).toBeGreaterThan(0)
    expect(screen.getAllByText('Suspicious PowerShell').length).toBeGreaterThan(0)
    expect(screen.getAllByText('T1059.001').length).toBeGreaterThan(0)
  })

  it('warns the analyst when the backend reports an evidence integrity failure', async () => {
    const alert = {
      id: 'alert-a1',
      agent_id: 'agent-1',
      agent_hostname: 'host-alpha',
      rule_id: 'rule-1',
      rule_name: 'Suspicious PowerShell',
      severity: 'high',
      status: 'new',
      mitre_techniques: ['T1059.001'],
      mitre_tactics: ['execution'],
      correlation_key: 'corr-1',
      finding_count: 1,
      summary: alertSummary.summary,
      description: 'Encoded command executed',
      evidence_id: 'ev-1',
      assignee: null,
      triage_notes: null,
      triaged_at: null,
      resolution: null,
      resolution_notes: null,
      resolved_at: null,
      resolved_by: null,
      created_at: now,
      updated_at: now,
    }
    installDispatcher({
      '/api/v1/alerts/alert-a1': alert,
      '/api/v1/alerts/alert-a1/evidence': {
        id: 'ev-1',
        alert_id: 'alert-a1',
        telemetry_type: 'process',
        raw_records: [{ pid: 4242, name: 'sample.exe' }],
        process_tree: [],
        network_connections: [],
        file_hashes: {},
        threat_intel: {},
        collected_at: now,
        size_bytes: 32,
        sha256: 'a'.repeat(64),
        integrity_verified: false,
        integrity_status: 'mismatch',
      },
      '/api/v1/alerts/alert-a1/history': { history: [] },
      '/api/v1/alerts/alert-a1/notes': { notes: [] },
      '/api/v1/ai/status': {
        provider: 'ollama',
        model: 'llama3',
        available: false,
        loaded: false,
        message: 'Ollama is not running',
      },
    })

    renderAt(
      <Routes>
        <Route path="/alert/:id" element={<AlertInvestigationPage />} />
      </Routes>,
      '/alert/alert-a1',
    )

    expect((await screen.findAllByText(alertSummary.summary)).length).toBeGreaterThan(0)
    fireEvent.mouseDown(screen.getByRole('tab', { name: /^evidence$/i }), { button: 0 })
    expect(await screen.findByText('Evidence integrity check failed')).toBeTruthy()
    expect(screen.getByRole('alert').textContent).toMatch(/potentially altered/i)
  })
})

describe('detection rules', () => {
  it('lists custom rules returned by the API', async () => {
    installDispatcher({
      '/api/v1/rules': {
        data: [
          {
            id: 'rule-1',
            name: 'Suspicious PowerShell',
            display_name: 'Suspicious PowerShell',
            description: 'Encoded commands',
            rule_type: 'condition',
            severity: 'high',
            status: 'active',
            condition: 'process_name == "powershell.exe"',
            mitre_techniques: ['T1059.001'],
            created_by: 'analyst',
            owner: null,
            created_at: now,
            updated_at: now,
          },
        ],
        total: 1,
        page: 1,
        page_size: 50,
        total_pages: 1,
      },
      '/api/v1/rules/builtin': [],
    })

    renderAt(<DetectionRulesPage />)

    fireEvent.mouseDown(screen.getByRole('tab', { name: /Custom rules/ }), { button: 0 })
    expect((await screen.findAllByText('Suspicious PowerShell')).length).toBeGreaterThan(0)
    expect(screen.queryByRole('alert')).toBeNull()
  })
})

describe('process inventory', () => {
  it('lists collected processes and the endpoint filter source', async () => {
    installDispatcher({
      '/api/v1/telemetry/processes': {
        data: [
          {
            id: 'proc-1',
            agent_id: 'agent-1',
            agent_hostname: 'host-alpha',
            collected_at: now,
            name: 'powershell.exe',
            pid: 4242,
            ppid: 1000,
            username: 'CORP\\analyst',
            command_line: 'powershell -enc AAAA',
            executable_path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
            create_time: now,
            cpu_percent: 1.2,
            memory_percent: 0.4,
            memory_rss_mb: 80,
            connections: [],
            exe_sha256: null,
            integrity_level: 'Medium',
          },
        ],
        total: 1,
        page: 1,
        page_size: 50,
        total_pages: 1,
        snapshot_at: now,
        is_stale: false,
      },
      '/api/v1/agents': { data: [{ id: 'agent-1', hostname: 'host-alpha', status: 'online' }] },
    })

    renderAt(<ProcessesPage />)

    expect(await screen.findByText('powershell.exe')).toBeTruthy()
    expect(screen.queryByRole('alert')).toBeNull()
  })
})
