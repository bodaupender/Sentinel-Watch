// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'

vi.mock('@lib/api', () => ({
  default: { get: vi.fn(), post: vi.fn(), patch: vi.fn(), delete: vi.fn() },
}))

import api from '@lib/api'
import { InvestigationsPage } from '@pages/InvestigationsPage'

const getMock = vi.mocked(api.get)

const stats = {
  total: 505,
  active: 502,
  new: 501,
  investigating: 1,
  unassigned: 501,
  critical_active: 3,
  resolved: 2,
  suppressed: 1,
  by_status: { new: 501, investigating: 1, resolved: 2, suppressed: 1 },
  mean_time_to_resolve_hours: 2,
  resolved_sample_size: 2,
  evidence_note: 'Each investigation workspace is backed by one alert record.',
}

function workspace(id: string, summary: string) {
  return {
    id,
    summary,
    description: null,
    severity: 'high',
    status: 'new',
    agent_id: 'agent-a',
    agent_hostname: 'finance-laptop',
    rule_name: 'Process Path Anomaly',
    assignee: null,
    finding_count: 1,
    created_at: '2026-12-26T02:00:00Z',
    updated_at: '2026-12-26T02:00:00Z',
    triaged_at: null,
    resolved_at: null,
  }
}

function pagePayload(page: number) {
  return {
    data: [workspace(`alert-${page}`, page === 1 ? 'First workspace alert' : 'Second page alert')],
    total: 505,
    page,
    page_size: 25,
    total_pages: 21,
    source: 'alert_lifecycle',
    evidence_note: 'Each item is one alert record with its evidence, notes and history.',
  }
}

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: 0 } } })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <InvestigationsPage />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  getMock.mockReset()
  getMock.mockImplementation(async (url: string) => {
    if (url === '/api/v1/investigations/stats') return { data: stats }
    if (url.startsWith('/api/v1/investigations?')) {
      const page = Number(new URLSearchParams(url.split('?')[1]).get('page') ?? '1')
      return { data: pagePayload(page) }
    }
    throw new Error(`Unexpected request ${url}`)
  })
})
afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe('InvestigationsPage', () => {
  it('uses server-side stats and paginated workspaces, not a 500-alert sample', async () => {
    renderPage()

    expect(await screen.findByText('First workspace alert')).toBeTruthy()
    expect(getMock).toHaveBeenCalledWith('/api/v1/investigations/stats')
    expect(getMock).toHaveBeenCalledWith(
      '/api/v1/investigations?page=1&limit=25&sort=created_at&order=desc&status=active',
    )
    expect(getMock.mock.calls.some(([url]) => String(url).includes('/alerts?limit=500'))).toBe(false)
    expect(screen.queryByText(/502/)).toBeTruthy()
    expect(screen.queryByText(/501/)).toBeTruthy()
    expect(screen.getByText(/Page 1 of 21/)).toBeTruthy()
    expect(screen.getAllByText(/Alert-backed/).length).toBeGreaterThan(0)
    expect(screen.getAllByText(/one alert record/i).length).toBeGreaterThan(0)
  })

  it('requests the next server page when Next is clicked', async () => {
    renderPage()
    expect(await screen.findByText('First workspace alert')).toBeTruthy()

    fireEvent.click(screen.getByRole('button', { name: 'Next' }))

    await waitFor(() => {
      expect(getMock).toHaveBeenCalledWith(
        '/api/v1/investigations?page=2&limit=25&sort=created_at&order=desc&status=active',
      )
    })
    expect(await screen.findByText('Second page alert')).toBeTruthy()
  })
})
