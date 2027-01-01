// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter, Route, Routes } from 'react-router-dom'

vi.mock('@lib/api', () => ({
  default: { get: vi.fn(), post: vi.fn(), patch: vi.fn(), delete: vi.fn() },
}))

import api from '@lib/api'
import { EndpointDetailPage } from '@pages/EndpointDetailPage'

const getMock = vi.mocked(api.get)

const agent = {
  id: 'endpoint-1',
  hostname: 'TEST-HOST',
  status: 'online',
  os_version: 'Windows 11',
  agent_version: '1.0.3',
  ip_address: '127.0.0.1',
  machine_guid: null,
  created_at: '2026-12-30T00:00:00Z',
  last_seen: '2026-12-30T00:00:00Z',
  last_heartbeat: '2026-12-30T00:00:00Z',
  config_version: 1,
  config_applied_at: null,
  assigned_config: null,
  tags: null,
  health_alerts: [],
  health_data: {},
}

function renderPage(healthData: Record<string, unknown>) {
  getMock.mockResolvedValue({
    data: { ...agent, health_data: healthData },
  } as never)
  const client = new QueryClient({
    defaultOptions: { queries: { retry: 0, retryDelay: 0, gcTime: 0 } },
  })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/endpoints/endpoint-1']}>
        <Routes>
          <Route path="/endpoints/:id" element={<EndpointDetailPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

beforeEach(() => getMock.mockReset())
afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe('EndpointDetailPage telemetry queue', () => {
  it('reports queue depth in records and shows queue size in bytes', async () => {
    renderPage({
      cpu_percent: 1,
      memory_percent: 2,
      disk_free_gb: 5,
      disk_total_gb: 10,
      queue_depth: 0,
      queue_bytes: 2048,
      batches_failed: 0,
      events_rejected: 0,
    })

    expect(await screen.findByText('0 records')).toBeTruthy()
    expect(screen.queryByText(/batches/)).toBeNull()
    expect(screen.getByText('2.0 KB')).toBeTruthy()
  })

  it('does not show a missing queue depth as zero', async () => {
    renderPage({
      cpu_percent: 1,
      memory_percent: 2,
      disk_free_gb: 5,
      disk_total_gb: 10,
      batches_failed: 0,
      events_rejected: 0,
    })

    expect(await screen.findByText('Not reported')).toBeTruthy()
    expect(screen.queryByText('0 records')).toBeNull()
  })
})
