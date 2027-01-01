// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import api from '@lib/api'
import { serviceLink } from '@lib/serviceLink'
import App from '../../App'

vi.mock('@lib/api', () => ({ default: { get: vi.fn() } }))
vi.mock('@hooks/useAuthStore', () => ({
  useAuthStore: (select?: (state: object) => unknown) => {
    const state = { isAuthenticated: true, isLoading: false, selectedOrganizationId: 'org-1' }
    return select ? select(state) : state
  },
}))
vi.mock('@components/layout/Layout', async () => {
  const { Outlet } = await import('react-router-dom')
  const { Breadcrumbs } = await import('@components/PageHeader')
  return { Layout: () => <><Breadcrumbs /><Outlet /></> }
})

const get = vi.mocked(api.get)
const row = {
  id: 'scan-1', agent_id: 'agent-A', name: 'Svc_A&B', display_name: 'Example configuration',
  collected_at: '2027-01-01T14:53:00Z', sequence: 361365, status: 'running',
  start_type: 'auto', pid: 1212, account: 'LocalSystem',
}
const url = serviceLink(row.agent_id, row.name)
const payload = (data: object[], stale = false, pages = 1) => ({
  data: { data, is_stale: stale, total_pages: pages, total: data.length, page: 1 },
})
function open(path: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  render(<QueryClientProvider client={client}>
    <MemoryRouter initialEntries={[path]}><App /></MemoryRouter>
  </QueryClientProvider>)
  return client
}
afterEach(() => {
  cleanup()
  vi.useRealTimers()
  get.mockReset()
})

describe('Windows service details', () => {
  it('resolves /service and both inventory links without a row UUID', async () => {
    get.mockImplementation(async path => path.startsWith('/api/v1/agents') ? payload([]) : payload([row]))
    open('/service')
    expect((await screen.findByRole('link', { name: 'Inspect' })).getAttribute('href')).toBe(url)
    expect(screen.getByRole('link', { name: row.name }).getAttribute('href')).toBe(url)
    expect(url).not.toContain(row.id)
    fireEvent.click(screen.getByRole('link', { name: 'Inspect' }))
    expect(await screen.findByText('Service configuration')).toBeTruthy()
    const backLinks = screen.getAllByRole('link', { name: 'Services' })
    expect(backLinks).toHaveLength(2)
    for (const link of backLinks) expect(link.getAttribute('href')).toBe('/services')
    fireEvent.click(within(screen.getByRole('navigation', { name: 'Breadcrumb' })).getByRole('link', { name: 'Services' }))
    expect(await screen.findByRole('link', { name: 'Inspect' })).toBeTruthy()
  })
  it('follows the exact service through row replacement, ignoring other hosts and substring hits', async () => {
    get.mockResolvedValueOnce(payload([row])).mockResolvedValueOnce(payload([
      { ...row, agent_id: 'agent-B', sequence: 991 },
      { ...row, name: 'SvcXA&B', sequence: 992 },
      { ...row, id: 'scan-2', sequence: 361676, pid: 2222 },
    ]))
    open(url)
    expect(await screen.findByText('361365')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    expect(await screen.findByText('361676')).toBeTruthy()
    expect(screen.queryByText('361365')).toBeNull()
    expect(screen.getByText('2222')).toBeTruthy()
    for (const [path] of get.mock.calls) {
      const parsed = new URL(path, 'https://example.test')
      expect(parsed.pathname).toBe('/api/v1/telemetry/services')
      expect(parsed.searchParams.get('agent_id')).toBe(row.agent_id)
      expect(parsed.searchParams.get('name')).toBe(row.name)
    }
  })
  it('keeps service configuration open across two automatic refreshes', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
    get.mockResolvedValueOnce(payload([row]))
      .mockResolvedValueOnce(payload([{ ...row, id: 'scan-2', sequence: 361676 }]))
      .mockResolvedValueOnce(payload([{ ...row, id: 'scan-3', sequence: 361987 }]))
    open(url)
    expect(await screen.findByText('361365')).toBeTruthy()
    for (const next of ['361676', '361987']) {
      await act(async () => { await vi.advanceTimersByTimeAsync(30000) })
      expect(await screen.findByText(next)).toBeTruthy()
      expect(screen.getByText('Service configuration')).toBeTruthy()
    }
    expect(get).toHaveBeenCalledTimes(3)
  })
  it('keeps the selected tab open when a live event invalidates the current scan', async () => {
    get.mockResolvedValueOnce(payload([row]))
      .mockResolvedValueOnce(payload([{ ...row, id: 'scan-2', sequence: 361676 }]))
    const client = open(url)
    const rawTab = await screen.findByRole('tab', { name: 'Raw telemetry' })
    fireEvent.mouseDown(rawTab, { button: 0, ctrlKey: false })
    expect(await screen.findByText('Raw service telemetry')).toBeTruthy()
    expect(screen.getByText('361365')).toBeTruthy()
    await act(async () => { await client.invalidateQueries() })
    expect(await screen.findByText('361676')).toBeTruthy()
    expect(rawTab.getAttribute('aria-selected')).toBe('true')
    expect(screen.queryByText('Not found')).toBeNull()
  })
  it('distinguishes stale scans from a missing service and recovers on refresh', async () => {
    get.mockResolvedValueOnce(payload([], true)).mockResolvedValueOnce(payload([])).mockResolvedValueOnce(payload([row]))
    open(url)
    expect(await screen.findByText('Waiting for fresh service data')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    expect(await screen.findByText('Service absent from the latest scan')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    expect(await screen.findByText('Service configuration')).toBeTruthy()
  })
  it('upgrades an existing bookmark once and looks on the next result page', async () => {
    get.mockResolvedValueOnce({ data: row }).mockResolvedValueOnce(payload([{...row, name:'other'}], false, 2))
      .mockResolvedValueOnce(payload([{...row, id: 'scan-3', sequence: 5000}], false, 2))
    open('/service/scan-1')
    expect(await screen.findByText('5000')).toBeTruthy()
    expect(get.mock.calls.filter(([path]) => path.includes('/services/scan-1'))).toHaveLength(1)
  })
  it('gives expired bookmarks a path back to the list', async () => {
    get.mockRejectedValueOnce({ isAxiosError: true, response: { status: 404 } })
    open('/service/expired')
    expect(await screen.findByText('Service record unavailable')).toBeTruthy()
    expect(screen.getByRole('link', { name: 'Back to services' }).getAttribute('href')).toBe('/services')
  })
  it('labels cached data on timeout and hides it on loss of access', async () => {
    get.mockResolvedValueOnce(payload([row])).mockRejectedValueOnce({ isAxiosError: true, code: 'ECONNABORTED' })
      .mockRejectedValueOnce({ isAxiosError: true, response: { status: 403 } })
    open(url)
    expect(await screen.findByText('361365')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    expect(await screen.findByText(/Refresh unavailable/)).toBeTruthy()
    expect(screen.getByText('361365')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    await waitFor(() => expect(screen.queryByText('361365')).toBeNull())
    expect(screen.getByText('Access denied')).toBeTruthy()
  })
})
