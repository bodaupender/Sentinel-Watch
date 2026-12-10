// @vitest-environment jsdom
/**
 * WP-02 (SW-001): `/services` must call the same hooks on every render.
 *
 * The original defect: the agents filter query lived below the `isLoading` and
 * `error` early returns, so the loading render called six hooks and the success
 * render seven — "Rendered more hooks than during the previous render" and a blank app.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider, focusManager, onlineManager } from '@tanstack/react-query'
import { MemoryRouter, Route, Routes, useNavigate } from 'react-router-dom'
import type { ReactElement } from 'react'

vi.mock('@lib/api', () => ({
  default: { get: vi.fn(), post: vi.fn(), patch: vi.fn(), delete: vi.fn() },
}))

import api from '@lib/api'
import { ServicesPage } from '@pages/ServicesPage'
import { RouteErrorBoundary } from '@components/RouteErrorBoundary'

const getMock = vi.mocked(api.get)

function serviceRow(i = 0) {
  return {
    id: `service-${i}`,
    agent_id: 'agent-1',
    agent_hostname: 'p8-08-endpoint',
    collected_at: '2026-11-30T02:00:00Z',
    sequence: 1,
    name: i === 0 ? 'Spooler' : `svc-${i}`,
    display_name: 'Print Spooler',
    description: null,
    status: 'RUNNING',
    start_type: 'AUTO',
    pid: 1200 + i,
    binary_path: 'C:\\Windows\\System32\\spoolsv.exe',
    service_type: 'WIN32_OWN_PROCESS',
    dependencies: null,
    account: 'LocalSystem',
    exe_sha256: null,
  }
}

function servicesPayload(rows = 1) {
  return {
    data: Array.from({ length: rows }, (_, i) => serviceRow(i)),
    total: rows,
    page: 1,
    page_size: 50,
    total_pages: rows === 0 ? 0 : 1,
    snapshot_at: '2026-11-30T01:59:00Z',
    is_stale: false,
    stale_agents: 0,
  }
}

function installApi(options: {
  services: (url: string) => Promise<unknown>
}) {
  getMock.mockImplementation((async (url: string) => {
    if (String(url).startsWith('/api/v1/agents')) {
      return { data: { data: [{ id: 'agent-1', hostname: 'p8-08-endpoint', status: 'online' }] } }
    }
    return { data: await options.services(String(url)) }
  }) as never)
}

function deferred<T>() {
  let resolve!: (value: T) => void
  let reject!: (reason: unknown) => void
  const promise = new Promise<T>((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

function renderPage(
  ui: ReactElement,
  options?: { retry?: number; retryDelay?: number; initialEntries?: string[] },
) {
  const client = new QueryClient({
    defaultOptions: {
      // Keep cached data across route unmounts so the navigation test exercises remounting
      // rather than an empty cache.
      queries: { retry: options?.retry ?? false, retryDelay: options?.retryDelay ?? 0, gcTime: 60_000 },
    },
  })
  const result = render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={options?.initialEntries ?? ['/']}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  )
  return { ...result, client }
}

function hookWarnings(spy: { mock: { calls: unknown[][] } }) {
  return spy.mock.calls.filter((call) =>
    /change in the order of Hooks|Rendered more hooks|Rules of Hooks/i.test(String(call[0])),
  )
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

describe('ServicesPage hook order (SW-001)', () => {
  it('loads, then renders the populated state without changing the hook count', async () => {
    const pending = deferred<unknown>()
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    installApi({ services: () => pending.promise })

    renderPage(<ServicesPage />)
    // Initial render: six hooks, skeleton visible.
    expect(screen.getByRole('heading', { name: 'Windows Services' })).toBeTruthy()

    await act(async () => {
      pending.resolve(servicesPayload())
    })

    expect(await screen.findByText('Spooler')).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'Windows Services' })).toBeTruthy()
    expect(hookWarnings(consoleError)).toHaveLength(0)
  })

  it('renders a valid empty response with an explicit empty message', async () => {
    installApi({ services: async () => servicesPayload(0) })

    renderPage(<ServicesPage />)

    expect(await screen.findByText('No services match the current filters.')).toBeTruthy()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('renders an HTTP 500 response as an error state with a retry action', async () => {
    installApi({ services: async () => Promise.reject(new Error('Request failed with status code 500')) })

    renderPage(<ServicesPage />)

    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toMatch(/unable to load services/i)
    expect(screen.getByRole('button', { name: /retry/i })).toBeTruthy()
    expect(screen.queryByText('No services match the current filters.')).toBeNull()
  })

  it('recovers when Retry succeeds', async () => {
    // First services request fails, later ones succeed.
    let calls = 0
    installApi({
      services: async () => {
        calls += 1
        if (calls === 1) throw new Error('Request failed with status code 500')
        return servicesPayload()
      },
    })

    renderPage(<ServicesPage />)
    await screen.findByRole('alert')

    fireEvent.click(screen.getByRole('button', { name: /retry/i }))

    expect(await screen.findByText('Spooler')).toBeTruthy()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('does not crash or show empty data while the query is paused', async () => {
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    installApi({ services: async () => Promise.reject(new Error('Network Error')) })
    focusManager.setFocused(false)

    renderPage(<ServicesPage />, { retry: 1 })

    const pending = await screen.findByText(/waiting to retry/i)
    expect(pending.textContent).toMatch(/waiting to retry/i)
    expect(screen.queryByText('No services match the current filters.')).toBeNull()
    expect(hookWarnings(consoleError)).toHaveLength(0)
  })

  it('survives repeated rerenders with a stable hook order', async () => {
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    installApi({ services: async () => servicesPayload(2) })

    const { rerender, client } = renderPage(<ServicesPage />)
    await screen.findByText('Spooler')

    for (let i = 0; i < 3; i += 1) {
      rerender(
        <QueryClientProvider client={client}>
          <MemoryRouter>
            <ServicesPage />
          </MemoryRouter>
        </QueryClientProvider>,
      )
    }

    expect(screen.getByText('Spooler')).toBeTruthy()
    expect(screen.getByText('svc-1')).toBeTruthy()
    expect(hookWarnings(consoleError)).toHaveLength(0)
  })

  it('sends the search term and applies the filtered result', async () => {
    installApi({
      services: async (url) => (url.includes('name=spooler') ? servicesPayload(1) : servicesPayload(2)),
    })

    renderPage(<ServicesPage />)
    await screen.findByText('svc-1')

    fireEvent.change(screen.getByPlaceholderText('Search services...'), {
      target: { value: 'spooler' },
    })

    await waitFor(() => {
      const urls = getMock.mock.calls.map((call) => String(call[0]))
      expect(urls.some((url) => url.includes('name=spooler'))).toBe(true)
    })
    await waitFor(() => expect(screen.queryByText('svc-1')).toBeNull())
    expect(screen.getByText('Spooler')).toBeTruthy()
  })

  it('navigates away and back without a hook-order error', async () => {
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    installApi({ services: async () => servicesPayload() })

    function Harness() {
      const navigate = useNavigate()
      return (
        <div>
          <button onClick={() => navigate('/agents')}>go-agents</button>
          <button onClick={() => navigate('/services')}>go-services</button>
          <Routes>
            <Route path="/services" element={<ServicesPage />} />
            <Route path="/agents" element={<div>agents route</div>} />
          </Routes>
        </div>
      )
    }

    renderPage(<Harness />, { initialEntries: ['/services'] })
    await screen.findByText('Spooler')

    fireEvent.click(screen.getByText('go-agents'))
    expect(await screen.findByText('agents route')).toBeTruthy()

    fireEvent.click(screen.getByText('go-services'))
    expect(await screen.findByText('Spooler')).toBeTruthy()
    expect(hookWarnings(consoleError)).toHaveLength(0)
  })

  it('resumes the paused query and renders data when the window is focused again', async () => {
    let calls = 0
    installApi({
      services: async () => {
        calls += 1
        if (calls === 1) throw new Error('Network Error')
        return servicesPayload()
      },
    })
    focusManager.setFocused(false)

    renderPage(<ServicesPage />, { retry: 1 })
    await screen.findByText(/waiting to retry/i)

    await act(async () => {
      focusManager.setFocused(true)
    })

    expect(await screen.findByText('Spooler')).toBeTruthy()
    await waitFor(() => expect(screen.queryByRole('status')).toBeNull())
  })

  it('re-issues the query when sorting by a column header', async () => {
    installApi({ services: async () => servicesPayload(2) })

    renderPage(<ServicesPage />)
    await screen.findByText('svc-1')

    fireEvent.click(screen.getByText('Service Name'))

    await waitFor(() => {
      const urls = getMock.mock.calls.map((call) => String(call[0]))
      expect(urls.some((url) => url.includes('sort=name') && url.includes('order=asc'))).toBe(true)
    })
  })

  it('clears the search and filters from the Clear Filters action', async () => {
    installApi({ services: async () => servicesPayload() })

    renderPage(<ServicesPage />)
    await screen.findByText('Spooler')

    const search = screen.getByPlaceholderText('Search services...') as HTMLInputElement
    fireEvent.change(search, { target: { value: 'spooler' } })
    expect(search.value).toBe('spooler')

    // A new search key makes the page show its loading branch until the request settles.
    fireEvent.click(await screen.findByText('Clear Filters'))

    expect((screen.getByPlaceholderText('Search services...') as HTMLInputElement).value).toBe('')
  })

  it('keeps the route error boundary working around the page', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => undefined)
    installApi({ services: async () => servicesPayload() })

    const Boom = () => {
      throw new Error('boom inside services route')
    }

    render(
      <MemoryRouter initialEntries={['/services']}>
        <Routes>
          <Route
            path="/services"
            element={
              <RouteErrorBoundary>
                <Boom />
              </RouteErrorBoundary>
            }
          />
        </Routes>
      </MemoryRouter>,
    )

    const fallback = screen.getByRole('alert')
    expect(fallback.textContent).toContain('This page could not be displayed')
    expect(screen.getByRole('button', { name: /try again/i })).toBeTruthy()
  })
})
