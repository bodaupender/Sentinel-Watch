// @vitest-environment jsdom
/**
 * WP-04 (SW-006): once the organizations endpoint answers, the header must reconcile
 * a stale or revoked selection, recover the page that had been 403'ing, and never
 * keep an organization the user is not a member of.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'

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
  for (const target of [globalThis, typeof window === 'undefined' ? undefined : window]) {
    if (!target) continue
    Object.defineProperty(target, 'localStorage', { configurable: true, value: storage })
    Object.defineProperty(target, 'matchMedia', { configurable: true, value: () => mediaQuery })
  }
})

vi.mock('@lib/api', () => ({
  default: { get: vi.fn(), post: vi.fn(), patch: vi.fn(), delete: vi.fn() },
}))

import api from '@lib/api'
import { Header } from '@components/layout/Header'
import { useAuthStore } from '@hooks/useAuthStore'

const getMock = vi.mocked(api.get)

function statusResponse(url: string) {
  if (url === '/health') return { data: { status: 'healthy', version: '0.1.0' } }
  if (url === '/api/v1/system/status') return { data: { status: 'healthy' } }
  return null
}

function AgentsProbe({ queryFn }: { queryFn: () => Promise<unknown> }) {
  useQuery({ queryKey: ['agents', 'probe'], queryFn, retry: false })
  return null
}

function renderHeader(queryFn: () => Promise<unknown>) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, retryDelay: 0, gcTime: 0 } },
  })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <Header collapsed={false} onToggleSidebar={vi.fn()} onOpenMobileSidebar={vi.fn()} />
        <AgentsProbe queryFn={queryFn} />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  localStorage.clear()
  getMock.mockReset()
  useAuthStore.setState({
    isAuthenticated: true,
    isLoading: false,
    user: { id: 'user-1', username: 'soc.analyst' } as never,
    accessToken: 'token',
    selectedOrganizationId: null,
  })
})

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe('Header organization reconciliation', () => {
  it('replaces a stale selection with an authorized one and refetches failed pages', async () => {
    const probe = vi.fn().mockResolvedValue({ ok: true })
    useAuthStore.setState({ selectedOrganizationId: 'org-from-other-tenant' })
    localStorage.setItem('sentinelwatch-organization', 'org-from-other-tenant')
    getMock.mockImplementation((async (url: string) => {
      const status = statusResponse(url)
      if (status) return status
      if (url === '/api/v1/organizations') {
        return {
          data: [
            { id: 'org-1', name: 'Acme SOC', role: 'analyst' },
            { id: 'org-2', name: 'Beta SOC', role: 'analyst' },
          ],
        }
      }
      throw new Error(`unexpected request: ${url}`)
    }) as never)

    renderHeader(probe)

    await waitFor(() =>
      expect(useAuthStore.getState().selectedOrganizationId).toBe('org-1'),
    )
    expect(localStorage.getItem('sentinelwatch-organization')).toBe('org-1')
    expect(screen.getByRole('combobox', { name: /organization/i })).toBeTruthy()

    // The stale header already produced a 403 for this query; it must be refetched.
    await waitFor(() => expect(probe.mock.calls.length).toBeGreaterThan(1))
  })

  it('keeps a valid selection and does not refetch unnecessarily', async () => {
    const probe = vi.fn().mockResolvedValue({ ok: true })
    useAuthStore.setState({ selectedOrganizationId: 'org-2' })
    getMock.mockImplementation((async (url: string) => {
      const status = statusResponse(url)
      if (status) return status
      if (url === '/api/v1/organizations') {
        return {
          data: [
            { id: 'org-1', name: 'Acme SOC', role: 'analyst' },
            { id: 'org-2', name: 'Beta SOC', role: 'analyst' },
          ],
        }
      }
      throw new Error(`unexpected request: ${url}`)
    }) as never)

    renderHeader(probe)

    await waitFor(() => expect(screen.getByRole('combobox', { name: /organization/i })).toBeTruthy())
    expect(useAuthStore.getState().selectedOrganizationId).toBe('org-2')
    await waitFor(() => expect(probe.mock.calls.length).toBe(1))
  })

  it('clears the selection when the user has no authorized organization', async () => {
    useAuthStore.setState({ selectedOrganizationId: 'org-from-other-tenant' })
    localStorage.setItem('sentinelwatch-organization', 'org-from-other-tenant')
    getMock.mockImplementation((async (url: string) => {
      const status = statusResponse(url)
      if (status) return status
      if (url === '/api/v1/organizations') return { data: [] }
      throw new Error(`unexpected request: ${url}`)
    }) as never)

    renderHeader(vi.fn().mockResolvedValue({ ok: true }))

    await waitFor(() => expect(useAuthStore.getState().selectedOrganizationId).toBeNull())
    expect(localStorage.getItem('sentinelwatch-organization')).toBeNull()
    expect(screen.queryByRole('combobox', { name: /organization/i })).toBeNull()
  })
})

describe('Header API status', () => {
  it('uses public health and authenticated status, never the blocked /ready path', async () => {
    getMock.mockImplementation((async (url: string) => {
      const status = statusResponse(url)
      if (status) return status
      if (url === '/api/v1/organizations') return { data: [] }
      throw new Error(`unexpected request: ${url}`)
    }) as never)

    renderHeader(vi.fn().mockResolvedValue({ ok: true }))

    await waitFor(() =>
      expect(screen.getByRole('status').textContent).toContain('API healthy'),
    )
    const urls = getMock.mock.calls.map(([url]) => url)
    expect(urls).toContain('/health')
    expect(urls).toContain('/api/v1/system/status')
    expect(urls).not.toContain('/ready')
  })

  it('shows API degraded when the authenticated database status is degraded', async () => {
    getMock.mockImplementation((async (url: string) => {
      if (url === '/health') return { data: { status: 'healthy', version: '0.1.0' } }
      if (url === '/api/v1/system/status') return { data: { status: 'degraded' } }
      if (url === '/api/v1/organizations') return { data: [] }
      throw new Error(`unexpected request: ${url}`)
    }) as never)

    renderHeader(vi.fn().mockResolvedValue({ ok: true }))

    await waitFor(() =>
      expect(screen.getByRole('status').textContent).toContain('API degraded'),
    )
  })
})
