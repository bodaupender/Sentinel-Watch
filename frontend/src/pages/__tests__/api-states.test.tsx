// @vitest-environment jsdom
/**
 * WP-03: page-level API state matrix.
 *
 * The shared map of status → copy is unit-tested in `ApiState.test.tsx`; this file
 * proves the pages actually reach those states, that a null/undefined payload never
 * renders as empty success, and that retries are bounded.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AxiosError, AxiosHeaders } from 'axios'
import { MemoryRouter } from 'react-router-dom'

vi.mock('@lib/api', () => ({
  default: { get: vi.fn(), post: vi.fn(), patch: vi.fn(), delete: vi.fn() },
}))

import api from '@lib/api'
import { EndpointManagementPage } from '@pages/EndpointManagementPage'
import { AlertsPage } from '@pages/AlertsPage'
import { AuditPage } from '@pages/AuditPage'

const getMock = vi.mocked(api.get)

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

function renderPage(ui: React.ReactElement, retry = 0) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry, retryDelay: 0, gcTime: 0 } },
  })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  )
}

const pages = [
  { name: 'endpoints', Component: EndpointManagementPage, resource: /agents/i, empty: 'No endpoints enrolled' },
  { name: 'alerts', Component: AlertsPage, resource: /alerts/i, empty: 'No alerts found' },
  { name: 'audit', Component: AuditPage, resource: /audit log/i, empty: 'No audit entries found' },
]

beforeEach(() => getMock.mockReset())
afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe.each(pages)('/$name error statuses', ({ Component, resource, empty }) => {
  it.each([
    [400, 'Request failed'],
    [404, 'Not found'],
    [500, 'Request failed'],
  ])('HTTP %i renders "%s" instead of empty data', async (status, title) => {
    getMock.mockRejectedValueOnce(axiosError(status))

    renderPage(<Component />)

    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain(title)
    if (status !== 404) {
      expect(alert.textContent).toMatch(resource)
      // Not-found is terminal: the shared state deliberately offers no Retry.
      expect(screen.getByRole('button', { name: /retry/i })).toBeTruthy()
    } else {
      expect(screen.queryByRole('button', { name: /retry/i })).toBeNull()
    }
    expect(screen.queryByText(empty)).toBeNull()
  })

  it('a network failure renders the backend-unavailable state', async () => {
    getMock.mockRejectedValueOnce(axiosError(undefined))

    renderPage(<Component />)

    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('Backend unavailable')
    expect(screen.queryByText(empty)).toBeNull()
  })

  it('a null payload is treated as unresolved, not as an empty result', async () => {
    getMock.mockResolvedValue({ data: null })

    renderPage(<Component />)

    const pending = await screen.findByText(/waiting to retry/i)
    expect(pending.textContent).toMatch(/waiting to retry/i)
    expect(screen.queryByText(empty)).toBeNull()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('an undefined payload never renders as an empty result', async () => {
    getMock.mockResolvedValue({ data: undefined })

    renderPage(<Component />)

    // TanStack rejects an undefined query result, so the page must show a failure,
    // never the "no rows" success message.
    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toMatch(/request failed|unexpected response/i)
    expect(screen.queryByText(empty)).toBeNull()
  })
})

describe('authorization responses', () => {
  it('a 401 on the alerts list shows the expired-session state without Retry', async () => {
    getMock.mockRejectedValueOnce(axiosError(401))

    renderPage(<AlertsPage />)

    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('Session expired')
    expect(screen.queryByRole('button', { name: /retry/i })).toBeNull()
  })

  it('a 403 on the audit log shows access denied without Retry', async () => {
    getMock.mockRejectedValueOnce(axiosError(403))

    renderPage(<AuditPage />)

    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('Access denied')
    expect(screen.queryByRole('button', { name: /retry/i })).toBeNull()
  })
})

describe('retry behaviour is bounded', () => {
  it('does not storm the API with an invalid organization (403)', async () => {
    getMock.mockRejectedValueOnce(axiosError(403)).mockRejectedValueOnce(axiosError(403))

    renderPage(<EndpointManagementPage />, 1)
    await screen.findByText('Access denied')

    const callsAfterFailure = getMock.mock.calls.length
    expect(callsAfterFailure).toBeLessThanOrEqual(2)

    await new Promise((resolve) => setTimeout(resolve, 250))
    expect(getMock.mock.calls.length).toBe(callsAfterFailure)
    expect(screen.queryByRole('button', { name: /retry/i })).toBeNull()
  })

  it('performs one initial attempt plus the configured retry and then stops', async () => {
    getMock.mockRejectedValueOnce(axiosError(500)).mockRejectedValueOnce(axiosError(500))

    renderPage(<EndpointManagementPage />, 1)
    await screen.findByRole('alert')

    const afterFailure = getMock.mock.calls.length
    expect(afterFailure).toBeLessThanOrEqual(2)

    // No background polling loop: the count must not grow while the error is displayed.
    await new Promise((resolve) => setTimeout(resolve, 250))
    expect(getMock.mock.calls.length).toBe(afterFailure)
    await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy())
  })
})
