// @vitest-environment jsdom
/**
 * Phase 8: shared error-state coverage.
 *
 * Every data-driven page renders ApiErrorState/ApiEmptyState/ApiLoadingState.
 * Testing the shared component once per failure class is how the per-page
 * matrix is backed by executable evidence instead of code inspection alone.
 */

import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { AxiosError, AxiosHeaders } from 'axios'

import { ApiEmptyState, ApiErrorBanner, ApiErrorState, ApiLoadingState } from './ApiState'
import { MalformedResponseError } from '@lib/apiError'

function axiosErrorWithStatus(status?: number, code?: string) {
  const config = { headers: new AxiosHeaders() }
  if (status === undefined) {
    return new AxiosError('network', code, config as never)
  }
  return new AxiosError(
    'request failed',
    code,
    config as never,
    undefined,
    { status, statusText: '', headers: {}, config } as never,
  )
}

afterEach(cleanup)

describe('ApiErrorState', () => {
  it.each([
    [axiosErrorWithStatus(401), 'Session expired'],
    [axiosErrorWithStatus(403), 'Access denied'],
    [axiosErrorWithStatus(404), 'Not found'],
    [axiosErrorWithStatus(500), 'Request failed'],
    [axiosErrorWithStatus(429), 'Too many requests'],
    [axiosErrorWithStatus(undefined), 'Backend unavailable'],
    [axiosErrorWithStatus(undefined, 'ECONNABORTED'), 'Request timed out'],
    [new MalformedResponseError(), 'Unexpected response'],
  ])('renders the correct state for %#', (error, expectedTitle) => {
    render(<ApiErrorState error={error} resource="alerts" />)

    const alert = screen.getByRole('alert')
    expect(alert.textContent).toContain(expectedTitle)
  })

  it('shows retry only for retryable failures and calls onRetry', () => {
    const onRetry = vi.fn()
    render(
      <ApiErrorState error={axiosErrorWithStatus(500)} resource="alerts" onRetry={onRetry} />,
    )

    fireEvent.click(screen.getByRole('button', { name: /retry/i }))
    expect(onRetry).toHaveBeenCalledTimes(1)
  })

  it('does not offer retry for authorization failures', () => {
    render(
      <ApiErrorState
        error={axiosErrorWithStatus(403)}
        resource="audit logs"
        onRetry={() => undefined}
      />,
    )

    expect(screen.queryByRole('button', { name: /retry/i })).toBeNull()
  })

  it('names the resource so empty data is not confused with a failure', () => {
    render(<ApiErrorState error={axiosErrorWithStatus(500)} resource="detection rules" />)
    expect(screen.getByRole('alert').textContent).toContain('detection rules')
  })
})

describe('ApiEmptyState and ApiLoadingState', () => {
  it('renders an explicit empty state', () => {
    render(<ApiEmptyState title="No alerts" description="Nothing matched this filter." />)
    expect(screen.getByText('No alerts')).toBeTruthy()
    expect(screen.getByText('Nothing matched this filter.')).toBeTruthy()
  })

  it('renders a loading label', () => {
    render(<ApiLoadingState label="Loading alerts…" />)
    expect(screen.getByText('Loading alerts…')).toBeTruthy()
  })
})

describe('ApiErrorBanner', () => {
  it('summarises partial dashboard failures and retries all queries', () => {
    const onRetry = vi.fn()
    render(
      <ApiErrorBanner
        failures={[
          { source: 'alerts', error: axiosErrorWithStatus(500) },
          { source: 'agents', error: axiosErrorWithStatus(403) },
        ]}
        onRetry={onRetry}
      />,
    )

    const banner = screen.getByText('Some dashboard data could not be loaded')
    expect(banner).toBeTruthy()
    expect(screen.getByText(/agents:/)).toBeTruthy()
    expect(screen.getByText(/You do not have permission/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: /retry all/i }))
    expect(onRetry).toHaveBeenCalledTimes(1)
  })

  it('renders nothing when there are no failures', () => {
    const { container } = render(<ApiErrorBanner failures={[]} />)
    expect(container.firstChild).toBeNull()
  })
})
