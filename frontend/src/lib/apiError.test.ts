import { describe, expect, it } from 'vitest'
import { MalformedResponseError, describeApiError } from './apiError'

function axiosError(status?: number, code?: string) {
  return {
    isAxiosError: true,
    code,
    response: status === undefined ? undefined : { status },
    message: 'request failed',
  }
}

describe('describeApiError', () => {
  it('identifies an expired session', () => {
    const info = describeApiError(axiosError(401), 'alerts')
    expect(info.kind).toBe('unauthorized')
    expect(info.message).toMatch(/sign in again/i)
    expect(info.retryable).toBe(false)
  })

  it('identifies a permission failure', () => {
    const info = describeApiError(axiosError(403), 'audit log')
    expect(info.kind).toBe('forbidden')
    expect(info.message).toMatch(/permission/i)
  })

  it('identifies a missing resource', () => {
    expect(describeApiError(axiosError(404), 'alert').kind).toBe('not_found')
  })

  it('identifies an unavailable backend', () => {
    const info = describeApiError(axiosError(), 'alerts')
    expect(info.kind).toBe('backend_unavailable')
    expect(info.message).toBe('Unable to connect to SentinelWatch backend.')
    expect(info.retryable).toBe(true)
  })

  it('identifies a timeout', () => {
    expect(describeApiError(axiosError(undefined, 'ECONNABORTED'), 'alerts').kind).toBe('timeout')
  })

  it('identifies a server error without leaking internals', () => {
    const info = describeApiError(axiosError(500), 'alerts')
    expect(info.kind).toBe('server_error')
    expect(info.message).toBe('Unable to load alerts. Please try again.')
    expect(info.message).not.toMatch(/traceback|sql|exception/i)
  })

  it('identifies a rate limit', () => {
    expect(describeApiError(axiosError(429), 'alerts').kind).toBe('rate_limited')
  })

  it('identifies a malformed response', () => {
    expect(describeApiError(new MalformedResponseError(), 'alerts').kind).toBe('malformed_response')
  })

  it('falls back to a retryable request failure', () => {
    const info = describeApiError(new Error('socket hang up'), 'alerts')
    expect(info.kind).toBe('request_failed')
    expect(info.retryable).toBe(true)
  })
})
