// @vitest-environment jsdom
/**
 * WP-09: the frontend must surface unexpected failures without leaking
 * credentials into the console.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  describeClientError,
  installGlobalErrorHandlers,
  redactSensitiveText,
  reportClientError,
} from './errorReporter'

let dispose: (() => void) | undefined

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
})

afterEach(() => {
  dispose?.()
  dispose = undefined
  vi.restoreAllMocks()
})

describe('redactSensitiveText', () => {
  it('removes a bearer token', () => {
    expect(redactSensitiveText('Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig')).toBe(
      'Authorization: Bearer [redacted]',
    )
  })

  it('removes token, key and password values', () => {
    expect(redactSensitiveText('GET /api/v1/events?access_token=abc123 failed')).toBe(
      'GET /api/v1/events?access_token=[redacted] failed',
    )
    expect(redactSensitiveText('api_key: sk-live-999')).toBe('api_key: [redacted]')
    expect(redactSensitiveText('password="hunter2"')).toBe('password=[redacted]')
  })

  it('leaves ordinary text untouched', () => {
    expect(redactSensitiveText('Failed to load alerts')).toBe('Failed to load alerts')
  })
})

describe('describeClientError', () => {
  it('normalises an Error and records the route', () => {
    const report = describeClientError(new TypeError('boom'), 'window.error', '/alerts')
    expect(report).toMatchObject({
      source: 'window.error',
      name: 'TypeError',
      message: 'boom',
      route: '/alerts',
    })
    expect(report.stack).toBeTypeOf('string')
  })

  it('normalises a thrown non-Error value', () => {
    expect(describeClientError('plain failure', 'window.unhandledrejection', '/agents')).toMatchObject(
      { name: 'Error', message: 'plain failure', route: '/agents' },
    )
  })

  it('redacts a credential that reached an error message', () => {
    const report = describeClientError(
      new Error('request rejected: Authorization: Bearer abc.def.ghi'),
      'window.error',
      '/settings',
    )
    expect(report.message).not.toContain('abc.def.ghi')
    expect(report.message).toContain('[redacted]')
  })
})

describe('reportClientError', () => {
  it('writes one structured, redacted line to the console', () => {
    reportClientError(new Error('token=super-secret'), 'test')
    const [, payload] = vi.mocked(console.error).mock.calls[0] ?? []
    expect(payload).toMatchObject({ source: 'test' })
    expect(JSON.stringify(payload)).not.toContain('super-secret')
  })
})

describe('installGlobalErrorHandlers', () => {
  it('reports an uncaught error', () => {
    dispose = installGlobalErrorHandlers()

    window.dispatchEvent(new ErrorEvent('error', { error: new Error('outside react'), message: 'x' }))
    expect(console.error).toHaveBeenCalledTimes(1)
  })

  it('stops listening once disposed', () => {
    const removeSpy = vi.spyOn(window, 'removeEventListener')
    const first = installGlobalErrorHandlers()
    first()

    expect(removeSpy).toHaveBeenCalledWith('error', expect.any(Function))
    expect(removeSpy).toHaveBeenCalledWith('unhandledrejection', expect.any(Function))

    // A disposed installer is reusable rather than returning the stale disposer.
    const second = installGlobalErrorHandlers()
    expect(second).not.toBe(first)
    dispose = second
  })

  it('reports an unhandled rejection', () => {
    dispose = installGlobalErrorHandlers()

    const event = new Event('unhandledrejection') as Event & { reason?: unknown }
    event.reason = new Error('rejected promise')
    window.dispatchEvent(event)

    const [, payload] = vi.mocked(console.error).mock.calls[0] ?? []
    expect(payload).toMatchObject({ source: 'window.unhandledrejection', message: 'rejected promise' })
  })

  it('installs the listeners once', () => {
    dispose = installGlobalErrorHandlers()
    const second = installGlobalErrorHandlers()
    expect(second).toBe(dispose)
  })
})
