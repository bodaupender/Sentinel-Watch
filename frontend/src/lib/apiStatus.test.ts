import { describe, expect, it } from 'vitest'
import {
  DEFAULT_STARTUP_GRACE_MS,
  deriveBackendStatus,
  resolveStartupGraceMs,
  type BackendStatusInput,
} from './apiStatus'

const base: BackendStatusInput = {
  healthIsLoading: false,
  healthIsError: false,
  healthData: { status: 'healthy' },
  startupGraceExpired: false,
  statusIsLoading: false,
  statusIsError: false,
  statusData: { status: 'healthy' },
}

describe('resolveStartupGraceMs', () => {
  it('uses a 120 second default and accepts positive overrides', () => {
    expect(DEFAULT_STARTUP_GRACE_MS).toBe(120_000)
    expect(resolveStartupGraceMs(undefined)).toBe(120_000)
    expect(resolveStartupGraceMs('45000')).toBe(45_000)
    expect(resolveStartupGraceMs(90_000)).toBe(90_000)
  })

  it('ignores invalid or non-positive overrides', () => {
    expect(resolveStartupGraceMs('0')).toBe(120_000)
    expect(resolveStartupGraceMs('-5')).toBe(120_000)
    expect(resolveStartupGraceMs('not-a-number')).toBe(120_000)
  })
})

describe('deriveBackendStatus', () => {
  it('reports checking while the first health request is pending', () => {
    expect(deriveBackendStatus({ ...base, healthIsLoading: true })).toBe('checking')
  })

  it('reports starting for a recent first startup failure, then unavailable', () => {
    expect(
      deriveBackendStatus({ ...base, healthIsError: true, healthData: undefined }),
    ).toBe('starting')
    expect(
      deriveBackendStatus({
        ...base,
        healthIsError: true,
        healthData: undefined,
        startupGraceExpired: true,
      }),
    ).toBe('unavailable')
  })

  it('reports unavailable, not starting, when the API fails after being healthy', () => {
    expect(deriveBackendStatus({ ...base, healthIsError: true })).toBe('unavailable')
    expect(
      deriveBackendStatus({
        ...base,
        healthIsError: true,
        startupGraceExpired: true,
      }),
    ).toBe('unavailable')
  })

  it('reports healthy only when public health and authenticated status are healthy', () => {
    expect(deriveBackendStatus(base)).toBe('healthy')
    expect(deriveBackendStatus({ ...base, statusIsLoading: true })).toBe('checking')
  })

  it('reports degraded when database status is degraded or cannot be checked', () => {
    expect(deriveBackendStatus({ ...base, statusData: { status: 'degraded' } })).toBe('degraded')
    expect(deriveBackendStatus({ ...base, statusIsError: true })).toBe('degraded')
    expect(deriveBackendStatus({ ...base, healthData: { status: 'not_ready' } })).toBe('degraded')
  })

  it('reports starting when the authenticated status still initializes', () => {
    expect(deriveBackendStatus({ ...base, statusData: { status: 'starting' } })).toBe('starting')
  })
})
