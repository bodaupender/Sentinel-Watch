import { describe, expect, it } from 'vitest'
import {
  asArray,
  formatBytes,
  formatDateTime,
  formatNumber,
  formatRelative,
  getApiError,
  isRecord,
  toPageResult,
} from './api-contracts'

describe('asArray', () => {
  it('accepts plain arrays', () => {
    expect(asArray<number>([1, 2, 3])).toEqual([1, 2, 3])
  })

  it('accepts paginated envelopes', () => {
    expect(asArray<number>({ data: [4, 5], total: 2 })).toEqual([4, 5])
  })

  it('returns an empty array for unsupported shapes', () => {
    expect(asArray(null)).toEqual([])
    expect(asArray({ data: 'nope' })).toEqual([])
    expect(asArray(undefined)).toEqual([])
  })
})

describe('toPageResult', () => {
  it('does not invent a total for plain arrays', () => {
    const result = toPageResult([1, 2], 1, 50)
    expect(result.total).toBeNull()
    expect(result.totalPages).toBeNull()
    expect(result.hasNextPage).toBe(false)
  })

  it('uses envelope metadata when present', () => {
    const result = toPageResult({ data: [1, 2], total: 120, page: 2, page_size: 2, total_pages: 60 }, 1, 50)
    expect(result).toMatchObject({ total: 120, page: 2, pageSize: 2, totalPages: 60, hasNextPage: true, hasPreviousPage: true })
  })

  it('derives total pages when only total is provided', () => {
    const result = toPageResult({ data: [1], total: 11 }, 1, 10)
    expect(result.totalPages).toBe(2)
    expect(result.hasNextPage).toBe(true)
  })
})

describe('formatting helpers', () => {
  it('formats invalid dates safely', () => {
    expect(formatDateTime('not-a-date')).toBe('—')
    expect(formatDateTime(null)).toBe('—')
  })

  it('formats relative dates in the future as absolute timestamps', () => {
    const future = new Date(Date.now() + 60_000)
    expect(formatRelative(future)).not.toBe('just now')
  })

  it('formats numbers and bytes', () => {
    expect(formatNumber(12345)).toBe('12,345')
    expect(formatNumber(null)).toBe('—')
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(2048)).toBe('2.0 KB')
    expect(formatBytes(null)).toBe('—')
  })

  it('identifies records', () => {
    expect(isRecord({})).toBe(true)
    expect(isRecord([])).toBe(true)
    expect(isRecord(null)).toBe(false)
  })
})

describe('getApiError', () => {
  it('reads FastAPI string details', () => {
    const error = {
      isAxiosError: true,
      response: { status: 400, data: { detail: 'Invalid condition' } },
      message: 'Request failed',
    }
    expect(getApiError(error)).toBe('Invalid condition')
  })

  it('reads validation error arrays', () => {
    const error = {
      isAxiosError: true,
      response: { status: 422, data: { detail: [{ msg: 'field required' }, { msg: 'invalid email' }] } },
      message: 'Request failed',
    }
    expect(getApiError(error)).toBe('field required; invalid email')
  })

  it('maps network and authorization failures to safe messages', () => {
    expect(getApiError({ isAxiosError: true, code: 'ERR_NETWORK', message: 'Network Error' })).toBe('Cannot reach the SentinelWatch API.')
    expect(getApiError({ isAxiosError: true, response: { status: 403 }, message: 'Forbidden' })).toBe('You do not have permission to perform this action.')
  })

  it('handles non-axios errors', () => {
    expect(getApiError(new Error('boom'))).toBe('boom')
    expect(getApiError('unknown')).toBe('An unexpected error occurred.')
  })
})
