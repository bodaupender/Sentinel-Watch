import { describe, expect, it } from 'vitest'
import { parseAlertListResponse, selectRecentAlerts } from './alerts'
import { MalformedResponseError } from './apiError'

const envelope = {
  data: [
    {
      id: 'a1',
      summary: 'Suspicious PowerShell',
      severity: 'high',
      status: 'new',
      created_at: '2026-11-28T12:00:00Z',
      agent_hostname: 'LAPTOP-1',
    },
    {
      id: 'a2',
      summary: 'Unquoted service path',
      severity: 'medium',
      status: 'investigating',
      created_at: '2026-11-28T11:00:00Z',
      agent_hostname: null,
    },
  ],
  total: 2,
  page: 1,
  page_size: 5,
  total_pages: 1,
}

describe('parseAlertListResponse', () => {
  it('accepts the real backend envelope', () => {
    const parsed = parseAlertListResponse(envelope)
    expect(parsed.total).toBe(2)
    expect(parsed.data[0]?.id).toBe('a1')
    expect(parsed.data[1]?.agent_hostname).toBeNull()
  })

  it('accepts a successful empty response', () => {
    const parsed = parseAlertListResponse({ data: [], total: 0, page: 1, page_size: 5, total_pages: 1 })
    expect(parsed.data).toEqual([])
    expect(parsed.total).toBe(0)
  })

  it('rejects a malformed response instead of showing an empty list', () => {
    expect(() => parseAlertListResponse({ total: 0 })).toThrow(MalformedResponseError)
    expect(() => parseAlertListResponse(null)).toThrow(MalformedResponseError)
  })

  it('skips rows that are not alert objects', () => {
    const parsed = parseAlertListResponse({ data: [null, { id: 1 }, envelope.data[0]], total: 1 })
    expect(parsed.data).toHaveLength(1)
    expect(parsed.data[0]?.id).toBe('a1')
  })
})

describe('selectRecentAlerts', () => {
  it('returns the newest alerts up to the limit', () => {
    const rows = selectRecentAlerts(envelope, 1)
    expect(rows).toHaveLength(1)
    expect(rows[0]?.id).toBe('a1')
  })

  it('returns an empty list for a successful empty response', () => {
    expect(selectRecentAlerts({ data: [], total: 0 }, 5)).toEqual([])
  })
})
