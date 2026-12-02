import { describe, expect, it } from 'vitest'
import { formatDate, formatRelativeTime, parseTimestamp } from './time'

const NOW = new Date('2026-11-28T12:00:00Z')

describe('parseTimestamp', () => {
  it('parses an explicit UTC timestamp', () => {
    expect(parseTimestamp('2026-11-28T12:00:00Z')?.toISOString()).toBe('2026-11-28T12:00:00.000Z')
  })

  it('preserves an explicit numeric offset', () => {
    const parsed = parseTimestamp('2026-11-28T17:00:00+05:00')
    expect(parsed?.toISOString()).toBe('2026-11-28T12:00:00.000Z')
  })

  it('treats a timestamp without an offset as UTC, not local time', () => {
    expect(parseTimestamp('2026-11-28T12:00:00')?.toISOString()).toBe('2026-11-28T12:00:00.000Z')
  })

  it('returns null for missing and invalid values', () => {
    expect(parseTimestamp(undefined)).toBeNull()
    expect(parseTimestamp(null)).toBeNull()
    expect(parseTimestamp('')).toBeNull()
    expect(parseTimestamp('not-a-date')).toBeNull()
  })
})

describe('formatRelativeTime', () => {
  it('shows just now for a fresh record', () => {
    expect(formatRelativeTime('2026-11-28T11:59:55Z', NOW)).toBe('just now')
  })

  it('shows minutes for a recent record', () => {
    expect(formatRelativeTime('2026-11-28T11:55:00Z', NOW)).toBe('5m ago')
  })

  it('does not report a fresh record as hours old', () => {
    // A naive backend value used to be read as local time and drift by the
    // browser's UTC offset. The parser now labels it UTC.
    expect(formatRelativeTime('2026-11-28T12:00:00', NOW)).toBe('just now')
  })

  it('handles a day boundary', () => {
    expect(formatRelativeTime('2026-11-27T10:00:00Z', NOW)).toBe('1d ago')
  })

  it('handles small future clock skew without a confusing value', () => {
    expect(formatRelativeTime('2026-11-28T12:00:05Z', NOW)).toBe('just now')
    expect(formatRelativeTime('2026-11-28T12:10:00Z', NOW)).toBe('in 10m')
  })

  it('returns a dash for invalid timestamps', () => {
    expect(formatRelativeTime('broken', NOW)).toBe('—')
  })
})

describe('formatDate', () => {
  it('formats in the browser locale from UTC input', () => {
    const formatted = formatDate('2026-11-28T12:00:00Z', {
      year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
      hour12: false, timeZone: 'UTC',
    })
    expect(formatted).toContain('2026')
    expect(formatted).toContain('11')
    expect(formatted).toContain('28')
  })

  it('returns a dash instead of Invalid Date', () => {
    expect(formatDate('nope')).toBe('—')
  })
})
