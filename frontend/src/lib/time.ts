/**
 * Timestamp parsing and display.
 *
 * The API sends ISO-8601 UTC timestamps with an explicit offset. A timestamp
 * without one is treated as UTC (the documented storage convention) rather
 * than as browser-local time, which used to make fresh records look hours old
 * on hosts east of UTC. Invalid or missing values render as an em dash instead
 * of "Invalid Date" or a misleading relative value.
 */

const HAS_TIMEZONE = /(?:[zZ]|[+-]\d{2}:?\d{2})$/

export function parseTimestamp(value: string | Date | null | undefined): Date | null {
  if (value === null || value === undefined || value === '') return null
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value
  }
  const text = value.trim()
  if (!text) return null
  const normalised = HAS_TIMEZONE.test(text) ? text : `${text}Z`
  const parsed = new Date(normalised)
  return Number.isNaN(parsed.getTime()) ? null : parsed
}

export function formatDate(
  value: string | Date | null | undefined,
  options?: Intl.DateTimeFormatOptions,
): string {
  const parsed = parseTimestamp(value)
  if (!parsed) return '—'
  return parsed.toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    ...options,
  })
}

export function formatRelativeTime(value: string | Date | null | undefined, now: Date = new Date()): string {
  const parsed = parseTimestamp(value)
  if (!parsed) return '—'
  const seconds = Math.floor((now.getTime() - parsed.getTime()) / 1000)

  // Small clock skew must not produce "in 5 minutes" for a fresh record.
  if (seconds < 0) {
    if (seconds > -60) return 'just now'
    const futureMinutes = Math.floor(-seconds / 60)
    if (futureMinutes < 60) return `in ${futureMinutes}m`
    const futureHours = Math.floor(futureMinutes / 60)
    if (futureHours < 24) return `in ${futureHours}h`
    return formatDate(parsed)
  }
  if (seconds < 60) return 'just now'
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes}m ago`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours}h ago`
  const days = Math.floor(hours / 24)
  if (days < 7) return `${days}d ago`
  return formatDate(parsed)
}
