import axios from 'axios'

/**
 * The backend exposes two list shapes: plain arrays (alerts, rules,
 * enrollment tokens) and paginated envelopes (agents, telemetry, audit).
 * These helpers normalise both without inventing totals the API does not
 * provide.
 */
export interface PageResult<T> {
  data: T[]
  /** Null when the API returns a plain array and no count is available. */
  total: number | null
  page: number
  pageSize: number
  totalPages: number | null
  hasNextPage: boolean
  hasPreviousPage: boolean
}

export interface EnvelopeMeta {
  total?: number
  page?: number
  page_size?: number
  total_pages?: number
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

export function asArray<T>(payload: unknown): T[] {
  if (Array.isArray(payload)) return payload as T[]
  if (isRecord(payload) && Array.isArray(payload.data)) return payload.data as T[]
  return []
}

export function toPageResult<T>(payload: unknown, page: number, pageSize: number): PageResult<T> {
  if (Array.isArray(payload)) {
    const data = payload as T[]
    return {
      data,
      total: null,
      page,
      pageSize,
      totalPages: null,
      hasNextPage: data.length >= pageSize,
      hasPreviousPage: page > 1,
    }
  }

  if (isRecord(payload) && Array.isArray(payload.data)) {
    const data = payload.data as T[]
    const meta = payload as EnvelopeMeta
    const total = typeof meta.total === 'number' ? meta.total : null
    const totalPages =
      typeof meta.total_pages === 'number'
        ? meta.total_pages
        : total !== null
          ? Math.max(1, Math.ceil(total / pageSize))
          : null
    const resolvedPage = typeof meta.page === 'number' ? meta.page : page
    return {
      data,
      total,
      page: resolvedPage,
      pageSize: typeof meta.page_size === 'number' ? meta.page_size : pageSize,
      totalPages,
      hasNextPage: totalPages !== null ? resolvedPage < totalPages : data.length >= pageSize,
      hasPreviousPage: resolvedPage > 1,
    }
  }

  return {
    data: [],
    total: 0,
    page,
    pageSize,
    totalPages: 1,
    hasNextPage: false,
    hasPreviousPage: page > 1,
  }
}

export function getApiError(error: unknown): string {
  if (axios.isAxiosError(error)) {
    const status = error.response?.status
    const payload = error.response?.data
    if (isRecord(payload)) {
      const detail = payload.detail
      if (typeof detail === 'string' && detail.trim()) return detail
      if (Array.isArray(detail)) {
        const messages = detail
          .map((item) => (isRecord(item) && typeof item.msg === 'string' ? item.msg : null))
          .filter((item): item is string => Boolean(item))
        if (messages.length) return messages.join('; ')
      }
      if (typeof payload.error === 'string' && payload.error.trim()) return payload.error
      if (typeof payload.message === 'string' && payload.message.trim()) return payload.message
    }
    if (status === 401) return 'Your session has expired. Sign in again.'
    if (status === 403) return 'You do not have permission to perform this action.'
    if (status === 404) return 'The requested resource was not found.'
    if (status === 408 || error.code === 'ECONNABORTED') return 'The request timed out. Try again.'
    if (status === 429) return 'Too many requests. Wait a moment and try again.'
    if (status && status >= 500) return 'The SentinelWatch service is unavailable right now.'
    if (error.code === 'ERR_NETWORK') return 'Cannot reach the SentinelWatch API.'
    return error.message || 'The request failed.'
  }
  if (error instanceof Error) return error.message
  return 'An unexpected error occurred.'
}

export function formatDateTime(value: string | number | Date | null | undefined): string {
  if (!value) return '—'
  const date = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  return date.toLocaleString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

export function formatRelative(value: string | number | Date | null | undefined): string {
  if (!value) return 'never'
  const date = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(date.getTime())) return 'unknown'
  const seconds = Math.floor((Date.now() - date.getTime()) / 1000)
  if (seconds < 0) return formatDateTime(date)
  if (seconds < 60) return 'just now'
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes}m ago`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours}h ago`
  const days = Math.floor(hours / 24)
  if (days < 7) return `${days}d ago`
  return formatDateTime(date)
}

export function formatNumber(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) return '—'
  return new Intl.NumberFormat('en-US').format(value)
}

export const formatDate = formatDateTime

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return '—'
  if (bytes < 1024) return `${bytes} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let value = bytes / 1024
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024
    unit += 1
  }
  return `${value.toFixed(1)} ${units[unit]}`
}