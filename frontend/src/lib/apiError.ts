/**
 * Classify API failures so every page can explain *why* data is missing.
 *
 * A SOC analyst must distinguish "no alerts exist" from "the backend is down",
 * "your session expired" and "you lack permission". Pages previously showed
 * zero or empty tables for all of them.
 */

import axios from 'axios'

export type ApiErrorKind =
  | 'unauthorized'
  | 'forbidden'
  | 'not_found'
  | 'backend_unavailable'
  | 'timeout'
  | 'server_error'
  | 'rate_limited'
  | 'malformed_response'
  | 'request_failed'

export interface ApiErrorInfo {
  kind: ApiErrorKind
  title: string
  message: string
  retryable: boolean
}

const DEFAULT_MESSAGES: Record<ApiErrorKind, { title: string; message: string; retryable: boolean }> = {
  unauthorized: {
    title: 'Session expired',
    message: 'Your session has expired. Please sign in again.',
    retryable: false,
  },
  forbidden: {
    title: 'Access denied',
    message: 'You do not have permission to access this resource.',
    retryable: false,
  },
  not_found: {
    title: 'Not found',
    message: 'The requested resource does not exist or has been removed.',
    retryable: false,
  },
  backend_unavailable: {
    title: 'Backend unavailable',
    message: 'Unable to connect to SentinelWatch backend.',
    retryable: true,
  },
  timeout: {
    title: 'Request timed out',
    message: 'The SentinelWatch backend did not respond in time.',
    retryable: true,
  },
  server_error: {
    title: 'Request failed',
    message: 'SentinelWatch backend returned an error. Please try again.',
    retryable: true,
  },
  rate_limited: {
    title: 'Too many requests',
    message: 'SentinelWatch is rate limiting requests. Please wait and try again.',
    retryable: true,
  },
  malformed_response: {
    title: 'Unexpected response',
    message: 'SentinelWatch returned a response this page could not understand.',
    retryable: true,
  },
  request_failed: {
    title: 'Request failed',
    message: 'The request could not be completed. Please try again.',
    retryable: true,
  },
}

export function describeApiError(error: unknown, resource = 'data'): ApiErrorInfo {
  let kind: ApiErrorKind = 'request_failed'

  if (axios.isAxiosError(error)) {
    if (error.code === 'ECONNABORTED' || error.code === 'ETIMEDOUT') {
      kind = 'timeout'
    } else if (!error.response) {
      kind = 'backend_unavailable'
    } else {
      const status = error.response.status
      if (status === 401) kind = 'unauthorized'
      else if (status === 403) kind = 'forbidden'
      else if (status === 404) kind = 'not_found'
      else if (status === 429) kind = 'rate_limited'
      else if (status >= 500) kind = 'server_error'
      else kind = 'request_failed'
    }
  } else if (error instanceof Error && error.name === 'MalformedResponseError') {
    kind = 'malformed_response'
  } else if (error instanceof Error && error.message) {
    kind = 'request_failed'
  }

  const defaults = DEFAULT_MESSAGES[kind]
  if (kind === 'request_failed' || kind === 'server_error') {
    return {
      ...defaults,
      kind,
      message: `Unable to load ${resource}. Please try again.`,
    }
  }
  return { ...defaults, kind }
}

export class MalformedResponseError extends Error {
  constructor(message = 'Unexpected response shape') {
    super(message)
    this.name = 'MalformedResponseError'
  }
}
