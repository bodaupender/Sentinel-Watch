/**
 * WP-09: minimal, dependency-free frontend error reporting.
 *
 * The dashboard ships no third-party telemetry SDK (and WP-09 forbids adding
 * one), so the only place an unexpected runtime failure can surface is the
 * browser console — which is what an on-site analyst or support engineer reads
 * first. WP-01's `RouteErrorBoundary` covers render errors *inside* the routed
 * outlet; nothing covered failures outside React (event handlers, timers,
 * rejected promises), which is what this module adds.
 *
 * Reports are structured but strictly redacted: values that look like bearer
 * tokens, API keys or passwords are replaced before anything is written.
 */

export interface ClientErrorReport {
  source: string
  name: string
  message: string
  stack?: string
  route: string
}

const SENSITIVE_KEY_PATTERN =
  '(?:access_token|refresh_token|id_token|token|api_key|apikey|password|passwd|secret|authorization)'

/**
 * Replaces credential-looking fragments with `[redacted]`.
 *
 * Deliberately conservative: it only needs to catch the shapes this application
 * can produce (a bearer header echoed into an error, a token in a URL, a
 * password in a validation message).
 */
export function redactSensitiveText(value: string): string {
  return value
    .replace(/\b(bearer)\s+[A-Za-z0-9._~+/=-]+/gi, '$1 [redacted]')
    .replace(
      new RegExp(
        `\\b(${SENSITIVE_KEY_PATTERN})(\\s*[=:]\\s*)("[^"]*"|'[^']*'|(?!(?:Bearer|\\[redacted\\])\\b)[^\\s&,;}]+)`,
        'gi',
      ),
      '$1$2[redacted]',
    )
}

function currentRoute(): string {
  if (typeof window === 'undefined') return 'unknown'
  return window.location?.pathname || 'unknown'
}

function safeString(value: unknown): string | undefined {
  if (typeof value === 'string') return value
  if (value === null || value === undefined) return undefined
  try {
    return String(value)
  } catch {
    return undefined
  }
}

/** Normalises anything thrown or rejected into a redacted, loggable report. */
export function describeClientError(
  error: unknown,
  source: string,
  route: string = currentRoute(),
): ClientErrorReport {
  const isErrorLike =
    typeof error === 'object' && error !== null && ('message' in error || 'name' in error)
  const name = isErrorLike ? safeString((error as Error).name) ?? 'Error' : 'Error'
  const rawMessage = isErrorLike ? safeString((error as Error).message) : safeString(error)
  const rawStack = isErrorLike ? safeString((error as Error).stack) : undefined

  return {
    source,
    name: redactSensitiveText(name),
    message: redactSensitiveText(rawMessage ?? 'Unknown error'),
    ...(rawStack ? { stack: redactSensitiveText(rawStack) } : {}),
    route: redactSensitiveText(route),
  }
}

/** Writes one structured console line. Never throws. */
export function reportClientError(error: unknown, source: string): ClientErrorReport {
  const report = describeClientError(error, source)
  if (typeof console !== 'undefined' && typeof console.error === 'function') {
    console.error('[SentinelWatch] client error', report)
  }
  return report
}

let installed: (() => void) | null = null

/**
 * Captures uncaught errors and unhandled rejections for the lifetime of the app.
 * Returns a disposer; calling it twice is safe.
 */
export function installGlobalErrorHandlers(): () => void {
  if (typeof window === 'undefined') return () => undefined
  if (installed) return installed

  const onError = (event: ErrorEvent) => {
    reportClientError(event.error ?? event.message, 'window.error')
  }
  const onRejection = (event: PromiseRejectionEvent) => {
    reportClientError(event.reason, 'window.unhandledrejection')
  }

  window.addEventListener('error', onError)
  window.addEventListener('unhandledrejection', onRejection)

  const dispose = () => {
    window.removeEventListener('error', onError)
    window.removeEventListener('unhandledrejection', onRejection)
    installed = null
  }
  installed = dispose
  return dispose
}
