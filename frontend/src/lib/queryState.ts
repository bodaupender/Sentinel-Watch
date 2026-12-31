import { useEffect, useState } from 'react'
/**
 * WP-07 (SW-007): a background tab must never look like a successful empty result.
 *
 * TanStack Query v5 pauses fetching and retrying while the document is unfocused
 * or the browser is offline. In that state a query that has never resolved reports
 * `status: 'pending'`, `fetchStatus: 'paused'`, `error: null`, `data: undefined` —
 * and `isLoading` is **false**, because `isLoading` means "pending and fetching".
 *
 * Pages that branch on `isLoading`/`error` alone therefore fall through to their
 * success markup with no data, which renders as "no rows" / zeroed cards.
 */

export type QueryViewState = 'loading' | 'paused' | 'error' | 'ready'

/** The subset of a TanStack Query result these helpers need. */
export interface QueryStateSnapshot {
  data?: unknown
  error?: unknown
  fetchStatus?: 'fetching' | 'paused' | 'idle'
  isLoading?: boolean
  isPending?: boolean
}

/**
 * True only when a query has no data, no error, and TanStack has paused it.
 *
 * A paused query that already holds data is stale, not unresolved: callers keep
 * rendering the data, so this returns false for it.
 */
export function isQueryPaused(query: QueryStateSnapshot): boolean {
  if (query.error) return false
  if (query.data !== undefined) return false
  return query.fetchStatus === 'paused'
}

/** Classifies a query for a render branch. Data wins over loading; errors win first. */
export function queryViewState(query: QueryStateSnapshot): QueryViewState {
  if (query.error) return 'error'
  if (query.data !== undefined) return 'ready'
  if (query.fetchStatus === 'paused') return 'paused'
  return 'loading'
}

// Allow one missed poll before retiring a cached connectivity observation.
export function endpointExpired(updatedAt: number, now: number): boolean {
  return updatedAt > 0 && now - updatedAt >= 60_000
}

export function useEndpointStale(query: {
  dataUpdatedAt: number
  isError: boolean
  fetchStatus: string
}) {
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    const update = () => setNow(Date.now())
    const timer = window.setInterval(update, 5000)
    document.addEventListener('visibilitychange', update)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', update)
    }
  }, [])
  return query.isError || query.fetchStatus === 'paused' || endpointExpired(query.dataUpdatedAt, now)
}
