/**
 * User-facing API status derived from two separate signals:
 * - Public `/health` answers availability only.
 * - Authenticated `/api/v1/system/status` answers coarse database readiness.
 *
 * A public WAF block or an internal host probe must never decide whether the
 * dashboard says "API degraded".
 */
export type BackendStatus = 'checking' | 'starting' | 'healthy' | 'degraded' | 'unavailable'

/** Default grace period for a new backend process to finish starting. */
export const DEFAULT_STARTUP_GRACE_MS = 120_000

/** Parse the startup grace from configuration; ignore invalid values. */
export function resolveStartupGraceMs(value: string | number | undefined): number {
  const parsed = typeof value === 'number' ? value : Number.parseInt(value ?? '', 10)
  return Number.isFinite(parsed) && parsed > 0 ? parsed : DEFAULT_STARTUP_GRACE_MS
}

/** How long an initial connection failure is shown as "starting". */
export const STARTUP_GRACE_MS = resolveStartupGraceMs(
  import.meta.env.VITE_API_STARTUP_GRACE_MS,
)

export interface HealthPayload {
  status?: string
}

export interface SystemStatusPayload {
  status?: string
}

export interface BackendStatusInput {
  healthIsLoading: boolean
  healthIsError: boolean
  healthData?: HealthPayload
  startupGraceExpired: boolean
  statusIsLoading: boolean
  statusIsError: boolean
  statusData?: SystemStatusPayload
}

export function deriveBackendStatus({
  healthIsLoading,
  healthIsError,
  healthData,
  startupGraceExpired,
  statusIsLoading,
  statusIsError,
  statusData,
}: BackendStatusInput): BackendStatus {
  if (healthIsLoading) return 'checking'
  if (healthIsError) {
    // "starting" only applies before the API has answered once. A later
    // network failure is reported as unavailable, not as a new startup.
    return startupGraceExpired || healthData !== undefined ? 'unavailable' : 'starting'
  }
  if (healthData?.status !== 'healthy') return 'degraded'
  if (statusIsLoading) return 'checking'
  if (statusIsError) return 'degraded'
  if (statusData?.status === 'healthy') return 'healthy'
  if (statusData?.status === 'starting') return 'starting'
  return 'degraded'
}
