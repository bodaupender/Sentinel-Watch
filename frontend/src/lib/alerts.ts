/** Parsing helpers for the alerts list envelope used by the dashboard. */

import { MalformedResponseError } from './apiError'

export interface AlertSummary {
  id: string
  summary: string
  severity: string
  status: string
  created_at: string
  agent_hostname: string | null
}

export interface AlertListEnvelope {
  data: AlertSummary[]
  total: number
}

export function parseAlertListResponse(payload: unknown): AlertListEnvelope {
  if (!payload || typeof payload !== 'object') {
    throw new MalformedResponseError('Alert list response is not an object')
  }
  const candidate = payload as { data?: unknown; total?: unknown }
  if (!Array.isArray(candidate.data)) {
    throw new MalformedResponseError('Alert list response has no data array')
  }
  const rows: AlertSummary[] = []
  for (const item of candidate.data) {
    if (!item || typeof item !== 'object') continue
    const row = item as Record<string, unknown>
    if (typeof row.id !== 'string' || typeof row.summary !== 'string') continue
    rows.push({
      id: row.id,
      summary: row.summary,
      severity: typeof row.severity === 'string' ? row.severity : 'info',
      status: typeof row.status === 'string' ? row.status : 'new',
      created_at: typeof row.created_at === 'string' ? row.created_at : '',
      agent_hostname: typeof row.agent_hostname === 'string' ? row.agent_hostname : null,
    })
  }
  return {
    data: rows,
    total: typeof candidate.total === 'number' ? candidate.total : rows.length,
  }
}

export function selectRecentAlerts(payload: unknown, limit = 5): AlertSummary[] {
  return parseAlertListResponse(payload).data.slice(0, limit)
}

export interface EvidenceIntegrityInput {
  integrity_status?: string | null
  integrity_verified?: boolean | null
  sha256?: string | null
}

export interface EvidenceIntegrityNotice {
  tone: 'verified' | 'warning' | 'danger'
  title: string
  message: string
}

/**
 * Translate the backend evidence integrity fields into a dashboard notice.
 * An integrity failure must never be silently hidden from the analyst.
 */
export function getEvidenceIntegrityNotice(
  evidence: EvidenceIntegrityInput | null | undefined,
): EvidenceIntegrityNotice {
  if (!evidence || evidence.integrity_status == null) {
    return {
      tone: 'warning',
      title: 'Evidence integrity not verified',
      message: 'The server did not return an integrity status for this evidence record.',
    }
  }
  if (evidence.integrity_verified === true || evidence.integrity_status === 'verified') {
    return {
      tone: 'verified',
      title: 'Evidence integrity verified',
      message: evidence.sha256
        ? `The stored SHA-256 digest matches the evidence records (${evidence.sha256}).`
        : 'The stored SHA-256 digest matches the evidence records.',
    }
  }
  if (evidence.integrity_status === 'legacy_unverified') {
    return {
      tone: 'warning',
      title: 'Legacy evidence has no integrity hash',
      message: 'This record was stored before SHA-256 evidence hashing. Its integrity cannot be verified.',
    }
  }
  return {
    tone: 'danger',
    title: 'Evidence integrity check failed',
    message: 'The stored evidence does not match its recorded SHA-256 hash. Treat these records as potentially altered and do not rely on them.',
  }
}
