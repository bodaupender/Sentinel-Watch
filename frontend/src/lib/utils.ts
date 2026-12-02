import { clsx, type ClassValue } from 'clsx'
import { twMerge } from 'tailwind-merge'

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs))
}

// Timezone-safe formatting lives in ./time and is re-exported here so every
// existing `@lib/utils` import gets the corrected behaviour.
export { formatDate, formatRelativeTime, parseTimestamp } from './time'

export function getSeverityClass(severity: string): string {
  switch (severity.toLowerCase()) {
    case 'critical': return 'badge-critical'
    case 'high': return 'badge-high'
    case 'medium': return 'badge-medium'
    case 'low': return 'badge-low'
    default: return 'badge-info'
  }
}

export function getStatusClass(status: string): string {
  switch (status.toLowerCase()) {
    case 'online': return 'badge-online'
    case 'offline': return 'badge-offline'
    case 'stale': return 'badge-stale'
    case 'new':
    case 'investigating': return 'badge-high'
    case 'true_positive':
    case 'resolved': return 'badge-success'
    case 'false_positive':
    case 'benign': return 'badge-low'
    default: return 'badge-info'
  }
}

export function truncate(value: string, length: number): string {
  return value.length <= length ? value : `${value.slice(0, length - 3)}...`
}

export function debounce<T extends (...args: any[]) => void>(fn: T, delay: number): (...args: Parameters<T>) => void {
  let timeoutId: ReturnType<typeof setTimeout>
  return (...args) => {
    clearTimeout(timeoutId)
    timeoutId = setTimeout(() => fn(...args), delay)
  }
}

export function classNames(...classes: Array<string | boolean | null | undefined>): string {
  return classes.filter(Boolean).join(' ')
}
