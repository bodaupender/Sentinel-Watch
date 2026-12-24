/**
 * API base URL helpers shared by the axios client and the SSE bridge.
 *
 * Every request path already starts with `/api/v1/...`. An old deployment
 * guide showed `VITE_API_URL=https://api.example.com/api`, which produced
 * `/api/api/v1/...` requests and 404 responses, so a trailing `/api` and
 * trailing slashes are removed here. With an empty value, requests stay
 * same-origin (local Vite proxy or nginx reverse proxy).
 */

export function normalizeApiBaseUrl(value: string | undefined | null): string {
  const trimmed = (value ?? '').trim().replace(/\/+$/, '')
  return trimmed.replace(/\/api$/i, '')
}

export function buildApiUrl(path: string, base?: string): string {
  const normalizedBase = normalizeApiBaseUrl(base ?? import.meta.env.VITE_API_URL)
  const normalizedPath = path.startsWith('/') ? path : `/${path}`
  return `${normalizedBase}${normalizedPath}`
}
