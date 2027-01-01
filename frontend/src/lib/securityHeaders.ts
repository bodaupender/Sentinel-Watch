/**
 * WP-09 (SW-401): the single authoritative Content Security Policy for the SPA.
 *
 * Before this module there was no CSP in the application: the only copy lived in
 * the nginx sample in `docs/deployment/FRONTEND_DEPLOYMENT.md`, so a local,
 * preview or `vite build` deployment served from anywhere else had no policy at
 * all. This module is imported by `vite.config.ts` (dev server and `vite
 * preview`) and by the WP-09 tests, so the policy that is verified is the policy
 * that is served.
 *
 * Deliberate allow-lists, each derived from the code rather than from guesswork:
 *
 * - `script-src 'self'` in production: the Vite build emits external module
 *   scripts only, so no inline script and no `eval` is required.
 * - `script-src 'unsafe-inline'` in development only: `@vitejs/plugin-react`
 *   injects the React Refresh preamble as an inline `<script type="module">`.
 * - `style-src 'unsafe-inline'`: Radix UI and the pages set inline `style`
 *   attributes, and `sonner` injects a `<style>` element at runtime. Inline
 *   styles are a far weaker primitive than inline scripts; removing them would
 *   require replacing the UI kit.
 * - `style-src https://fonts.googleapis.com` / `font-src https://fonts.gstatic.com`:
 *   `index.html` loads Inter and JetBrains Mono from Google Fonts.
 * - `connect-src`: `'self'` covers the same-origin `/api`, `/health`, `/ready`
 *   and `/events` paths proxied by Vite; a configured absolute `VITE_API_URL`
 *   origin is added because axios and the SSE bridge then call it directly. HMR
 *   needs `ws:` on the dev server only.
 */

export type SecurityHeaderMode = 'development' | 'production'

export interface SecurityHeaderOptions {
  mode: SecurityHeaderMode
  /** Values such as `VITE_API_URL`. Only absolute http(s) URLs contribute an origin. */
  apiOrigins?: readonly string[]
}

export const GOOGLE_FONTS_STYLE_ORIGIN = 'https://fonts.googleapis.com'
export const GOOGLE_FONTS_FONT_ORIGIN = 'https://fonts.gstatic.com'

/** Headers that do not depend on the build mode. */
export const STATIC_SECURITY_HEADERS: Readonly<Record<string, string>> = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy':
    'accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()',
}

/**
 * Returns the origin of an absolute http(s) URL, or `null` for a relative path,
 * an empty value or any other scheme. Relative values are ignored because they
 * are already covered by `'self'`.
 */
export function normalizeOrigin(value: string | null | undefined): string | null {
  if (!value) return null
  if (!/^https?:\/\//i.test(value)) return null
  try {
    const url = new URL(value)
    return url.origin === 'null' ? null : url.origin
  } catch {
    return null
  }
}

function unique(values: string[]): string[] {
  return [...new Set(values)]
}

export function buildContentSecurityPolicy({
  mode,
  apiOrigins = [],
}: SecurityHeaderOptions): string {
  const isDevelopment = mode === 'development'

  const connectSrc = ["'self'"]
  for (const value of apiOrigins) {
    const origin = normalizeOrigin(value)
    if (origin) connectSrc.push(origin)
  }
  if (isDevelopment) {
    // Vite HMR client websocket, both plain loopback and loopback HTTPS dev.
    connectSrc.push('ws://127.0.0.1:*', 'ws://localhost:*', 'wss://127.0.0.1:*', 'wss://localhost:*')
  }

  const scriptSrc = ["'self'"]
  if (isDevelopment) scriptSrc.push("'unsafe-inline'")

  const directives: Array<[string, string[]]> = [
    ['default-src', ["'self'"]],
    ['script-src', scriptSrc],
    ['style-src', ["'self'", "'unsafe-inline'", GOOGLE_FONTS_STYLE_ORIGIN]],
    ['font-src', ["'self'", GOOGLE_FONTS_FONT_ORIGIN]],
    ['img-src', ["'self'", 'data:']],
    ['connect-src', unique(connectSrc)],
    ['object-src', ["'none'"]],
    ['base-uri', ["'self'"]],
    ['form-action', ["'self'"]],
    ['frame-ancestors', ["'none'"]],
    ['frame-src', ["'none'"]],
    ['worker-src', ["'self'"]],
    ['manifest-src', ["'self'"]],
  ]

  // Pointless — and harmful — over plain HTTP on the loopback dev server.
  if (!isDevelopment) directives.push(['upgrade-insecure-requests', []])

  return directives
    .map(([name, values]) => (values.length === 0 ? name : `${name} ${values.join(' ')}`))
    .join('; ')
}

/** Complete header set for the SPA host (dev server, `vite preview`, nginx). */
export function buildSecurityHeaders(options: SecurityHeaderOptions): Record<string, string> {
  return {
    'Content-Security-Policy': buildContentSecurityPolicy(options),
    ...STATIC_SECURITY_HEADERS,
  }
}
