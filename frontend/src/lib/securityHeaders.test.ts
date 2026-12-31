import { describe, expect, it } from 'vitest'
import {
  GOOGLE_FONTS_FONT_ORIGIN,
  GOOGLE_FONTS_STYLE_ORIGIN,
  buildContentSecurityPolicy,
  buildSecurityHeaders,
  normalizeOrigin,
  type SecurityHeaderMode,
} from './securityHeaders'

/** Parses a policy into `directive -> values` for assertions that do not depend on order. */
function parse(policy: string): Map<string, string[]> {
  return new Map(
    policy.split(';').map((directive) => {
      const [name, ...values] = directive.trim().split(/\s+/)
      return [name, values] as [string, string[]]
    }),
  )
}

function policyFor(mode: SecurityHeaderMode, apiOrigins: string[] = []): Map<string, string[]> {
  return parse(buildContentSecurityPolicy({ mode, apiOrigins }))
}

describe('buildContentSecurityPolicy — production', () => {
  const directives = policyFor('production')

  it('locks down the defaults an SPA does not need', () => {
    expect(directives.get('default-src')).toEqual(["'self'"])
    expect(directives.get('object-src')).toEqual(["'none'"])
    expect(directives.get('base-uri')).toEqual(["'self'"])
    expect(directives.get('form-action')).toEqual(["'self'"])
    expect(directives.get('frame-ancestors')).toEqual(["'none'"])
    expect(directives.get('frame-src')).toEqual(["'none'"])
  })

  it('allows only same-origin scripts — no inline script and no eval', () => {
    expect(directives.get('script-src')).toEqual(["'self'"])
    const policy = buildContentSecurityPolicy({ mode: 'production' })
    expect(policy).not.toContain('unsafe-eval')
    expect(policy).not.toMatch(/script-src[^;]*unsafe-inline/)
  })

  it('permits the inline styles the Radix UI kit and sonner require', () => {
    expect(directives.get('style-src')).toContain("'unsafe-inline'")
  })

  it('allows the Google Fonts stylesheet and font files the app loads', () => {
    expect(directives.get('style-src')).toContain(GOOGLE_FONTS_STYLE_ORIGIN)
    expect(directives.get('font-src')).toEqual(["'self'", GOOGLE_FONTS_FONT_ORIGIN])
  })

  it('restricts images to the app and data URIs', () => {
    expect(directives.get('img-src')).toEqual(["'self'", 'data:'])
  })

  it('keeps connect-src same-origin when the API is proxied', () => {
    expect(directives.get('connect-src')).toEqual(["'self'"])
  })

  it('upgrades insecure subresource requests', () => {
    expect(directives.has('upgrade-insecure-requests')).toBe(true)
  })

  it('never emits a wildcard source', () => {
    for (const values of directives.values()) {
      expect(values).not.toContain('*')
      expect(values.some((value) => /^https?:\/\/\*/.test(value))).toBe(false)
    }
  })
})

describe('buildContentSecurityPolicy — development', () => {
  const directives = policyFor('development')

  it('allows the inline React Refresh preamble injected by the Vite plugin', () => {
    expect(directives.get('script-src')).toEqual(["'self'", "'unsafe-inline'"])
  })

  it('allows the HMR websocket but still forbids eval', () => {
    expect(directives.get('connect-src')).toContain('ws://127.0.0.1:*')
    expect(directives.get('connect-src')).toContain('ws://localhost:*')
    expect(directives.get('connect-src')).toContain('wss://127.0.0.1:*')
    expect(directives.get('connect-src')).toContain('wss://localhost:*')
    expect(buildContentSecurityPolicy({ mode: 'development' })).not.toContain('unsafe-eval')
  })

  it('does not force HTTPS upgrades on the loopback dev server', () => {
    expect(directives.has('upgrade-insecure-requests')).toBe(false)
  })
})

describe('buildContentSecurityPolicy — API origin', () => {
  it('adds an absolute VITE_API_URL origin to connect-src', () => {
    const directives = policyFor('production', ['https://api.sentinelwatch.example'])
    expect(directives.get('connect-src')).toEqual(["'self'", 'https://api.sentinelwatch.example'])
  })

  it('ignores a relative API path because self already covers it', () => {
    expect(policyFor('production', ['/api']).get('connect-src')).toEqual(["'self'"])
  })

  it('ignores non-http schemes', () => {
    expect(policyFor('production', ['ftp://example.test']).get('connect-src')).toEqual(["'self'"])
  })

  it('does not duplicate an origin listed twice', () => {
    const directives = policyFor('production', [
      'https://api.example.test/',
      'https://api.example.test/v1',
    ])
    expect(directives.get('connect-src')).toEqual(["'self'", 'https://api.example.test'])
  })
})

describe('normalizeOrigin', () => {
  it('reduces a URL to its origin', () => {
    expect(normalizeOrigin('https://api.example.test/v1/alerts')).toBe('https://api.example.test')
  })

  it('rejects empty, relative and non-http values', () => {
    expect(normalizeOrigin(undefined)).toBeNull()
    expect(normalizeOrigin('')).toBeNull()
    expect(normalizeOrigin('/api')).toBeNull()
    expect(normalizeOrigin('javascript:alert(1)')).toBeNull()
  })
})

describe('buildSecurityHeaders', () => {
  it('emits the CSP alongside the non-CSP hardening headers', () => {
    const headers = buildSecurityHeaders({ mode: 'production' })
    expect(headers['Content-Security-Policy']).toContain("default-src 'self'")
    expect(headers['X-Content-Type-Options']).toBe('nosniff')
    expect(headers['X-Frame-Options']).toBe('DENY')
    expect(headers['Referrer-Policy']).toBe('strict-origin-when-cross-origin')
    expect(headers['Permissions-Policy']).toContain('geolocation=()')
  })

  it('keeps X-Frame-Options consistent with frame-ancestors', () => {
    const headers = buildSecurityHeaders({ mode: 'production' })
    expect(headers['Content-Security-Policy']).toContain("frame-ancestors 'none'")
    expect(headers['X-Frame-Options']).toBe('DENY')
  })
})
