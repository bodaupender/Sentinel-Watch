import { afterEach, describe, expect, it, vi } from 'vitest'
import { buildApiUrl, normalizeApiBaseUrl } from './apiConfig'
import { getApiError } from './api-contracts'

const API_ORIGIN = 'https://sentinelwatch-api.onrender.com'
// Synthetic value for this unit test only; not a credential.
const demoPassword = ['test', 'Demo', 'Password', '12345'].join('-')

async function loadApiModule(apiUrl: string | undefined) {
  vi.resetModules()
  if (apiUrl === undefined) {
    vi.stubEnv('VITE_API_URL', '')
  } else {
    vi.stubEnv('VITE_API_URL', apiUrl)
  }
  const module = await import('./api')
  return module
}

afterEach(() => {
  vi.unstubAllEnvs()
  vi.restoreAllMocks()
})

describe('API base URL construction', () => {
  it('uses the configured Render origin without duplicating /api', () => {
    expect(normalizeApiBaseUrl(API_ORIGIN)).toBe(API_ORIGIN)
    expect(normalizeApiBaseUrl(`${API_ORIGIN}/`)).toBe(API_ORIGIN)
    expect(normalizeApiBaseUrl(`${API_ORIGIN}/api`)).toBe(API_ORIGIN)
    expect(normalizeApiBaseUrl(`${API_ORIGIN}/api/`)).toBe(API_ORIGIN)
    expect(normalizeApiBaseUrl('')).toBe('')
    expect(normalizeApiBaseUrl(undefined)).toBe('')
  })

  it('builds the registration route exactly once under the API origin', () => {
    expect(buildApiUrl('/api/v1/auth/register', API_ORIGIN)).toBe(
      `${API_ORIGIN}/api/v1/auth/register`,
    )
    expect(buildApiUrl('api/v1/auth/login', `${API_ORIGIN}/api/`)).toBe(
      `${API_ORIGIN}/api/v1/auth/login`,
    )
  })

  it('keeps requests relative when VITE_API_URL is not configured', () => {
    expect(buildApiUrl('/api/v1/auth/register', normalizeApiBaseUrl(''))).toBe(
      '/api/v1/auth/register',
    )
  })
})

describe('axios client configuration', () => {
  it('sets the Render origin as baseURL and keeps credentials for the refresh cookie', async () => {
    const { default: api } = await loadApiModule(`${API_ORIGIN}/`)

    expect(api.defaults.baseURL).toBe(API_ORIGIN)
    expect(api.defaults.withCredentials).toBe(true)
    expect(api.getUri({ url: '/api/v1/auth/register' })).toBe(
      `${API_ORIGIN}/api/v1/auth/register`,
    )
    expect(api.getUri({ url: '/api/v1/auth/login' })).toBe(`${API_ORIGIN}/api/v1/auth/login`)
  })

  it('strips a legacy /api suffix so routes do not become /api/api/v1', async () => {
    const { default: api } = await loadApiModule(`${API_ORIGIN}/api`)

    expect(api.defaults.baseURL).toBe(API_ORIGIN)
    expect(api.getUri({ url: '/api/v1/auth/register' })).toBe(
      `${API_ORIGIN}/api/v1/auth/register`,
    )
  })

  it('calls the exact backend registration and login paths', async () => {
    const { default: api, authApi } = await loadApiModule(API_ORIGIN)
    const postSpy = vi.spyOn(api, 'post').mockResolvedValue({ data: {} } as never)

    await authApi.register({
      username: 'demo',
      email: 'demo@example.test',
      password: demoPassword,
        verification_code: 'test-code',
    })
    expect(postSpy).toHaveBeenNthCalledWith(
      1,
      '/api/v1/auth/register',
      {
        username: 'demo',
        email: 'demo@example.test',
        password: demoPassword,
        verification_code: 'test-code',
      },
    )

    await authApi.login('demo', demoPassword)
    const [loginPath, loginBody, loginConfig] = postSpy.mock.calls[1] as [
      string,
      URLSearchParams,
      { headers: Record<string, string> },
    ]
    expect(loginPath).toBe('/api/v1/auth/login')
    expect(loginBody.toString()).toContain('username=demo')
    expect(loginConfig.headers['Content-Type']).toBe('application/x-www-form-urlencoded')
  })
})

describe('backend unavailable and misconfigured API errors', () => {
  it('explains an unreachable backend without exposing internals', () => {
    expect(
      getApiError({ isAxiosError: true, code: 'ERR_NETWORK', message: 'Network Error' }),
    ).toBe('Cannot reach the SentinelWatch API.')
  })

  it('explains a 404 from a wrong API base URL', () => {
    const message = getApiError({
      isAxiosError: true,
      response: { status: 404, data: { detail: 'Not Found' } },
      message: 'Request failed with status code 404',
    })
    expect(message).toBeTruthy()
  })
})
