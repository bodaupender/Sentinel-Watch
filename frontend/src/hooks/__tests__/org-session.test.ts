// @vitest-environment jsdom
/**
 * WP-04 (SW-006): the selected organization must belong to the authenticated identity.
 * A selection from user A must never be sent for user B, and an invalid stored id must
 * be replaced by an authorized one (or cleared).
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.hoisted(() => {
  const memory = new Map<string, string>()
  const storage = {
    getItem: (key: string) => memory.get(key) ?? null,
    setItem: (key: string, value: string) => void memory.set(key, String(value)),
    removeItem: (key: string) => void memory.delete(key),
    clear: () => memory.clear(),
    key: () => null,
    get length() {
      return memory.size
    },
  }
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: storage })
  if (typeof window !== 'undefined') {
    Object.defineProperty(window, 'localStorage', { configurable: true, value: storage })
  }
})

vi.mock('@lib/api', () => ({
  default: { get: vi.fn(), post: vi.fn(), patch: vi.fn(), delete: vi.fn() },
  authApi: { login: vi.fn() },
}))

import api, { authApi } from '@lib/api'
import { useAuthStore } from '@hooks/useAuthStore'

const getMock = vi.mocked(api.get)
const postMock = vi.mocked(api.post)
const loginMock = vi.mocked(authApi.login)

const ORG_KEY = 'sentinelwatch-organization'

it('discards the previous session on sibling-tab sign out', async () => {
  sessionFor('one', ['alpha'])
  await useAuthStore.getState().login('one', 'fixture')
  window.dispatchEvent(new StorageEvent('storage', {
    key: 'sentinelwatch-session-event', newValue: 'logout:123',
  }))
  expect(useAuthStore.getState()).toMatchObject({
    isAuthenticated: false, accessToken: null, user: null, selectedOrganizationId: null,
  })
})

function sessionFor(userId: string, organizations: string[], token = `token-${userId}`) {
  loginMock.mockResolvedValue({ data: { access_token: token } } as never)
  getMock.mockImplementation((async (url: string) => {
    if (url === '/api/v1/auth/me') return { data: { id: userId, username: userId } }
    if (url === '/api/v1/organizations') {
      return { data: organizations.map((id) => ({ id, name: id, role: 'analyst' })) }
    }
    throw new Error(`unexpected request: ${url}`)
  }) as never)
}

beforeEach(() => {
  localStorage.clear()
  getMock.mockReset()
  postMock.mockReset()
  loginMock.mockReset()
  postMock.mockRejectedValue(new Error('no session'))
  useAuthStore.setState({
    user: null,
    accessToken: null,
    isAuthenticated: false,
    isLoading: false,
    selectedOrganizationId: null,
  })
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('organization selection lifecycle', () => {
  it('does not reuse user A organization for user B', async () => {
    sessionFor('user-a', ['org-a'])
    await useAuthStore.getState().login('a', 'pw')
    expect(useAuthStore.getState().selectedOrganizationId).toBe('org-a')

    postMock.mockResolvedValue({ data: {} } as never)
    await useAuthStore.getState().logout()
    expect(useAuthStore.getState().selectedOrganizationId).toBeNull()
    expect(localStorage.getItem(ORG_KEY)).toBeNull()

    sessionFor('user-b', ['org-b'])
    await useAuthStore.getState().login('b', 'pw')

    expect(useAuthStore.getState().user?.id).toBe('user-b')
    expect(useAuthStore.getState().selectedOrganizationId).toBe('org-b')
    expect(localStorage.getItem(ORG_KEY)).toBe('org-b')
  })

  it('keeps a still-authorized selection when the same user logs in again', async () => {
    sessionFor('user-a', ['org-a', 'org-b'])
    await useAuthStore.getState().login('a', 'pw')
    useAuthStore.getState().setSelectedOrganizationId('org-b')

    await useAuthStore.getState().login('a', 'pw')

    expect(useAuthStore.getState().selectedOrganizationId).toBe('org-b')
  })

  it('replaces a persisted organization the user is not a member of', async () => {
    localStorage.setItem(ORG_KEY, 'org-from-previous-user')
    sessionFor('user-a', ['org-a'])
    await useAuthStore.getState().login('a', 'pw')

    expect(useAuthStore.getState().selectedOrganizationId).toBe('org-a')
    expect(localStorage.getItem(ORG_KEY)).toBe('org-a')
  })

  it('clears the selection when membership cannot be resolved', async () => {
    sessionFor('user-a', ['org-a'])
    getMock.mockImplementation((async (url: string) => {
      if (url === '/api/v1/auth/me') return { data: { id: 'user-a', username: 'user-a' } }
      throw new Error('membership lookup failed')
    }) as never)

    await useAuthStore.getState().login('a', 'pw')

    expect(useAuthStore.getState().isAuthenticated).toBe(true)
    expect(useAuthStore.getState().selectedOrganizationId).toBeNull()
    expect(localStorage.getItem(ORG_KEY)).toBeNull()
  })

  it('clears the selection when the refresh token is rejected (session ended)', async () => {
    useAuthStore.setState({
      isAuthenticated: true,
      accessToken: 'expired',
      selectedOrganizationId: 'org-a',
    })
    localStorage.setItem(ORG_KEY, 'org-a')
    postMock.mockRejectedValue(new Error('refresh rejected'))

    await expect(useAuthStore.getState().refreshAccessToken()).rejects.toThrow()

    expect(useAuthStore.getState().isAuthenticated).toBe(false)
    expect(useAuthStore.getState().selectedOrganizationId).toBeNull()
    expect(localStorage.getItem(ORG_KEY)).toBeNull()
  })

  it('does not keep tenant state after a failed checkAuth', async () => {
    useAuthStore.setState({
      isAuthenticated: true,
      accessToken: 'expired',
      selectedOrganizationId: 'org-a',
    })
    localStorage.setItem(ORG_KEY, 'org-a')
    postMock.mockRejectedValue(new Error('refresh rejected'))

    await useAuthStore.getState().checkAuth()

    expect(useAuthStore.getState().isAuthenticated).toBe(false)
    expect(useAuthStore.getState().selectedOrganizationId).toBeNull()
    expect(localStorage.getItem(ORG_KEY)).toBeNull()
  })
})
