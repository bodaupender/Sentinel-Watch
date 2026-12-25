import { create } from 'zustand'
import { persist, createJSONStorage } from 'zustand/middleware'
import api, { authApi } from '@lib/api'

interface User {
  id: string
  username: string
  email: string
  email_verified_at?: string | null
  managed_creation_enabled?: boolean
  full_name?: string
  role: 'admin' | 'analyst' | 'viewer' | 'agent'
  mfa_enabled: boolean
}

interface AuthState {
  user: User | null
  accessToken: string | null
  isAuthenticated: boolean
  isLoading: boolean
  selectedOrganizationId: string | null
  login: (username: string, password: string, mfaCode?: string) => Promise<void>
  logout: () => Promise<void>
  refreshAccessToken: () => Promise<void>
  checkAuth: () => Promise<void>
  setSelectedOrganizationId: (organizationId: string | null) => void
}

type PersistedAuthState = Pick<AuthState, 'user' | 'accessToken' | 'isAuthenticated'>
type SetState = (partial: Partial<AuthState>) => void

const ORGANIZATION_STORAGE_KEY = 'sentinelwatch-organization'

function persistOrganizationSelection(organizationId: string | null): void {
  if (typeof window === 'undefined') return
  if (organizationId) window.localStorage.setItem(ORGANIZATION_STORAGE_KEY, organizationId)
  else window.localStorage.removeItem(ORGANIZATION_STORAGE_KEY)
}

/** Ends a session without leaving tenant state behind for the next identity. */
function endSession(set: SetState): void {
  set({ user: null, accessToken: null, isAuthenticated: false, selectedOrganizationId: null })
  persistOrganizationSelection(null)
}

/**
 * Chooses the tenant for a freshly authenticated user.
 *
 * The backend resolves the tenant only from a verified membership, so a foreign id
 * cannot expose data — it returns 403 and the UI has no way to recover. Keeping a
 * selection is therefore allowed only when the current user is a member of it;
 * otherwise the first authorized organization is used.
 */
async function resolveOrganizationForSession(
  accessToken: string,
  currentSelection: string | null,
): Promise<string | null> {
  try {
    const response = await api.get<Array<{ id: string }>>('/api/v1/organizations', {
      headers: { Authorization: `Bearer ${accessToken}` },
    })
    const organizations = Array.isArray(response.data) ? response.data : []
    if (currentSelection && organizations.some((organization) => organization.id === currentSelection)) {
      return currentSelection
    }
    return organizations[0]?.id ?? null
  } catch {
    // Membership lookup failed: do not carry a possibly-foreign selection forward.
    return null
  }
}

export const useAuthStore = create<AuthState>()(
  persist(
    (set, get) => ({
      user: null,
      accessToken: null,
      isAuthenticated: false,
      isLoading: true,
      selectedOrganizationId: typeof window === 'undefined' ? null : window.localStorage.getItem('sentinelwatch-organization'),

      setSelectedOrganizationId: (organizationId) => {
        if (organizationId) window.localStorage.setItem('sentinelwatch-organization', organizationId)
        else window.localStorage.removeItem('sentinelwatch-organization')
        set({ selectedOrganizationId: organizationId })
      },

      login: async (username: string, password: string, mfaCode?: string) => {
        set({ isLoading: true })
        try {
          const response = await authApi.login(username, password, mfaCode)
          const { access_token } = response.data
          const userResponse = await api.get('/api/v1/auth/me', {
            headers: { Authorization: `Bearer ${access_token}` },
          })

          // Resolve the tenant for THIS identity before the app renders authenticated
          // pages: a selection left over from a previous user must never be sent.
          const organizationId = await resolveOrganizationForSession(
            access_token,
            get().selectedOrganizationId,
          )

          set({
            user: userResponse.data,
            accessToken: access_token,
            isAuthenticated: true,
            isLoading: false,
            selectedOrganizationId: organizationId,
          })
          persistOrganizationSelection(organizationId)

          // The refresh token is never exposed to script: the backend returns
          // it only as an HttpOnly cookie. We keep the access token in memory.
        } catch (error) {
          set({ isLoading: false })
          throw error
        }
      },

      logout: async () => {
        try {
          // The refresh cookie is sent automatically; no body credential needed.
          await api.post('/api/v1/auth/logout')
        } catch {
          // Ignore logout errors
        } finally {
          set({
            user: null,
            accessToken: null,
            isAuthenticated: false,
            selectedOrganizationId: null,
          })
          persistOrganizationSelection(null)
        }
      },

      refreshAccessToken: async () => {
        try {
          // Rotation happens server-side against the HttpOnly cookie.
          const response = await api.post('/api/v1/auth/refresh')
          const { access_token } = response.data
          set({ accessToken: access_token })
        } catch (error) {
          endSession(set)
          throw error
        }
      },

      checkAuth: async () => {
        try {
          if (!get().accessToken) await get().refreshAccessToken()
          if (!get().accessToken) throw new Error('Session expired')
          const response = await api.get('/api/v1/auth/me')
          set({ user: response.data, isAuthenticated: true })
        } catch {
          endSession(set)
        } finally {
          set({ isLoading: false })
        }
      },
    }),
    {
      name: 'sentinelwatch-auth',
      storage: createJSONStorage<PersistedAuthState>(() => {
        // In-memory only: tokens are also held by the backend in HttpOnly
        // cookies, so we never persist secrets to localStorage.
        const store: Record<string, string> = {}
        return {
          getItem: (key: string): string | null =>
            Object.prototype.hasOwnProperty.call(store, key) ? store[key] ?? null : null,
          setItem: (key: string, value: string): void => {
            store[key] = value
          },
          removeItem: (key: string): void => {
            delete store[key]
          },
        }
      }),
      partialize: (state): PersistedAuthState => ({
        user: state.user,
        accessToken: state.accessToken,
        isAuthenticated: state.isAuthenticated,
      }),
    }
  )
)

// Initialize auth on app load
if (typeof window !== 'undefined') {
  useAuthStore.getState().checkAuth()
}
