// @vitest-environment jsdom
import { afterEach, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import api, { authApi } from '@lib/api'
import { LoginPage } from '../LoginPage'
import { RegistrationSettings } from '@components/RegistrationSettings'

vi.mock('@lib/api', () => ({ default: { get: vi.fn(), post: vi.fn(), put: vi.fn() }, authApi: { register: vi.fn() } }))
vi.mock('@hooks/useAuthStore', () => ({ useAuthStore: () => ({ isLoading: false, login: vi.fn() }) }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

function mount(page = <LoginPage />) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  render(<QueryClientProvider client={client}><MemoryRouter>{page}</MemoryRouter></QueryClientProvider>)
}
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.resetAllMocks() })

it.each(['closed', 'unavailable', 'unexpected'])('keeps sign-in available when the policy is %s', async status => {
  vi.mocked(api.get).mockResolvedValueOnce({ data: { status } })
  mount()
  await screen.findByRole('button', { name: 'Check again' })
  expect(screen.queryByText('Create an account')).toBeNull()
  expect(screen.getByRole('button', { name: 'Sign in' }).hasAttribute('disabled')).toBe(false)
})

it('recovers after a failed status request and submits a verified registration', async () => {
  vi.mocked(api.get).mockRejectedValueOnce(new Error()).mockResolvedValue({ data: { status: 'open' } })
  mount()
  fireEvent.click(await screen.findByText('Check again'))
  fireEvent.click(await screen.findByText('Create an account'))
  const change = (field: string, value: string) => fireEvent.change(screen.getByLabelText(field), { target: { value } })
  change('Username', 'newperson')
  change('Email', 'first@example.com')
  change('Email verification code', 'stale')
  change('Email', 'demo@example.com')
  expect((screen.getByLabelText('Email verification code') as HTMLInputElement).value).toBe('')
  fireEvent.click(screen.getByText('Send verification code'))
  await screen.findByText(/Check your inbox/)
  expect(screen.getByText(/Try again in/).hasAttribute('disabled')).toBe(true)
  const password = 'test-only-passphrase'
  change('Password', password)
  change('Email verification code', 'a'.repeat(32))
  fireEvent.click(screen.getByText('Create account'))
  await waitFor(() => expect(authApi.register).toHaveBeenCalledWith({
    username: 'newperson', email: 'demo@example.com', password, verification_code: 'a'.repeat(32),
  }))
  await screen.findByText('Sign in to SentinelWatch')
  expect((screen.getByLabelText('Username') as HTMLInputElement).value).toBe('newperson')
})

it('handles registration closing after a page has loaded', async () => {
  vi.mocked(api.get).mockResolvedValueOnce({ data: { status: 'open' } }).mockResolvedValue({ data: { status: 'closed' } })
  vi.mocked(api.post).mockRejectedValueOnce({ response: { status: 403 } })
  mount()
  fireEvent.click(await screen.findByText('Create an account'))
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'example@example.com' } })
  fireEvent.click(screen.getByText('Send verification code'))
  await screen.findByText(/Registration is closed/)
  expect(authApi.register).not.toHaveBeenCalled()
})

it('requires confirmation for opening signups and shows the saved server policy', async () => {
  const policy = { permitted: true, storage_ready: true, delivery_configured: true, enabled: false, selected: false }
  const open = { ...policy, enabled: true, selected: true }
  vi.mocked(api.get).mockResolvedValueOnce({ data: policy }).mockResolvedValue({ data: open })
  vi.mocked(api.put).mockResolvedValue({ data: open })
  vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true)
  mount(<RegistrationSettings userId="admin" />)
  fireEvent.click(await screen.findByText('Open registration'))
  expect(api.put).not.toHaveBeenCalled()
  fireEvent.click(screen.getByText('Open registration'))
  await screen.findByText('Pause registration')
  expect(api.put).toHaveBeenCalledWith('/api/v1/auth/registration/settings', { enabled: true }, expect.anything())
})

it('preserves the form and previous code if the queue fails while signup is open', async () => {
  vi.mocked(api.get).mockResolvedValue({ data: { status: 'open' } })
  vi.mocked(api.post).mockRejectedValueOnce({ response: { status: 503, data: { detail: 'Failed to queue' } } })
  mount()
  fireEvent.click(await screen.findByText('Create an account'))
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'example@example.com' } })
  fireEvent.change(screen.getByLabelText('Email verification code'), { target: { value: 'oldcode' } })
  fireEvent.click(screen.getByText('Send verification code'))
  await screen.findByText('Failed to queue')
  expect(api.get).toHaveBeenCalledTimes(2)
  expect((screen.getByLabelText('Email verification code') as HTMLInputElement).value).toBe('oldcode')
})

it('respects the server throttle interval', async () => {
  vi.mocked(api.get).mockResolvedValue({ data: { status: 'open' } })
  vi.mocked(api.post).mockRejectedValueOnce({ response: { status: 429, headers: { 'retry-after': '120' } } })
  mount()
  fireEvent.click(await screen.findByText('Create an account'))
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'example@example.com' } })
  fireEvent.click(screen.getByText('Send verification code'))
  expect((await screen.findByText('Try again in 120s')).hasAttribute('disabled')).toBe(true)
})
