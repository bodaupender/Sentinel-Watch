// @vitest-environment jsdom
import { afterEach, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import api from '@lib/api'
import { MailboxCode } from './MailboxCode'

vi.mock('@lib/api', () => ({ default: { post: vi.fn() } }))
afterEach(() => { cleanup(); vi.clearAllMocks() })

it.each([false, true])('uses only the email and the intended route (profile=%s)', async profile => {
  const change = vi.fn()
  render(<MailboxCode profile={profile} value="old" onChange={change} email="demo@example.com" />)
  fireEvent.click(screen.getByRole('button'))
  await screen.findByText(/Check your inbox/)
  expect(api.post).toHaveBeenCalledWith(profile ? '/api/v1/auth/me/email/code' : '/api/v1/auth/register/code', { email: 'demo@example.com' })
  expect(change).toHaveBeenCalledWith('')
  fireEvent.change(screen.getByLabelText('Email verification code'), { target: { value: ' pasted ' } })
  expect(change).toHaveBeenCalledWith('pasted')
})

it('shows delivery throttling without clearing a valid code', async () => {
  vi.mocked(api.post).mockRejectedValueOnce({ response: { data: { detail: 'Try later' } } })
  const change = vi.fn()
  render(<MailboxCode email="test@example.com" value="code" onChange={change} />)
  fireEvent.click(screen.getByRole('button'))
  await screen.findByText('Try later')
  expect(change).not.toHaveBeenCalled()
})
