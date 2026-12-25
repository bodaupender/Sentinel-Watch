import { useState } from 'react'
import api from '@lib/api'
import { Button } from '@components/ui/button'
import { Input } from '@components/ui/input'
import { Label } from '@components/ui/label'

interface Props {
  email: string
  profile?: boolean
  value: string
  onChange: (code: string) => void
}

export function MailboxCode({ email, profile, value, onChange }: Props) {
  const [sending, setSending] = useState(false)
  const [feedback, setFeedback] = useState('')
  const [sent, setSent] = useState(false)
  async function send() {
    setSending(true)
    setFeedback('')
    try {
      await api.post(profile ? '/api/v1/auth/me/email/code' : '/api/v1/auth/register/code', { email: email.trim() })
      setSent(true)
      onChange('')
      setFeedback('Check your inbox. Paste the newest code within 15 minutes.')
    } catch (error) {
      const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail
      setFeedback(typeof detail === 'string' ? detail : 'Check the email address and try again.')
    } finally {
      setSending(false)
    }
  }
  return <div className="space-y-2">
    <Button type="button" variant="outline" disabled={sending || !email.trim()} onClick={() => void send()}>
      {sending ? 'Sending…' : sent ? 'Resend code' : 'Send verification code'}
    </Button>
    <p className="text-sm" role="status">{feedback}</p>
    <Label htmlFor="mailbox-code">Email verification code</Label>
    <Input id="mailbox-code" autoComplete="one-time-code" spellCheck={false} value={value}
      onChange={event => onChange(event.target.value.trim())} required maxLength={64} />
  </div>
}
