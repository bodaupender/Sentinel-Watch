import { useEffect, useRef, useState } from 'react'
import api from '@lib/api'
import { Button } from '@components/ui/button'
import { Input } from '@components/ui/input'
import { Label } from '@components/ui/label'

interface Props {
  email: string
  profile?: boolean
  disabled?: boolean
  onUnavailable?: () => void
  value: string
  onChange: (code: string) => void
}

export function MailboxCode({ email, profile, value, onChange, disabled, onUnavailable }: Props) {
  const [sending, setSending] = useState(false)
  const [feedback, setFeedback] = useState('')
  const [sent, setSent] = useState(false)
  const [remaining, setRemaining] = useState(0)
  const active = useRef(true)
  useEffect(() => {
    active.current = true
    return () => { active.current = false }
  }, [])
  useEffect(() => {
    if (!remaining) return
    const timer = window.setTimeout(() => setRemaining(remaining - 1), 1000)
    return () => window.clearTimeout(timer)
  }, [remaining])
  async function send() {
    setSending(true)
    setFeedback('')
    try {
      await api.post(profile ? '/api/v1/auth/me/email/code' : '/api/v1/auth/register/code', { email: email.trim() })
      if (!active.current) return
      setSent(true)
      setRemaining(60)
      onChange('')
      setFeedback('Check your inbox. Paste the newest code within 15 minutes.')
    } catch (error) {
      if (!active.current) return
      const { response } = error as { response?: { status?: number; headers?: Record<string, string>; data?: { detail?: unknown } } }
      if (response?.status === 429) {
        const retry = Number(response.headers?.['retry-after'])
        setRemaining(Number.isInteger(retry) && retry > 0 ? retry : 60)
      }
      if (response?.status === 403 || response?.status === 503) onUnavailable?.()
      const detail = response?.data?.detail
      setFeedback(typeof detail === 'string' ? detail : 'Check the email address and try again.')
    } finally {
      setSending(false)
    }
  }
  return <div className="space-y-2">
    <Button type="button" variant="outline" disabled={disabled || sending || remaining > 0 || !email.trim()} onClick={() => void send()}>
      {sending ? 'Sending…' : remaining ? `Try again in ${remaining}s` : sent ? 'Resend code' : 'Send verification code'}
    </Button>
    <p className="text-sm" role="status">{feedback}</p>
    <Label htmlFor="mailbox-code">Email verification code</Label>
    <Input id="mailbox-code" disabled={disabled} autoComplete="one-time-code" spellCheck={false} value={value}
      onChange={event => onChange(event.target.value.trim())} required maxLength={64} />
  </div>
}
