import { useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { Shield } from 'lucide-react'
import { toast } from 'sonner'
import api, { authApi } from '@lib/api'
import { getApiError } from '@lib/api-contracts'
import { Button } from '@components/ui/button'
import { Input } from '@components/ui/input'
import { Label } from '@components/ui/label'
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@components/ui/card'

function AuthShell({ title, description, children, footer }: { title: string; description: string; children: React.ReactNode; footer?: React.ReactNode }) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-muted/50 px-4 py-8">
      <Card className="w-full max-w-md">
        <CardHeader className="text-center">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-xl bg-primary/10">
            <Shield className="h-7 w-7 text-primary" />
          </div>
          <CardTitle className="text-2xl">{title}</CardTitle>
          <CardDescription>{description}</CardDescription>
        </CardHeader>
        <CardContent>{children}</CardContent>
        {footer && <CardFooter className="flex flex-col gap-2">{footer}</CardFooter>}
      </Card>
    </div>
  )
}

export function ForgotPasswordPage() {
  const [email, setEmail] = useState('')
  const [busy, setBusy] = useState(false)
  const [sent, setSent] = useState(false)
  return (
    <AuthShell
      title="Reset your password"
      description="Enter your account email to request a single-use reset link."
      footer={<Link className="text-sm text-primary underline" to="/login">Back to sign in</Link>}
    >
      {sent ? (
        <p className="text-sm" role="status">If that email belongs to an active account, a password reset link is on its way. Check your inbox and spam folder.</p>
      ) : (
        <form className="space-y-4" onSubmit={async (event) => {
          event.preventDefault()
          setBusy(true)
          try {
            await authApi.forgotPassword(email.trim())
            setSent(true)
          } catch (error) {
            toast.error(getApiError(error))
          } finally {
            setBusy(false)
          }
        }}>
          <div className="space-y-2">
            <Label htmlFor="forgot-email">Email address</Label>
            <Input id="forgot-email" type="email" autoComplete="email" required value={email} onChange={(event) => setEmail(event.target.value)} />
          </div>
          <Button type="submit" className="w-full" disabled={busy || !email.trim()}>{busy ? 'Sending…' : 'Send reset link'}</Button>
        </form>
      )}
    </AuthShell>
  )
}

export function ResetPasswordPage() {
  const [searchParams] = useSearchParams()
  const token = searchParams.get('token') || ''
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [done, setDone] = useState(false)
  return (
    <AuthShell
      title="Choose a new password"
      description="Reset links expire and work only once."
      footer={<Link className="text-sm text-primary underline" to="/login">Back to sign in</Link>}
    >
      {!token ? (
        <p className="text-sm text-destructive" role="alert">This reset link is incomplete. Request a new one from the sign-in page.</p>
      ) : done ? (
        <div className="space-y-3">
          <p className="text-sm" role="status">Your password has been updated. All existing sessions were signed out.</p>
          <Button className="w-full" asChild><Link to="/login">Sign in</Link></Button>
        </div>
      ) : (
        <form className="space-y-4" onSubmit={async (event) => {
          event.preventDefault()
          if (password !== confirm) { toast.error('Passwords do not match'); return }
          setBusy(true)
          try {
            await authApi.resetPassword(token, password)
            setDone(true)
          } catch (error) {
            toast.error(getApiError(error))
          } finally {
            setBusy(false)
          }
        }}>
          <div className="space-y-2">
            <Label htmlFor="reset-password">New password</Label>
            <Input id="reset-password" type="password" autoComplete="new-password" minLength={12} required value={password} onChange={(event) => setPassword(event.target.value)} />
          </div>
          <div className="space-y-2">
            <Label htmlFor="reset-confirm">Confirm new password</Label>
            <Input id="reset-confirm" type="password" autoComplete="new-password" minLength={12} required value={confirm} onChange={(event) => setConfirm(event.target.value)} />
          </div>
          <p className="text-xs text-muted-foreground">Use at least 12 characters.</p>
          <Button type="submit" className="w-full" disabled={busy || password.length < 12 || password !== confirm}>{busy ? 'Updating…' : 'Reset password'}</Button>
        </form>
      )}
    </AuthShell>
  )
}

export function VerifyEmailPage() {
  const [searchParams] = useSearchParams()
  const token = searchParams.get('token') || ''
  const navigate = useNavigate()
  const [email, setEmail] = useState('')
  const [busy, setBusy] = useState(false)
  const [done, setDone] = useState(false)
  return (
    <AuthShell title="Verify your email" description="Confirm your email address or request a new verification link." footer={<Link className="text-sm text-primary underline" to="/login">Back to sign in</Link>}>
      {done ? (
        <p className="text-sm" role="status">Your email address is verified. You can now sign in.</p>
      ) : token ? (
        <form className="space-y-4" onSubmit={async (event) => {
          event.preventDefault()
          setBusy(true)
          try {
            await authApi.confirmVerification(email.trim(), token)
            setDone(true)
            toast.success('Email verified')
          } catch (error) {
            toast.error(getApiError(error))
          } finally {
            setBusy(false)
          }
        }}>
          <div className="space-y-2">
            <Label htmlFor="verify-email">Account email</Label>
            <Input id="verify-email" type="email" autoComplete="email" required value={email} onChange={(event) => setEmail(event.target.value)} />
          </div>
          <Button type="submit" className="w-full" disabled={busy || !email.trim()}>{busy ? 'Verifying…' : 'Verify email address'}</Button>
        </form>
      ) : (
        <form className="space-y-4" onSubmit={async (event) => {
          event.preventDefault()
          setBusy(true)
          try {
            await authApi.resendVerification(email.trim())
            toast.success('If that account needs verification, a new link has been sent.')
          } catch (error) {
            toast.error(getApiError(error))
          } finally {
            setBusy(false)
          }
        }}>
          <div className="space-y-2">
            <Label htmlFor="resend-email">Unverified account email</Label>
            <Input id="resend-email" type="email" autoComplete="email" required value={email} onChange={(event) => setEmail(event.target.value)} />
          </div>
          <Button type="submit" className="w-full" disabled={busy || !email.trim()}>{busy ? 'Sending…' : 'Resend verification link'}</Button>
          <Button type="button" variant="ghost" className="w-full" onClick={() => navigate('/login')}>Return to sign in</Button>
        </form>
      )}
    </AuthShell>
  )
}

export function InvitationAcceptPage() {
  const [searchParams] = useSearchParams()
  const token = searchParams.get('token') || ''
  const [username, setUsername] = useState('')
  const [fullName, setFullName] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<{ organization_id: string; role: string } | null>(null)
  return (
    <AuthShell
      title="Accept your invitation"
      description="New users create an account. Existing users only need the invitation link and can leave username and password empty."
      footer={<Link className="text-sm text-primary underline" to="/login">Go to sign in</Link>}
    >
      {!token ? (
        <p className="text-sm text-destructive" role="alert">This invitation link is incomplete. Ask an administrator for a new invitation.</p>
      ) : result ? (
        <p className="text-sm" role="status">Invitation accepted. You joined as {result.role}. Sign in with your existing account or the new credentials you chose.</p>
      ) : (
        <form className="space-y-4" onSubmit={async (event) => {
          event.preventDefault()
          setBusy(true)
          try {
            const response = await api.post('/api/v1/organizations/invitations/accept', {
              token,
              username: username.trim() || null,
              full_name: fullName.trim() || null,
              password: password || null,
            })
            setResult({ organization_id: response.data.organization_id, role: response.data.role })
          } catch (error) {
            toast.error(getApiError(error))
          } finally {
            setBusy(false)
          }
        }}>
          <p className="text-xs text-muted-foreground">Existing SentinelWatch account? Submit with no fields to link it.</p>
          <div className="space-y-2">
            <Label htmlFor="invite-username">Username (new accounts)</Label>
            <Input id="invite-username" autoComplete="username" value={username} onChange={(event) => setUsername(event.target.value)} />
          </div>
          <div className="space-y-2">
            <Label htmlFor="invite-full-name">Full name (optional)</Label>
            <Input id="invite-full-name" autoComplete="name" value={fullName} onChange={(event) => setFullName(event.target.value)} />
          </div>
          <div className="space-y-2">
            <Label htmlFor="invite-password">Password (new accounts)</Label>
            <Input id="invite-password" type="password" autoComplete="new-password" minLength={12} value={password} onChange={(event) => setPassword(event.target.value)} />
          </div>
          <Button type="submit" className="w-full" disabled={busy || (Boolean(username) && password.length < 12)}>{busy ? 'Accepting…' : 'Accept invitation'}</Button>
        </form>
      )}
    </AuthShell>
  )
}
