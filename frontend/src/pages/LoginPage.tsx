import { MailboxCode } from '@components/MailboxCode'
import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Shield, Loader2, Eye, EyeOff } from 'lucide-react'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { toast } from 'sonner'
import { useAuthStore } from '@hooks/useAuthStore'
import api, { authApi } from '@lib/api'
import { describeApiError } from '@lib/apiError'
import { Button } from '@components/ui/button'
import { Input } from '@components/ui/input'
import { Label } from '@components/ui/label'
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@components/ui/card'

const loginSchema = z.object({
  username: z.string().min(1, 'Username is required'),
  password: z.string().min(1, 'Password is required'),
  mfaCode: z.string().optional(),
})

const registrationSchema = z.object({
  username: z.string().min(3, 'Use at least 3 characters').max(64).regex(/^[A-Za-z0-9_.-]+$/, 'Use letters, numbers, dots, dashes, or underscores'),
  email: z.string().email('Enter a valid email address'),
  fullName: z.string().max(255).optional(),
  password: z.string().min(12, 'Use at least 12 characters').max(128),
})

type LoginForm = z.infer<typeof loginSchema>
type RegistrationForm = z.infer<typeof registrationSchema>

export function LoginPage() {
  const navigate = useNavigate()
  const { login, isLoading } = useAuthStore()
  const [showPassword, setShowPassword] = useState(false)
  const [showMFA, setShowMFA] = useState(false)
  const [isSigningUp, setIsSigningUp] = useState(false)
  const [mode, setMode] = useState<'signin' | 'signup'>('signin')

  const policy = useQuery({
    queryKey: ['registration-status'],
    queryFn: async () => {
      const { data } = await api.get('/api/v1/auth/register/status', { timeout: 8000 })
      if (!['open', 'closed', 'unavailable'].includes(data?.status)) throw new Error('Unknown registration policy')
      return data.status as 'open' | 'closed' | 'unavailable'
    },
    retry: false,
    staleTime: 0,
    gcTime: 0,
    refetchOnWindowFocus: false,
  })
  const registrationOpen = !policy.isError && policy.data === 'open'
  const [code, setCode] = useState('')
  const loginForm = useForm<LoginForm>({
    resolver: zodResolver(loginSchema),
    defaultValues: { username: '', password: '', mfaCode: '' },
  })
  const registrationForm = useForm<RegistrationForm>({
    resolver: zodResolver(registrationSchema),
    defaultValues: { username: '', email: '', fullName: '', password: '' },
  })

  const refreshPolicy = async () => {
    const updated = await policy.refetch()
    // A temporary queue failure may leave an earlier code valid.
    if (!updated.isError && updated.data === 'open') return
    setMode('signin')
    setShowPassword(false)
    setCode('')
    registrationForm.reset()
  }

  const onLogin = async (data: LoginForm) => {
    try {
      await login(data.username, data.password, data.mfaCode || undefined)
      toast.success('Welcome back!')
      navigate('/')
    } catch (error: unknown) {
      const axiosError = error as { response?: { status?: number; data?: { detail?: string; mfa_required?: boolean } } }
      if (axiosError.response?.data?.mfa_required) {
        setShowMFA(true)
        toast.info('MFA code required')
      } else {
        const detail = axiosError.response?.data?.detail
        const status = axiosError.response?.status
        if (typeof detail === 'string' && detail) {
          toast.error(detail)
        } else if (!axiosError.response || status === 502 || status === 503 || status === 504) {
          toast.error('The SentinelWatch API is not reachable yet. It may still be starting. Wait a moment and try again.')
        } else {
          toast.error(describeApiError(error).message)
        }
      }
    }
  }

  const onRegister = async (data: RegistrationForm) => {
    if (!registrationOpen || !code.trim()) return
    setIsSigningUp(true)
    try {
      await authApi.register({
        username: data.username,
        email: data.email,
        full_name: data.fullName?.trim() || undefined,
        password: data.password,
        verification_code: code,
      })
      setShowPassword(false)
      loginForm.setValue('username', data.username)
      loginForm.setValue('password', '')
      loginForm.setValue('mfaCode', '')
      setShowMFA(false)
      registrationForm.reset()
      setCode('')
      setMode('signin')
      toast.success('Account created. Sign in with your new credentials.')
    } catch (error: unknown) {
      const axiosError = error as { response?: { status?: number; data?: { detail?: string } } }
      if ([403, 503].includes(axiosError.response?.status ?? 0)) void refreshPolicy()
      const detail = axiosError.response?.data?.detail
      toast.error(typeof detail === 'string' ? detail : 'Check the form and try again.')
    } finally {
      setIsSigningUp(false)
    }
  }

  const signupEmail = registrationForm.watch('email')
  const busy = isLoading || isSigningUp
  const registrationErrors = registrationForm.formState.errors

  return (
    <div className="flex min-h-screen items-center justify-center bg-muted/50 px-4">
      <Card className="w-full max-w-md">
        <CardHeader className="text-center">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-xl bg-primary/10">
            <Shield className="h-7 w-7 text-primary" />
          </div>
          <CardTitle className="text-2xl">
            {mode === 'signin' ? 'Sign in to SentinelWatch' : 'Create your SentinelWatch account'}
          </CardTitle>
          <CardDescription>
            {mode === 'signin'
              ? 'Enter your credentials to access the SOC dashboard'
              : 'Create an analyst account to access the SOC dashboard'}
          </CardDescription>
        </CardHeader>

        <CardContent>
          {mode === 'signin' ? (
            <form key={mode} id="auth-form" onSubmit={loginForm.handleSubmit(onLogin)} className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="username">Username</Label>
                <Input id="username" autoComplete="username" placeholder="Enter your username" {...loginForm.register('username')} disabled={busy} aria-invalid={!!loginForm.formState.errors.username} />
                {loginForm.formState.errors.username && <p className="text-sm text-destructive">{loginForm.formState.errors.username.message}</p>}
              </div>

              <div className="space-y-2">
                <Label htmlFor="password">Password</Label>
                <div className="relative">
                  <Input id="password" type={showPassword ? 'text' : 'password'} autoComplete="current-password" placeholder="Enter your password" {...loginForm.register('password')} disabled={busy} aria-invalid={!!loginForm.formState.errors.password} />
                  <button type="button" onClick={() => setShowPassword(!showPassword)} className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground" aria-label={showPassword ? 'Hide password' : 'Show password'}>
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
                {loginForm.formState.errors.password && <p className="text-sm text-destructive">{loginForm.formState.errors.password.message}</p>}
              </div>

              <div className="text-right">
                <Link to="/forgot-password" className="text-xs text-primary underline-offset-4 hover:underline">Forgot password?</Link>
              </div>

              {showMFA && (
                <div className="space-y-2">
                  <Label htmlFor="mfaCode">MFA Code</Label>
                  <Input id="mfaCode" type="text" placeholder="Enter 6-digit code" maxLength={6} {...loginForm.register('mfaCode')} disabled={busy} autoComplete="one-time-code" aria-invalid={!!loginForm.formState.errors.mfaCode} />
                </div>
              )}
            </form>
          ) : (
            <form key={mode} id="auth-form" onSubmit={registrationForm.handleSubmit(onRegister)} className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="signup-username">Username</Label>
                <Input id="signup-username" autoComplete="username" placeholder="Choose a username" {...registrationForm.register('username')} disabled={busy} aria-invalid={!!registrationErrors.username} />
                {registrationErrors.username && <p className="text-sm text-destructive">{registrationErrors.username.message}</p>}
              </div>
              <div className="space-y-2">
                <Label htmlFor="signup-email">Email</Label>
                <Input id="signup-email" type="email" autoComplete="email" placeholder="you@example.com" {...registrationForm.register('email', { onChange: () => setCode('') })} disabled={busy} aria-invalid={!!registrationErrors.email} />
                {registrationErrors.email && <p className="text-sm text-destructive">{registrationErrors.email.message}</p>}
              </div>
              <div className="space-y-2">
                <Label htmlFor="signup-full-name">Full name (optional)</Label>
                <Input id="signup-full-name" autoComplete="name" placeholder="Your name" {...registrationForm.register('fullName')} disabled={busy} />
              </div>
              <div className="space-y-2">
                <Label htmlFor="signup-password">Password</Label>
                <div className="relative">
                  <Input id="signup-password" type={showPassword ? 'text' : 'password'} autoComplete="new-password" placeholder="At least 12 characters" {...registrationForm.register('password')} disabled={busy} aria-invalid={!!registrationErrors.password} />
                  <button type="button" onClick={() => setShowPassword(!showPassword)} className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground" aria-label={showPassword ? 'Hide password' : 'Show password'}>
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
                <p className="text-xs text-muted-foreground">Use a unique passphrase of 12–128 characters. Avoid common passwords and account details.</p>
                {registrationErrors.password && <p className="text-sm text-destructive">{registrationErrors.password.message}</p>}
              </div>
              <MailboxCode key={signupEmail} email={signupEmail} value={code} onChange={setCode}
                onUnavailable={refreshPolicy} disabled={busy} />
              <p className="text-xs text-muted-foreground">You will own a new organization with an analyst account. Request a code only for your own email address.</p>
            </form>
          )}
        </CardContent>

        <CardFooter className="flex flex-col space-y-4">
          <Button type="submit" className="w-full" form="auth-form" disabled={busy || (mode === 'signup' && (!registrationOpen || !code))}>
            {busy ? <><Loader2 className="mr-2 h-4 w-4 animate-spin" />{mode === 'signin' ? 'Signing in...' : 'Creating account...'}</> : mode === 'signin' ? 'Sign in' : 'Create account'}
          </Button>
          {mode === 'signup' || registrationOpen ? (
            <p className="text-center text-sm text-muted-foreground">
              {mode === 'signin' ? 'New to SentinelWatch? ' : 'Already have an account? '}
              <button type="button" className="font-medium text-primary hover:underline" onClick={() => {
                if (mode === 'signup') {
                  registrationForm.reset()
                  setCode('')
                }
                setShowPassword(false)
                setMode(mode === 'signin' ? 'signup' : 'signin')
              }} disabled={busy}>
                {mode === 'signin' ? 'Create an account' : 'Sign in'}
              </button>
            </p>
          ) : (
            <p className="text-center text-sm text-muted-foreground" role="status">
              {policy.isFetching ? 'Checking registration…' : policy.isError ? 'Unable to check registration.'
                : policy.data === 'closed' ? 'Registration is closed. Contact your administrator for access.'
                : 'Email verification is temporarily unavailable.'}
              {!policy.isFetching && <button type="button" className="ml-2 font-medium text-primary hover:underline"
                onClick={() => void policy.refetch()}>Check again</button>}
            </p>
          )}
        </CardFooter>
      </Card>
    </div>
  )
}
