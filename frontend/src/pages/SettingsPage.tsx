import { RegistrationSettings } from '@components/RegistrationSettings'
import { MailboxCode } from '@components/MailboxCode'
import { useEffect, useMemo, useState } from 'react'
import { Bell, Copy, KeyRound, Monitor, Moon, Palette, Server, Shield, Sun, User, UserPlus, Users } from 'lucide-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { toast } from 'sonner'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@components/ui/card'
import { Button } from '@components/ui/button'
import { Input } from '@components/ui/input'
import { Label } from '@components/ui/label'
import { Badge } from '@components/ui/badge'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@components/ui/tabs'

import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@components/ui/table'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@components/ui/dialog'
import { PageHeader } from '@components/PageHeader'
import { EmptyState, ErrorState, LoadingState } from '@components/ui/states'
import { useAuthStore } from '@hooks/useAuthStore'
import { useThemeStore } from '@hooks/useThemeStore'
import api, { authApi } from '@lib/api'
import { asArray, formatDateTime, getApiError } from '@lib/api-contracts'
import { NotificationPreferencesPanel } from '@components/NotificationPreferencesPanel'
import { OrganizationInvitationsPanel } from '@components/OrganizationInvitationsPanel'
import { StoragePanel } from '@components/StoragePanel'

interface OrgMembership {
  id: string
  name: string
  slug: string
  role: string
}

interface OrgMember {
  id: string
  username: string
  email: string
  full_name: string | null
  role: string
}

interface ManagedUser {
  id: string
  username: string
  email: string
  full_name: string | null
  role: string
  is_active: boolean
  mfa_enabled: boolean
  created_at: string
}

export function SettingsPage() {
  const { user } = useAuthStore()
  const checkAuth = useAuthStore((state) => state.checkAuth)
  const selectedOrganizationId = useAuthStore((state) => state.selectedOrganizationId)
  const setSelectedOrganizationId = useAuthStore((state) => state.setSelectedOrganizationId)
  const { theme, setTheme } = useThemeStore()
  const queryClient = useQueryClient()
  const [proof, setProof] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')

  const [activeTab, setActiveTab] = useState('profile')
  const [mfaSetup, setMfaSetup] = useState<{ secret: string; otpauth_url: string } | null>(null)
  const [mfaCode, setMfaCode] = useState('')
  const [passwordForm, setPasswordForm] = useState({ current: '', next: '', confirm: '' })
  const [busyAction, setBusyAction] = useState(false)
  const [profile, setProfile] = useState({ email: user?.email || '', full_name: user?.full_name || '' })
  const [createUserOpen, setCreateUserOpen] = useState(false)
  const [newUser, setNewUser] = useState({ username: '', email: '', full_name: '', password: '', role: 'viewer' })
  const [deleteTarget, setDeleteTarget] = useState<ManagedUser | null>(null)

  useEffect(() => setProfile({ email: user?.email || '', full_name: user?.full_name || '' }), [user])

  const organizationsQuery = useQuery({
    queryKey: ['organizations', 'mine'],
    queryFn: async () => asArray<OrgMembership>((await api.get('/api/v1/organizations')).data),
  })

  const activeOrganizationId = selectedOrganizationId ?? organizationsQuery.data?.[0]?.id ?? null

  const membershipRole = organizationsQuery.data?.find(org => org.id === activeOrganizationId)?.role
  const isAdmin = membershipRole === 'owner' || membershipRole === 'admin'
  useEffect(() => {
    if (!selectedOrganizationId && organizationsQuery.data?.[0]?.id) {
      setSelectedOrganizationId(organizationsQuery.data[0].id)
    }
  }, [organizationsQuery.data, selectedOrganizationId, setSelectedOrganizationId])

  const membersQuery = useQuery({
    queryKey: ['organizations', activeOrganizationId, 'members'],
    queryFn: async () => asArray<OrgMember>((await api.get(`/api/v1/organizations/${activeOrganizationId}/members`)).data),
    enabled: Boolean(isAdmin && activeOrganizationId),
  })

  const usersQuery = useQuery({
    queryKey: ['auth', 'users', activeOrganizationId],
    queryFn: async () => asArray<ManagedUser>((await api.get('/api/v1/auth/users?limit=500')).data),
    enabled: isAdmin,
  })

  const managedUsers = useMemo(() => {
    const members = new Map((membersQuery.data ?? []).map((member) => [member.id, member]))
    return (usersQuery.data ?? []).map((account) => ({
      ...account,
      role: members.get(account.id)?.role ?? account.role,
    }))
  }, [membersQuery.data, usersQuery.data])

  const changingEmail = profile.email.trim().toLowerCase() !== user?.email?.toLowerCase()
  const [confirmExisting, setConfirmExisting] = useState(false)
  const needsProof = changingEmail || confirmExisting
  const saveProfile = useMutation({
    mutationFn: () => authApi.updateProfile({ email: profile.email.trim(), ...(needsProof ? { verification_code: proof, current_password: confirmPassword } : {}), full_name: profile.full_name.trim() || null }),
    onSuccess: async () => {
      await checkAuth()
      setConfirmExisting(false)
      setConfirmPassword('')
      setProof('')
      toast.success('Profile updated')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const createUserMutation = useMutation({
    mutationFn: async () => {
      const response = await api.post('/api/v1/auth/users', {
        username: newUser.username.trim(),
        email: newUser.email.trim(),
        full_name: newUser.full_name.trim() || null,
        password: newUser.password,
      })
      const created = response.data as ManagedUser
      if (newUser.role !== 'viewer' && activeOrganizationId) {
        await api.patch(`/api/v1/organizations/${activeOrganizationId}/members/${created.id}`, { role: newUser.role })
      }
      return created
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['auth', 'users'] })
      void queryClient.invalidateQueries({ queryKey: ['organizations', activeOrganizationId, 'members'] })
      setCreateUserOpen(false)
      setNewUser({ username: '', email: '', full_name: '', password: '', role: 'viewer' })
      toast.success('User created. Share the initial password through a secure channel.')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const updateRoleMutation = useMutation({
    mutationFn: async ({ userId, role }: { userId: string; role: string }) =>
      api.patch(`/api/v1/organizations/${activeOrganizationId}/members/${userId}`, { role }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['organizations', activeOrganizationId, 'members'] })
      toast.success('Organization role updated')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const deleteUserMutation = useMutation({
    mutationFn: async (userId: string) => api.delete(`/api/v1/auth/users/${userId}`),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['auth', 'users'] })
      void queryClient.invalidateQueries({ queryKey: ['organizations', activeOrganizationId, 'members'] })
      setDeleteTarget(null)
      toast.success('User removed from the organization')
    },
    onError: (error) => toast.error(getApiError(error)),
  })

  const startMfa = async () => {
    setBusyAction(true)
    try {
      const result = await authApi.mfaSetup()
      setMfaSetup(result.data as { secret: string; otpauth_url: string })
      toast.success('Add the secret to your authenticator app, then verify a code')
    } catch (error) {
      toast.error(getApiError(error))
    } finally {
      setBusyAction(false)
    }
  }

  const verifyMfa = async () => {
    setBusyAction(true)
    try {
      await authApi.mfaVerify(mfaCode)
      setMfaSetup(null)
      setMfaCode('')
      await checkAuth()
      toast.success('Two-factor authentication enabled')
    } catch (error) {
      toast.error(getApiError(error))
    } finally {
      setBusyAction(false)
    }
  }

  const disableMfa = async () => {
    setBusyAction(true)
    try {
      await authApi.mfaDisable(mfaCode)
      setMfaSetup(null)
      setMfaCode('')
      await checkAuth()
      toast.success('Two-factor authentication disabled')
    } catch (error) {
      toast.error(getApiError(error))
    } finally {
      setBusyAction(false)
    }
  }

  const changePassword = async () => {
    if (passwordForm.next !== passwordForm.confirm) {
      toast.error('New passwords do not match')
      return
    }
    setBusyAction(true)
    try {
      await authApi.changePassword(passwordForm.current, passwordForm.next)
      setPasswordForm({ current: '', next: '', confirm: '' })
      toast.success('Password changed. Active sessions were revoked; sign in again.')
    } catch (error) {
      toast.error(getApiError(error))
    } finally {
      setBusyAction(false)
    }
  }

  const copySecret = async (secret: string) => {
    try {
      await navigator.clipboard.writeText(secret)
      toast.success('Authenticator secret copied')
    } catch {
      toast.error('Clipboard access is unavailable')
    }
  }

  return (
    <div>
      <PageHeader
        title="Settings"
        description="Manage your profile, security, workspace preferences and organization administration."
        meta={
          <>
            <span>Signed in as {user?.username}</span>
            <span aria-hidden="true">·</span>
            <span className="capitalize">Account: {user?.role} · Organization: {membershipRole ?? '—'}</span>
            <span aria-hidden="true">·</span>
            <span>Notification preferences are saved to your account</span>
          </>
        }
      />

      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="flex h-auto flex-wrap justify-start">
          <TabsTrigger value="profile"><User className="mr-2 h-4 w-4" /> Profile</TabsTrigger>
          <TabsTrigger value="security"><Shield className="mr-2 h-4 w-4" /> Security</TabsTrigger>
          <TabsTrigger value="appearance"><Palette className="mr-2 h-4 w-4" /> Appearance</TabsTrigger>
          <TabsTrigger value="notifications"><Bell className="mr-2 h-4 w-4" /> Notifications</TabsTrigger>
          <TabsTrigger value="organization"><Users className="mr-2 h-4 w-4" /> Organization</TabsTrigger>
          {isAdmin && <TabsTrigger value="admin"><Server className="mr-2 h-4 w-4" /> Administration</TabsTrigger>}
        </TabsList>

        <TabsContent value="profile">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Profile information</CardTitle>
              <CardDescription>Updates are saved to your backend account through PATCH /api/v1/auth/me.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid gap-4 md:grid-cols-2">
                <div className="space-y-2">
                  <Label htmlFor="fullName">Full name</Label>
                  <Input id="fullName" value={profile.full_name} onChange={(event) => setProfile({ ...profile, full_name: event.target.value })} />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="username">Username</Label>
                  <Input id="username" value={user?.username ?? ''} disabled />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="email">Email</Label>
                  <Input id="email" type="email" value={profile.email} onChange={(event) => setProfile({ ...profile, email: event.target.value })} required />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="role">Role</Label>
                  <Input id="role" value={user?.role ?? ''} disabled className="capitalize" />
                </div>
              </div>
              {!changingEmail && !user?.email_verified_at && (
                <Button type="button" variant="outline" onClick={() => setConfirmExisting(!confirmExisting)}>
                  {confirmExisting ? 'Cancel verification' : 'Verify existing email'}
                </Button>
              )}
              {needsProof && <>
                <MailboxCode profile email={profile.email} value={proof} onChange={setProof} />
                <Label htmlFor="confirm-email-password">Current password</Label>
                <Input type="password" id="confirm-email-password" autoComplete="current-password" value={confirmPassword} onChange={event => setConfirmPassword(event.target.value)} />
              </>}
              <Button onClick={() => saveProfile.mutate()} disabled={saveProfile.isPending || !profile.email.trim() || (needsProof && (!proof || !confirmPassword))}>
                {saveProfile.isPending ? 'Saving…' : 'Save changes'}
              </Button>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="security" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Two-factor authentication</CardTitle>
              <CardDescription>
                {user?.mfa_enabled ? 'MFA is enabled for this account.' : 'MFA is not enabled for this account.'}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {!mfaSetup && (
                <Button variant={user?.mfa_enabled ? 'destructive' : 'default'} disabled={busyAction} onClick={() => (user?.mfa_enabled ? setMfaSetup({ secret: '', otpauth_url: '' }) : void startMfa())}>
                  <KeyRound className="mr-2 h-4 w-4" />
                  {user?.mfa_enabled ? 'Disable two-factor authentication' : 'Set up two-factor authentication'}
                </Button>
              )}
              {mfaSetup && (
                <div className="space-y-3 rounded-md border p-4">
                  <p className="text-sm">
                    {user?.mfa_enabled
                      ? 'Enter a current authenticator code to disable MFA.'
                      : 'Add this secret to an authenticator app, then enter the current six-digit code.'}
                  </p>
                  {mfaSetup.secret && (
                    <div className="space-y-2">
                      <Label>Authenticator secret</Label>
                      <div className="flex gap-2">
                        <Input readOnly value={mfaSetup.secret} className="font-mono text-xs" onFocus={(event) => event.target.select()} />
                        <Button type="button" variant="outline" size="icon" onClick={() => void copySecret(mfaSetup.secret)}>
                          <Copy className="h-4 w-4" />
                          <span className="sr-only">Copy secret</span>
                        </Button>
                      </div>
                      {mfaSetup.otpauth_url && (
                        <a className="text-sm text-primary underline" href={mfaSetup.otpauth_url}>
                          Open authenticator enrollment link
                        </a>
                      )}
                    </div>
                  )}
                  <div className="flex flex-col gap-2 sm:flex-row">
                    <Input aria-label="Authenticator code" inputMode="numeric" maxLength={6} placeholder="6-digit code" value={mfaCode} onChange={(event) => setMfaCode(event.target.value.replace(/\D/g, ''))} className="sm:max-w-44" />
                    <Button disabled={busyAction || mfaCode.length !== 6} onClick={() => void (user?.mfa_enabled ? disableMfa() : verifyMfa())}>
                      {user?.mfa_enabled ? 'Verify and disable' : 'Verify and enable'}
                    </Button>
                    <Button variant="ghost" onClick={() => { setMfaSetup(null); setMfaCode('') }}>Cancel</Button>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">Change password</CardTitle>
              <CardDescription>Changing your password revokes existing sessions. You will need to sign in again.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="space-y-2">
                <Label htmlFor="current-password">Current password</Label>
                <Input id="current-password" type="password" autoComplete="current-password" value={passwordForm.current} onChange={(event) => setPasswordForm({ ...passwordForm, current: event.target.value })} />
              </div>
              <div className="grid gap-3 md:grid-cols-2">
                <div className="space-y-2">
                  <Label htmlFor="new-password">New password</Label>
                  <Input id="new-password" type="password" autoComplete="new-password" minLength={12} value={passwordForm.next} onChange={(event) => setPasswordForm({ ...passwordForm, next: event.target.value })} />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="confirm-password">Confirm new password</Label>
                  <Input id="confirm-password" type="password" autoComplete="new-password" minLength={12} value={passwordForm.confirm} onChange={(event) => setPasswordForm({ ...passwordForm, confirm: event.target.value })} />
                </div>
              </div>
              <p className="text-xs text-muted-foreground">Minimum 12 characters. The backend enforces password policy and revokes active sessions.</p>
              <Button disabled={busyAction || !passwordForm.current || passwordForm.next.length < 12 || passwordForm.next !== passwordForm.confirm} onClick={() => void changePassword()}>
                {busyAction ? 'Updating…' : 'Update password'}
              </Button>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">API access</CardTitle>
              <CardDescription>No API-key management endpoint is exposed by this backend. Use short-lived user sessions or enrollment tokens instead.</CardDescription>
            </CardHeader>
            <CardContent>
              <Button variant="outline" asChild>
                <Link to="/enrollment-tokens">Manage enrollment tokens</Link>
              </Button>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="appearance">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Theme</CardTitle>
              <CardDescription>Stored locally in this browser. The SOC interface defaults to dark mode.</CardDescription>
            </CardHeader>
            <CardContent className="grid gap-3 sm:grid-cols-3">
              {[
                { value: 'dark', label: 'Dark', description: 'Charcoal SOC theme', icon: Moon },
                { value: 'light', label: 'Light', description: 'Light workspace', icon: Sun },
                { value: 'system', label: 'System', description: 'Match OS preference', icon: Monitor },
              ].map((option) => (
                <button
                  key={option.value}
                  type="button"
                  onClick={() => setTheme(option.value as 'dark' | 'light' | 'system')}
                  className={`rounded-lg border p-4 text-left transition-colors hover:border-primary/60 ${theme === option.value ? 'border-primary bg-primary/5' : 'border-border'}`}
                >
                  <option.icon className="mb-3 h-5 w-5 text-primary" />
                  <p className="font-medium">{option.label}</p>
                  <p className="text-xs text-muted-foreground">{option.description}</p>
                  {theme === option.value && <Badge className="badge-info mt-3">Selected</Badge>}
                </button>
              ))}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="notifications">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Notification preferences</CardTitle>
              <CardDescription>
                Preferences are stored by the backend per account and organization. Email delivery requires organization policy and server email configuration.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <NotificationPreferencesPanel />
              <Button variant="outline" asChild>
                <Link to="/notifications">Open notification center and delivery history</Link>
              </Button>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="organization">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Organization membership</CardTitle>
              <CardDescription>Your account's organization memberships and the workspace used for API requests.</CardDescription>
            </CardHeader>
            <CardContent>
              {organizationsQuery.isLoading ? (
                <LoadingState label="Loading organizations…" />
              ) : organizationsQuery.isError ? (
                <ErrorState message={getApiError(organizationsQuery.error)} onRetry={() => void organizationsQuery.refetch()} />
              ) : (organizationsQuery.data ?? []).length === 0 ? (
                <EmptyState title="No organization memberships" description="Your account is not a member of an organization. Contact an administrator." />
              ) : (
                <div className="space-y-2">
                  {(organizationsQuery.data ?? []).map((organization) => (
                    <div key={organization.id} className="flex flex-col gap-2 rounded-md border p-4 sm:flex-row sm:items-center sm:justify-between">
                      <div>
                        <p className="font-medium">{organization.name}</p>
                        <p className="font-mono text-xs text-muted-foreground">{organization.slug} · {organization.role}</p>
                      </div>
                      <Button
                        variant={activeOrganizationId === organization.id ? 'default' : 'outline'}
                        size="sm"
                        onClick={() => {
                          setSelectedOrganizationId(organization.id)
                          void queryClient.invalidateQueries()
                          toast.success(`Active organization set to ${organization.name}`)
                        }}
                      >
                        {activeOrganizationId === organization.id ? 'Active workspace' : 'Use this workspace'}
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>

          {isAdmin && activeOrganizationId && (
            <Card className="mt-4">
              <CardHeader>
                <CardTitle className="text-base">Invitations</CardTitle>
                <CardDescription>Invite users by email. Invitations expire, can be resent, and can be revoked before acceptance.</CardDescription>
              </CardHeader>
              <CardContent>
                <OrganizationInvitationsPanel organizationId={activeOrganizationId} />
              </CardContent>
            </Card>
          )}
        </TabsContent>

        {isAdmin && (
          <TabsContent value="admin" className="space-y-4">
            {user?.can_manage_registration && <RegistrationSettings userId={user.id} />}
            <Card>
              <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <CardTitle className="text-base">User management</CardTitle>
                  <CardDescription>Manage organization roles. Administrators cannot delete their own account.</CardDescription>
                </div>
                {user?.managed_creation_enabled && <Button onClick={() => setCreateUserOpen(true)} disabled={!activeOrganizationId}>
                  <UserPlus className="mr-2 h-4 w-4" /> Add user
                </Button>}
              </CardHeader>
              <CardContent>
                {usersQuery.isLoading || membersQuery.isLoading ? (
                  <LoadingState label="Loading users…" />
                ) : usersQuery.isError ? (
                  <ErrorState message={getApiError(usersQuery.error)} onRetry={() => void usersQuery.refetch()} />
                ) : managedUsers.length === 0 ? (
                  <EmptyState title="No users found" description="Create an account to grant access to this organization." />
                ) : (
                  <div className="table-container">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>User</TableHead>
                          <TableHead>Email</TableHead>
                          <TableHead>Role</TableHead>
                          <TableHead>MFA</TableHead>
                          <TableHead>Created</TableHead>
                          <TableHead className="text-right">Actions</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {managedUsers.map((account) => (
                          <TableRow key={account.id}>
                            <TableCell>
                              <p className="font-medium">{account.username}</p>
                              {account.full_name && <p className="text-xs text-muted-foreground">{account.full_name}</p>}
                            </TableCell>
                            <TableCell className="text-sm">{account.email}</TableCell>
                            <TableCell>
                              <Select value={account.role} onValueChange={(role) => updateRoleMutation.mutate({ userId: account.id, role })} disabled={account.id === user?.id || updateRoleMutation.isPending}>
                                <SelectTrigger className="w-32" aria-label={`Role for ${account.username}`}><SelectValue /></SelectTrigger>
                                <SelectContent>
                                  {['admin', 'analyst', 'viewer'].map((role) => (
                                    <SelectItem key={role} value={role} className="capitalize">{role}</SelectItem>
                                  ))}
                                </SelectContent>
                              </Select>
                            </TableCell>
                            <TableCell>{account.mfa_enabled ? <Badge className="badge-success">Enabled</Badge> : <Badge className="badge-stale">Off</Badge>}</TableCell>
                            <TableCell className="text-sm text-muted-foreground">{formatDateTime(account.created_at)}</TableCell>
                            <TableCell className="text-right">
                              <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive" disabled={account.id === user?.id} onClick={() => setDeleteTarget(account)}>
                                Remove
                              </Button>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                )}
                <p className="mt-4 text-xs text-muted-foreground">
                  New accounts are created through POST /api/v1/auth/users and default to the viewer role. If you select analyst or admin, the
                  organization membership role is then updated through the organizations API. The backend does not expose its role catalogue, so
                  this flow does not depend on internal role IDs.
                </p>
              </CardContent>
            </Card>

            <StoragePanel isAdmin={isAdmin} />

            <Card>
              <CardHeader>
                <CardTitle className="text-base">Agent enrollment</CardTitle>
                <CardDescription>Create and revoke organization-scoped tokens for Windows agent enrollment.</CardDescription>
              </CardHeader>
              <CardContent>
                <Button variant="outline" asChild>
                  <Link to="/enrollment-tokens">Open enrollment tokens</Link>
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-base">System configuration</CardTitle>
                <CardDescription>
                  The backend does not expose a general system-configuration API. Runtime configuration is managed through backend environment
                  variables and deployment configuration, not from this browser interface.
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-wrap gap-2">
                <Button variant="outline" asChild><Link to="/audit">Review audit log</Link></Button>
                <Button variant="outline" asChild><Link to="/rules">Review detection rules</Link></Button>
                <Button variant="outline" asChild><Link to="/endpoints">Review endpoints</Link></Button>
              </CardContent>
            </Card>
          </TabsContent>
        )}
      </Tabs>

      {/* Create user */}
      <Dialog open={createUserOpen} onOpenChange={setCreateUserOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>Create user</DialogTitle>
            <DialogDescription>Creates a backend account and adds it to the active organization.</DialogDescription>
          </DialogHeader>
          <form
            onSubmit={(event) => {
              event.preventDefault()
              createUserMutation.mutate()
            }}
          >
            <div className="grid gap-4 py-2 sm:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="new-username">Username</Label>
                <Input id="new-username" value={newUser.username} onChange={(event) => setNewUser({ ...newUser, username: event.target.value })} required autoComplete="off" />
              </div>
              <div className="space-y-2">
                <Label htmlFor="new-email">Email</Label>
                <Input id="new-email" type="email" value={newUser.email} onChange={(event) => setNewUser({ ...newUser, email: event.target.value })} required autoComplete="off" />
              </div>
              <div className="space-y-2">
                <Label htmlFor="new-fullname">Full name</Label>
                <Input id="new-fullname" value={newUser.full_name} onChange={(event) => setNewUser({ ...newUser, full_name: event.target.value })} />
              </div>
              <div className="space-y-2">
                <Label htmlFor="new-role">Organization role</Label>
                <Select value={newUser.role} onValueChange={(role) => setNewUser({ ...newUser, role })}>
                  <SelectTrigger id="new-role"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {['viewer', 'analyst', 'admin'].map((role) => (
                      <SelectItem key={role} value={role} className="capitalize">{role}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2 sm:col-span-2">
                <Label htmlFor="new-password-admin">Initial password</Label>
                <Input id="new-password-admin" type="password" autoComplete="new-password" minLength={12} value={newUser.password} onChange={(event) => setNewUser({ ...newUser, password: event.target.value })} required />
                <p className="text-xs text-muted-foreground">Minimum 12 characters. Share it through a secure channel and ask the user to change it.</p>
              </div>
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setCreateUserOpen(false)}>Cancel</Button>
              <Button type="submit" disabled={createUserMutation.isPending || !newUser.username.trim() || !newUser.email.trim() || newUser.password.length < 12}>
                {createUserMutation.isPending ? 'Creating…' : 'Create user'}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Remove user confirmation */}
      <Dialog open={Boolean(deleteTarget)} onOpenChange={(open) => !open && setDeleteTarget(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Remove user</DialogTitle>
            <DialogDescription>
              Remove <span className="font-medium">{deleteTarget?.username}</span> from this organization? If they belong to no other organization,
              the backend marks their account inactive. This action cannot be undone from this screen.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>Cancel</Button>
            <Button variant="destructive" onClick={() => deleteTarget && deleteUserMutation.mutate(deleteTarget.id)} disabled={deleteUserMutation.isPending}>
              {deleteUserMutation.isPending ? 'Removing…' : 'Remove user'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}

export default SettingsPage