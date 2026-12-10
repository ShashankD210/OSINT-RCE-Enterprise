import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '../hooks/api'
import { User, Bell, Shield, Key, Moon, Save } from 'lucide-react'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/Card'
import { Label } from '../components/ui/Label'
import { Switch } from '../components/ui/Switch'
import { Separator } from '../components/ui/Separator'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../components/ui/Tabs'
import { useAuth } from '../hooks/useAuth'
import toast from 'react-hot-toast'

export function Settings() {
  const { user, refreshUser } = useAuth()
  const queryClient = useQueryClient()

  const [profile, setProfile] = useState({
    full_name: user?.full_name || '',
    email: user?.email || '',
  })

  const [notifications, setNotifications] = useState({
    email_alerts: true,
    scan_complete: true,
    vuln_found: true,
    weekly_report: false,
  })

  const [security, setSecurity] = useState({
    mfa_enabled: user?.mfa_enabled || false,
    session_timeout: 30,
  })

  const [darkMode, setDarkMode] = useState(false)

  const updateProfileMutation = useMutation({
    mutationFn: (data: typeof profile) => api.patch('/auth/me', data),
    onSuccess: () => {
      toast.success('Profile updated')
      refreshUser()
    },
    onError: (error: any) => toast.error(error.response?.data?.error || 'Failed to update profile'),
  })

  const changePasswordMutation = useMutation({
    mutationFn: (data: { current_password: string; new_password: string }) => api.post('/auth/change-password', data),
    onSuccess: () => {
      toast.success('Password changed')
      setPasswordForm({ current_password: '', new_password: '', confirm_password: '' })
    },
    onError: (error: any) => toast.error(error.response?.data?.error || 'Failed to change password'),
  })

  const [passwordForm, setPasswordForm] = useState({
    current_password: '',
    new_password: '',
    confirm_password: '',
  })

  const handleProfileSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    updateProfileMutation.mutate(profile)
  }

  const handlePasswordSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (passwordForm.new_password !== passwordForm.confirm_password) {
      toast.error('Passwords do not match')
      return
    }
    if (passwordForm.new_password.length < 12) {
      toast.error('Password must be at least 12 characters')
      return
    }
    changePasswordMutation.mutate({
      current_password: passwordForm.current_password,
      new_password: passwordForm.new_password,
    })
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-3xl font-bold tracking-tight">Settings</h1>
        <p className="text-muted-foreground mt-1">Manage your account settings and preferences</p>
      </div>

      <Tabs defaultValue="profile" className="w-full">
        <TabsList className="grid w-full grid-cols-4">
          <TabsTrigger value="profile"><User className="h-4 w-4 mr-2" /> Profile</TabsTrigger>
          <TabsTrigger value="notifications"><Bell className="h-4 w-4 mr-2" /> Notifications</TabsTrigger>
          <TabsTrigger value="security"><Shield className="h-4 w-4 mr-2" /> Security</TabsTrigger>
          <TabsTrigger value="appearance"><Moon className="h-4 w-4 mr-2" /> Appearance</TabsTrigger>
        </TabsList>

        <TabsContent value="profile" className="space-y-6 mt-4">
          <Card>
            <CardHeader>
              <CardTitle>Profile Information</CardTitle>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleProfileSubmit} className="space-y-4 max-w-md">
                <div className="grid gap-4 md:grid-cols-2">
                  <div className="space-y-2">
                    <Label htmlFor="full_name">Full Name</Label>
                    <Input
                      id="full_name"
                      value={profile.full_name}
                      onChange={(e) => setProfile({...profile, full_name: e.target.value})}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="email">Email</Label>
                    <Input
                      id="email"
                      type="email"
                      value={profile.email}
                      onChange={(e) => setProfile({...profile, email: e.target.value})}
                      disabled
                    />
                  </div>
                </div>
                <Button type="submit" loading={updateProfileMutation.isPending}>
                  <Save className="h-4 w-4 mr-2" /> Save Changes
                </Button>
              </form>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Change Password</CardTitle>
            </CardHeader>
            <CardContent>
              <form onSubmit={handlePasswordSubmit} className="space-y-4 max-w-md">
                <div className="space-y-2">
                  <Label htmlFor="current_password">Current Password</Label>
                  <Input
                    id="current_password"
                    type="password"
                    value={passwordForm.current_password}
                    onChange={(e) => setPasswordForm({...passwordForm, current_password: e.target.value})}
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="new_password">New Password</Label>
                  <Input
                    id="new_password"
                    type="password"
                    value={passwordForm.new_password}
                    onChange={(e) => setPasswordForm({...passwordForm, new_password: e.target.value})}
                    required
                    minLength={12}
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="confirm_password">Confirm New Password</Label>
                  <Input
                    id="confirm_password"
                    type="password"
                    value={passwordForm.confirm_password}
                    onChange={(e) => setPasswordForm({...passwordForm, confirm_password: e.target.value})}
                    required
                  />
                </div>
                <Button type="submit" loading={changePasswordMutation.isPending}>
                  <Key className="h-4 w-4 mr-2" /> Change Password
                </Button>
              </form>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="notifications" className="space-y-6 mt-4">
          <Card>
            <CardHeader>
              <CardTitle>Email Notifications</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <NotificationToggle
                label="Security Alerts"
                description="Receive emails for critical security findings"
                checked={notifications.email_alerts}
                onChange={(checked) => setNotifications({...notifications, email_alerts: checked})}
              />
              <NotificationToggle
                label="Scan Completion"
                description="Get notified when scans finish"
                checked={notifications.scan_complete}
                onChange={(checked) => setNotifications({...notifications, scan_complete: checked})}
              />
              <NotificationToggle
                label="New Vulnerabilities"
                description="Alert when new vulnerabilities are found on your assets"
                checked={notifications.vuln_found}
                onChange={(checked) => setNotifications({...notifications, vuln_found: checked})}
              />
              <NotificationToggle
                label="Weekly Report"
                description="Receive a weekly summary of your security posture"
                checked={notifications.weekly_report}
                onChange={(checked) => setNotifications({...notifications, weekly_report: checked})}
              />
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="security" className="space-y-6 mt-4">
          <Card>
            <CardHeader>
              <CardTitle>Multi-Factor Authentication</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-medium">Two-Factor Authentication</p>
                  <p className="text-sm text-muted-foreground">Add an extra layer of security to your account</p>
                </div>
                <Switch
                  checked={security.mfa_enabled}
                  onCheckedChange={(checked) => setSecurity({...security, mfa_enabled: checked})}
                  disabled={!user}
                />
              </div>
              {security.mfa_enabled && (
                <Button variant="outline" size="sm"><Key className="h-4 w-4 mr-2" /> View Backup Codes</Button>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Session Settings</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="session_timeout">Session Timeout (minutes)</Label>
                <Input
                  id="session_timeout"
                  type="number"
                  value={security.session_timeout}
                  onChange={(e) => setSecurity({...security, session_timeout: parseInt(e.target.value)})}
                  min={5}
                  max={480}
                />
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="appearance" className="space-y-6 mt-4">
          <Card>
            <CardHeader>
              <CardTitle>Theme</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-medium">Dark Mode</p>
                  <p className="text-sm text-muted-foreground">Switch between light and dark theme</p>
                </div>
                <Switch
                  checked={darkMode}
                  onCheckedChange={(checked) => {
                    setDarkMode(checked)
                    document.documentElement.classList.toggle('dark', checked)
                    localStorage.setItem('darkMode', checked.toString())
                  }}
                />
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  )
}

function NotificationToggle({ label, description, checked, onChange }: { label: string; description: string; checked: boolean; onChange: (checked: boolean) => void }) {
  return (
    <div className="flex items-center justify-between">
      <div>
        <p className="font-medium">{label}</p>
        <p className="text-sm text-muted-foreground">{description}</p>
      </div>
      <Switch checked={checked} onCheckedChange={onChange} />
    </div>
  )
}