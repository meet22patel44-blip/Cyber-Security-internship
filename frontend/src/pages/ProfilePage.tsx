import React, { useEffect, useState } from 'react'
import { KeyRound, Laptop, ShieldCheck, Trash2 } from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { AppLayout } from '../layouts/AppLayout'
import { apiClient, extractErrorMessage } from '../services/api'
import type { SessionInfo } from '../types'
import { formatDateTime } from '../utils/formatters'

export function ProfilePage() {
  const { user, refreshUser } = useAuth()
  const [fullName, setFullName] = useState(user?.full_name || '')
  const [email, setEmail] = useState(user?.email || '')
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [sessions, setSessions] = useState<SessionInfo[]>([])
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')

  const loadSessions = async () => {
    try {
      const res = await apiClient.get<SessionInfo[]>('/auth/sessions')
      setSessions(res.data)
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    if (user) {
      setFullName(user.full_name)
      setEmail(user.email)
    }
    void loadSessions()
  }, [user])

  const handleProfileSave = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setMessage('')
    try {
      await apiClient.patch('/auth/profile', { full_name: fullName, email })
      await refreshUser()
      setMessage('Profile updated successfully.')
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to update profile.'))
    }
  }

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setMessage('')
    try {
      await apiClient.post('/auth/change-password', {
        current_password: currentPassword,
        new_password: newPassword,
      })
      setCurrentPassword('')
      setNewPassword('')
      setMessage('Password updated and other active sessions revoked.')
      await loadSessions()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to update password.'))
    }
  }

  const handleRevokeSession = async (id: number) => {
    try {
      await apiClient.delete(`/auth/sessions/${id}`)
      await loadSessions()
      setMessage('Session revoked.')
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to revoke session.'))
    }
  }

  return (
    <AppLayout title="Operator Profile & Sessions" subtitle="Manage your identity, password, and active JWT sessions">
      {error && (
        <div role="alert" className="mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      )}
      {message && (
        <div role="status" className="mb-4 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200">
          {message}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="soc-panel p-6" aria-labelledby="profile-info-h">
          <div className="mb-4 flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-blue-400" aria-hidden="true" />
            <h2 id="profile-info-h" className="text-base font-semibold text-white">
              Account Details
            </h2>
          </div>

          <form onSubmit={handleProfileSave} className="space-y-4">
            <div>
              <label htmlFor="p-username" className="block text-xs font-medium text-slate-400">
                Username
              </label>
              <input
                id="p-username"
                disabled
                value={user?.username || ''}
                className="mt-1 w-full rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2 text-sm text-slate-400"
              />
            </div>
            <div>
              <label htmlFor="p-role" className="block text-xs font-medium text-slate-400">
                Assigned RBAC Role
              </label>
              <input
                id="p-role"
                disabled
                value={user?.role?.name?.toUpperCase() || ''}
                className="mt-1 w-full rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2 text-sm text-violet-300"
              />
            </div>
            <div>
              <label htmlFor="p-fullname" className="block text-xs font-medium text-slate-300">
                Full Name
              </label>
              <input
                id="p-fullname"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="p-email" className="block text-xs font-medium text-slate-300">
                Email Address
              </label>
              <input
                id="p-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              />
            </div>
            <button
              type="submit"
              className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500"
            >
              Save Profile
            </button>
          </form>
        </section>

        <section className="soc-panel p-6" aria-labelledby="pwd-change-h">
          <div className="mb-4 flex items-center gap-2">
            <KeyRound className="h-5 w-5 text-violet-400" aria-hidden="true" />
            <h2 id="pwd-change-h" className="text-base font-semibold text-white">
              Change Password
            </h2>
          </div>

          <form onSubmit={handlePasswordChange} className="space-y-4">
            <div>
              <label htmlFor="cp-current" className="block text-xs font-medium text-slate-300">
                Current Password
              </label>
              <input
                id="cp-current"
                type="password"
                required
                autoComplete="current-password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="cp-new" className="block text-xs font-medium text-slate-300">
                New Password (min 8 chars)
              </label>
              <input
                id="cp-new"
                type="password"
                required
                minLength={8}
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              />
            </div>
            <button
              type="submit"
              className="rounded-lg bg-violet-600 px-4 py-2 text-xs font-semibold text-white hover:bg-violet-500"
            >
              Update Password
            </button>
          </form>
        </section>
      </div>

      <section className="soc-panel mt-6 p-6" aria-labelledby="sessions-h">
        <div className="mb-4 flex items-center gap-2">
          <Laptop className="h-5 w-5 text-sky-400" aria-hidden="true" />
          <h2 id="sessions-h" className="text-base font-semibold text-white">
            Session History
          </h2>
        </div>

        <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="sessions-h">
          <table className="w-full text-left text-xs">
            <caption className="visually-hidden">Active and historical user JWT sessions</caption>
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th scope="col" className="py-2 pr-4">Session Token ID</th>
                <th scope="col" className="py-2 pr-4">IP Address</th>
                <th scope="col" className="py-2 pr-4">Created</th>
                <th scope="col" className="py-2 pr-4">Expires</th>
                <th scope="col" className="py-2 pr-4">Status</th>
                <th scope="col" className="py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {sessions.map((s) => (
                <tr key={s.id}>
                  <td className="py-2.5 pr-4 font-mono text-slate-300">
                    {s.token_jti.slice(0, 12)}…
                    {s.is_current && (
                      <span className="ml-2 rounded bg-blue-500/20 px-1.5 py-0.5 text-[10px] text-blue-300">
                        Current
                      </span>
                    )}
                  </td>
                  <td className="py-2.5 pr-4 text-slate-300">{s.ip_address || '—'}</td>
                  <td className="py-2.5 pr-4 text-slate-400">{formatDateTime(s.created_at)}</td>
                  <td className="py-2.5 pr-4 text-slate-400">{formatDateTime(s.expires_at)}</td>
                  <td className="py-2.5 pr-4">
                    {s.is_revoked ? (
                      <span className="text-rose-400">Revoked</span>
                    ) : (
                      <span className="text-emerald-400">Active</span>
                    )}
                  </td>
                  <td className="py-2.5">
                    {!s.is_revoked && !s.is_current && (
                      <button
                        type="button"
                        onClick={() => void handleRevokeSession(s.id)}
                        className="inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-500/20"
                      >
                        <Trash2 className="h-3 w-3" aria-hidden="true" />
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </AppLayout>
  )
}
