import React, { useEffect, useState } from 'react'
import { Bot, CheckCircle2, Radar, Shield, Users } from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { AppLayout } from '../layouts/AppLayout'
import { apiClient, extractErrorMessage } from '../services/api'
import type { PlatformSettingsState, User } from '../types'

export function SettingsPage() {
  const { isAdmin } = useAuth()
  const [settings, setSettings] = useState<PlatformSettingsState | null>(null)
  const [users, setUsers] = useState<User[]>([])

  const [zapEnabled, setZapEnabled] = useState(false)
  const [zapUrl, setZapUrl] = useState('http://localhost:8080')
  const [zapMode, setZapMode] = useState<'disabled' | 'passive_only' | 'active_isolated'>('passive_only')
  const [zapKey, setZapKey] = useState('')
  const [zapHealth, setZapHealth] = useState('')

  const [aiEnabled, setAiEnabled] = useState(false)
  const [aiProvider, setAiProvider] = useState<'none' | 'openai_compatible' | 'gemini'>('none')
  const [aiUrl, setAiUrl] = useState('')
  const [aiModel, setAiModel] = useState('gpt-4o-mini')
  const [aiKey, setAiKey] = useState('')

  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const loadAll = async () => {
    try {
      const res = await apiClient.get<PlatformSettingsState>('/settings')
      setSettings(res.data)
      setZapEnabled(res.data.zap.enabled)
      setZapUrl(res.data.zap.api_url)
      setZapMode(res.data.zap.default_mode as 'disabled' | 'passive_only' | 'active_isolated')
      setAiEnabled(res.data.ai.enabled)
      setAiProvider(res.data.ai.provider as 'none' | 'openai_compatible' | 'gemini')
      setAiUrl(res.data.ai.api_url)
      setAiModel(res.data.ai.model)

      if (isAdmin) {
        const uRes = await apiClient.get<User[]>('/auth/users')
        setUsers(uRes.data)
      }
    } catch (err) {
      setError(extractErrorMessage(err, 'Unable to load settings.'))
    }
  }

  useEffect(() => {
    void loadAll()
  }, [isAdmin])

  const saveZap = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setNotice('')
    try {
      await apiClient.put('/settings/zap', {
        enabled: zapEnabled,
        api_url: zapUrl,
        default_mode: zapMode,
        api_key: zapKey || undefined,
      })
      setZapKey('')
      setNotice('OWASP ZAP configuration saved (API key encrypted at rest).')
      await loadAll()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to save ZAP configuration.'))
    }
  }

  const testZap = async () => {
    setError('')
    setZapHealth('')
    try {
      const res = await apiClient.post<{ connected: boolean; detail: string }>('/settings/zap/test')
      setZapHealth(res.data.connected ? `Connected: ${res.data.detail}` : `Disconnected: ${res.data.detail}`)
    } catch (err) {
      setError(extractErrorMessage(err, 'ZAP connectivity test failed.'))
    }
  }

  const saveAi = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setNotice('')
    try {
      await apiClient.put('/settings/ai', {
        enabled: aiEnabled,
        provider: aiProvider,
        api_url: aiUrl,
        model: aiModel,
        api_key: aiKey || undefined,
      })
      setAiKey('')
      setNotice('AI Security Assistant configuration saved.')
      await loadAll()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to save AI configuration.'))
    }
  }

  const toggleUserRole = async (u: User) => {
    const nextRole = u.role.name === 'admin' ? 'analyst' : 'admin'
    try {
      await apiClient.patch(`/auth/users/${u.id}`, { role_name: nextRole })
      await loadAll()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to update user role.'))
    }
  }

  const toggleUserActive = async (u: User) => {
    try {
      await apiClient.patch(`/auth/users/${u.id}`, { is_active: !u.is_active })
      await loadAll()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to update user status.'))
    }
  }

  return (
    <AppLayout
      title="Platform Settings"
      subtitle="Configure OWASP ZAP integration, optional AI Security Assistant, and RBAC user management"
    >
      {error && (
        <div role="alert" className="mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      )}
      {notice && (
        <div role="status" className="mb-4 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200">
          {notice}
        </div>
      )}

      {!isAdmin && (
        <div className="mb-4 rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          Read-only view: administrator role is required to modify ZAP, AI keys, or user roles.
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* OWASP ZAP Config */}
        <section className="soc-panel p-6" aria-labelledby="zap-cfg-h">
          <div className="mb-4 flex items-center gap-2">
            <Radar className="h-5 w-5 text-blue-400" aria-hidden="true" />
            <h2 id="zap-cfg-h" className="text-base font-semibold text-white">
              OWASP ZAP Integration
            </h2>
          </div>

          <form onSubmit={saveZap} className="space-y-4 text-xs">
            <label className="flex items-center gap-2 text-slate-200">
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={zapEnabled}
                onChange={(e) => setZapEnabled(e.target.checked)}
              />
              <span>Enable OWASP ZAP REST API Integration</span>
            </label>

            <div>
              <label htmlFor="zap-url" className="block font-medium text-slate-300">
                ZAP Daemon URL
              </label>
              <input
                id="zap-url"
                disabled={!isAdmin}
                value={zapUrl}
                onChange={(e) => setZapUrl(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 disabled:opacity-60"
              />
            </div>

            <div>
              <label htmlFor="zap-def-mode" className="block font-medium text-slate-300">
                Default Scan Mode
              </label>
              <select
                id="zap-def-mode"
                disabled={!isAdmin}
                value={zapMode}
                onChange={(e) =>
                  setZapMode(e.target.value as 'disabled' | 'passive_only' | 'active_isolated')
                }
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 disabled:opacity-60"
              >
                <option value="passive_only">Passive Scan Only (Recommended Default)</option>
                <option value="active_isolated">Active Scan (Isolated Non-Prod Targets)</option>
                <option value="disabled">Disabled</option>
              </select>
            </div>

            <div>
              <label htmlFor="zap-key" className="block font-medium text-slate-300">
                ZAP API Key {settings?.zap.has_api_key ? '(Stored Encrypted)' : '(Optional)'}
              </label>
              <input
                id="zap-key"
                type="password"
                disabled={!isAdmin}
                value={zapKey}
                onChange={(e) => setZapKey(e.target.value)}
                placeholder="Enter new ZAP API key to update"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 disabled:opacity-60"
              />
            </div>

            {zapHealth && (
              <div className="rounded border border-slate-700 bg-slate-950 p-2.5 text-slate-300">
                {zapHealth}
              </div>
            )}

            {isAdmin && (
              <div className="flex flex-wrap gap-2">
                <button
                  type="submit"
                  className="rounded-lg bg-blue-600 px-4 py-2 font-semibold text-white hover:bg-blue-500"
                >
                  Save ZAP Settings
                </button>
                <button
                  type="button"
                  onClick={() => void testZap()}
                  className="rounded-lg border border-slate-700 bg-slate-900 px-4 py-2 font-medium text-slate-200 hover:bg-slate-800"
                >
                  Test Connection
                </button>
              </div>
            )}
          </form>
        </section>

        {/* Optional AI Config */}
        <section className="soc-panel p-6" aria-labelledby="ai-cfg-h">
          <div className="mb-4 flex items-center gap-2">
            <Bot className="h-5 w-5 text-violet-400" aria-hidden="true" />
            <h2 id="ai-cfg-h" className="text-base font-semibold text-white">
              Optional AI Security Assistant
            </h2>
          </div>

          <form onSubmit={saveAi} className="space-y-4 text-xs">
            <label className="flex items-center gap-2 text-slate-200">
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={aiEnabled}
                onChange={(e) => setAiEnabled(e.target.checked)}
              />
              <span>Enable External LLM Integration (Offline rule engine stays active if unchecked)</span>
            </label>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="ai-prov" className="block font-medium text-slate-300">
                  Provider
                </label>
                <select
                  id="ai-prov"
                  disabled={!isAdmin}
                  value={aiProvider}
                  onChange={(e) =>
                    setAiProvider(e.target.value as 'none' | 'openai_compatible' | 'gemini')
                  }
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 disabled:opacity-60"
                >
                  <option value="none">Offline Deterministic Only</option>
                  <option value="openai_compatible">OpenAI-Compatible Chat API</option>
                  <option value="gemini">Google Gemini REST API</option>
                </select>
              </div>

              <div>
                <label htmlFor="ai-model" className="block font-medium text-slate-300">
                  Model Name
                </label>
                <input
                  id="ai-model"
                  disabled={!isAdmin}
                  value={aiModel}
                  onChange={(e) => setAiModel(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 disabled:opacity-60"
                />
              </div>
            </div>

            <div>
              <label htmlFor="ai-url" className="block font-medium text-slate-300">
                API Endpoint URL (Optional Override)
              </label>
              <input
                id="ai-url"
                disabled={!isAdmin}
                value={aiUrl}
                onChange={(e) => setAiUrl(e.target.value)}
                placeholder="https://api.openai.com/v1/chat/completions"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 disabled:opacity-60"
              />
            </div>

            <div>
              <label htmlFor="ai-key" className="block font-medium text-slate-300">
                API Key {settings?.ai.has_api_key ? '(Stored Encrypted)' : '(Optional)'}
              </label>
              <input
                id="ai-key"
                type="password"
                disabled={!isAdmin}
                value={aiKey}
                onChange={(e) => setAiKey(e.target.value)}
                placeholder="Enter new API key (credentials always scrubbed from prompts)"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 disabled:opacity-60"
              />
            </div>

            {isAdmin && (
              <button
                type="submit"
                className="rounded-lg bg-violet-600 px-4 py-2 font-semibold text-white hover:bg-violet-500"
              >
                Save AI Settings
              </button>
            )}
          </form>
        </section>
      </div>

      {/* Admin RBAC User Management */}
      {isAdmin && (
        <section className="soc-panel mt-6 p-6" aria-labelledby="users-rbac-h">
          <div className="mb-4 flex items-center gap-2">
            <Users className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            <h2 id="users-rbac-h" className="text-base font-semibold text-white">
              User & Role-Based Access Control
            </h2>
          </div>

          <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="users-rbac-h">
            <table className="w-full text-left text-xs">
              <caption className="visually-hidden">Registered platform operators and RBAC roles</caption>
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th scope="col" className="py-2 pr-4">Username</th>
                  <th scope="col" className="py-2 pr-4">Email</th>
                  <th scope="col" className="py-2 pr-4">Role</th>
                  <th scope="col" className="py-2 pr-4">Status</th>
                  <th scope="col" className="py-2">Admin Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {users.map((u) => (
                  <tr key={u.id}>
                    <td className="py-2.5 pr-4 font-medium text-slate-100">{u.username}</td>
                    <td className="py-2.5 pr-4 text-slate-300">{u.email}</td>
                    <td className="py-2.5 pr-4">
                      <span className="inline-flex items-center gap-1 rounded bg-violet-500/15 px-2 py-0.5 uppercase text-violet-300">
                        <Shield className="h-3 w-3" aria-hidden="true" />
                        {u.role.name}
                      </span>
                    </td>
                    <td className="py-2.5 pr-4">
                      {u.is_active ? (
                        <span className="inline-flex items-center gap-1 text-emerald-300">
                          <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                          Active
                        </span>
                      ) : (
                        <span className="text-rose-400">Disabled</span>
                      )}
                    </td>
                    <td className="py-2.5 flex gap-2">
                      <button
                        type="button"
                        onClick={() => void toggleUserRole(u)}
                        className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-slate-800"
                      >
                        Switch Role
                      </button>
                      <button
                        type="button"
                        onClick={() => void toggleUserActive(u)}
                        className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-slate-800"
                      >
                        {u.is_active ? 'Deactivate' : 'Activate'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </AppLayout>
  )
}
