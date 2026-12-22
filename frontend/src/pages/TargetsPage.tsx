import React, { useEffect, useState } from 'react'
import {
  CheckCircle2,
  Edit3,
  FileUp,
  History,
  KeyRound,
  Plus,
  Power,
  ShieldCheck,
  Trash2,
} from 'lucide-react'
import { ModalDialog } from '../components/ModalDialog'
import { AppLayout } from '../layouts/AppLayout'
import { apiClient, extractErrorMessage } from '../services/api'
import type { ApiTarget } from '../types'
import { formatDateTime, scoreColorClass } from '../utils/formatters'

interface TargetFormState {
  name: string
  base_url: string
  description: string
  environment: 'development' | 'staging' | 'production'
  auth_type: 'none' | 'bearer_jwt' | 'api_key' | 'basic' | 'oauth2'
  openapi_url: string
  openapi_spec_raw: string
  authorized_scope: string
  allowed_domains: string
  ownership_attested: boolean
  allow_local_lab: boolean
  primary_label: string
  primary_header: string
  primary_prefix: string
  primary_token: string
  primary_role: string
  secondary_label: string
  secondary_header: string
  secondary_prefix: string
  secondary_token: string
  secondary_role: string
  expired_test_token: string
  test_resource_paths: string
  admin_test_paths: string
}

const DEFAULT_FORM: TargetFormState = {
  name: '',
  base_url: '',
  description: '',
  environment: 'development',
  auth_type: 'bearer_jwt',
  openapi_url: '',
  openapi_spec_raw: '',
  authorized_scope: '',
  allowed_domains: '',
  ownership_attested: false,
  allow_local_lab: false,
  primary_label: 'Test User A',
  primary_header: 'Authorization',
  primary_prefix: 'Bearer',
  primary_token: '',
  primary_role: 'user',
  secondary_label: 'Test User B',
  secondary_header: 'Authorization',
  secondary_prefix: 'Bearer',
  secondary_token: '',
  secondary_role: 'user',
  expired_test_token: '',
  test_resource_paths: '',
  admin_test_paths: '',
}

export function TargetsPage() {
  const [targets, setTargets] = useState<ApiTarget[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [modalOpen, setModalOpen] = useState(false)
  const [editingTarget, setEditingTarget] = useState<ApiTarget | null>(null)
  const [form, setForm] = useState<TargetFormState>(DEFAULT_FORM)
  const [submitting, setSubmitting] = useState(false)

  const [historyOpen, setHistoryOpen] = useState(false)
  const [historyTarget, setHistoryTarget] = useState<ApiTarget | null>(null)
  const [targetScans, setTargetScans] = useState<Array<Record<string, unknown>>>([])

  const loadTargets = async () => {
    setLoading(true)
    try {
      const res = await apiClient.get<ApiTarget[]>('/targets')
      setTargets(res.data)
    } catch (err) {
      setError(extractErrorMessage(err, 'Unable to load API targets.'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void loadTargets()
  }, [])

  const openCreateModal = () => {
    setEditingTarget(null)
    setForm(DEFAULT_FORM)
    setModalOpen(true)
  }

  const openEditModal = (t: ApiTarget) => {
    setEditingTarget(t)
    setForm({
      name: t.name,
      base_url: t.base_url,
      description: t.description,
      environment: t.environment,
      auth_type: t.auth_type,
      openapi_url: t.openapi_url || '',
      openapi_spec_raw: '',
      authorized_scope: t.authorized_scope,
      allowed_domains: (t.allowed_domains || []).join(', '),
      ownership_attested: t.ownership_attested,
      allow_local_lab: t.allow_local_lab,
      primary_label: t.test_config_summary.primary_identity_label || 'Test User A',
      primary_header: 'Authorization',
      primary_prefix: 'Bearer',
      primary_token: '',
      primary_role: t.test_config_summary.primary_identity_role || 'user',
      secondary_label: t.test_config_summary.secondary_identity_label || 'Test User B',
      secondary_header: 'Authorization',
      secondary_prefix: 'Bearer',
      secondary_token: '',
      secondary_role: t.test_config_summary.secondary_identity_role || 'user',
      expired_test_token: '',
      test_resource_paths: (t.test_config_summary.test_resource_paths || []).join(', '),
      admin_test_paths: (t.test_config_summary.admin_test_paths || []).join(', '),
    })
    setModalOpen(true)
  }

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setNotice('')
    setSubmitting(true)
    try {
      const splitList = (val: string) =>
        val
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)

      const test_config = {
        primary_identity:
          form.primary_token || editingTarget?.test_config_summary.has_primary_identity
            ? {
                label: form.primary_label,
                header_name: form.primary_header,
                header_prefix: form.primary_prefix,
                token_value: form.primary_token,
                role: form.primary_role,
              }
            : undefined,
        secondary_identity:
          form.secondary_token || editingTarget?.test_config_summary.has_secondary_identity
            ? {
                label: form.secondary_label,
                header_name: form.secondary_header,
                header_prefix: form.secondary_prefix,
                token_value: form.secondary_token,
                role: form.secondary_role,
              }
            : undefined,
        expired_test_token: form.expired_test_token || undefined,
        test_resource_paths: splitList(form.test_resource_paths),
        admin_test_paths: splitList(form.admin_test_paths),
      }

      const payload: Record<string, unknown> = {
        name: form.name,
        base_url: form.base_url,
        description: form.description,
        environment: form.environment,
        auth_type: form.auth_type,
        openapi_url: form.openapi_url || null,
        authorized_scope: form.authorized_scope,
        allowed_domains: splitList(form.allowed_domains),
        allow_local_lab: form.allow_local_lab,
        test_config,
      }
      if (form.openapi_spec_raw.trim()) {
        payload.openapi_spec_raw = form.openapi_spec_raw
      }

      if (editingTarget) {
        await apiClient.patch(`/targets/${editingTarget.id}`, payload)
        setNotice(`Target "${form.name}" updated.`)
      } else {
        payload.ownership_attested = form.ownership_attested
        await apiClient.post('/targets', payload)
        setNotice(`Target "${form.name}" registered. Verify ownership before scanning.`)
      }
      setModalOpen(false)
      await loadTargets()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to save API target.'))
    } finally {
      setSubmitting(false)
    }
  }

  const handleVerify = async (target: ApiTarget) => {
    setError('')
    setNotice('')
    try {
      const res = await apiClient.post<{ is_verified: boolean; detail: string }>(
        `/targets/${target.id}/verify`
      )
      setNotice(res.data.detail)
      await loadTargets()
    } catch (err) {
      setError(extractErrorMessage(err, 'Verification request failed.'))
    }
  }

  const handleToggle = async (target: ApiTarget) => {
    try {
      await apiClient.post(`/targets/${target.id}/toggle`)
      await loadTargets()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to toggle target state.'))
    }
  }

  const handleDelete = async (target: ApiTarget) => {
    if (!window.confirm(`Delete target "${target.name}" and its scan records?`)) return
    try {
      await apiClient.delete(`/targets/${target.id}`)
      setNotice(`Target "${target.name}" removed.`)
      await loadTargets()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to delete target.'))
    }
  }

  const handleSpecUpload = async (targetId: number, file: File | undefined) => {
    if (!file) return
    const fd = new FormData()
    fd.append('file', file)
    try {
      await apiClient.post(`/targets/${targetId}/openapi-upload`, fd)
      setNotice(`Uploaded OpenAPI spec "${file.name}".`)
      await loadTargets()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to upload OpenAPI file.'))
    }
  }

  const openHistoryModal = async (target: ApiTarget) => {
    setHistoryTarget(target)
    setHistoryOpen(true)
    try {
      const res = await apiClient.get(`/targets/${target.id}/scans`)
      setTargetScans(res.data)
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load target scan history.'))
    }
  }

  return (
    <AppLayout
      title="API Targets"
      subtitle="Register explicitly authorized APIs, configure encrypted test identities, and verify ownership"
      actions={
        <button
          type="button"
          onClick={openCreateModal}
          className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-blue-600 to-violet-600 px-3.5 py-2 text-xs font-semibold text-white hover:from-blue-500 hover:to-violet-500"
        >
          <Plus className="h-4 w-4" aria-hidden="true" />
          <span>Register API Target</span>
        </button>
      }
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

      {loading ? (
        <div className="soc-panel p-8 text-center text-sm text-slate-400">Loading registered targets…</div>
      ) : targets.length === 0 ? (
        <div className="soc-panel p-10 text-center">
          <p className="text-sm text-slate-300">No API targets registered yet.</p>
          <p className="mt-1 text-xs text-slate-400">
            Click "Register API Target" to add your authorized service or local lab API.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
          {targets.map((t) => (
            <article key={t.id} className="soc-panel flex flex-col justify-between p-5">
              <div>
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <h2 className="text-base font-semibold text-white">{t.name}</h2>
                      <span className="rounded-full border border-slate-700 bg-slate-900 px-2 py-0.5 text-[11px] uppercase text-slate-300">
                        {t.environment}
                      </span>
                      {t.is_verified ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 text-[11px] text-emerald-300">
                          <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                          Verified
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-[11px] text-amber-200">
                          Pending Verification
                        </span>
                      )}
                    </div>
                    <p className="mt-1 font-mono text-xs text-blue-300">{t.base_url}</p>
                  </div>

                  <div className="text-right">
                    <div className="text-[11px] text-slate-400">Latest Score</div>
                    <div className={`text-lg font-bold ${scoreColorClass(t.latest_score)}`}>
                      {t.latest_score !== null ? `${t.latest_score}/100` : '—'}
                    </div>
                  </div>
                </div>

                {t.description && <p className="mt-3 text-xs text-slate-300">{t.description}</p>}

                <dl className="mt-4 grid grid-cols-2 gap-3 rounded-lg bg-slate-950/60 p-3 text-xs">
                  <div>
                    <dt className="text-slate-400">Auth Scheme</dt>
                    <dd className="font-medium text-slate-200">{t.auth_type}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Discovered Endpoints</dt>
                    <dd className="font-medium text-slate-200">{t.endpoint_count}</dd>
                  </div>
                  <div className="col-span-2">
                    <dt className="text-slate-400">Authorized Scope</dt>
                    <dd className="text-slate-200">{t.authorized_scope}</dd>
                  </div>
                  <div className="col-span-2 flex flex-wrap gap-2 pt-1">
                    {t.test_config_summary.has_primary_identity && (
                      <span className="inline-flex items-center gap-1 rounded border border-blue-500/30 bg-blue-500/10 px-2 py-0.5 text-[11px] text-blue-200">
                        <KeyRound className="h-3 w-3" aria-hidden="true" />
                        Identity A: {t.test_config_summary.primary_identity_label}
                      </span>
                    )}
                    {t.test_config_summary.has_secondary_identity && (
                      <span className="inline-flex items-center gap-1 rounded border border-violet-500/30 bg-violet-500/10 px-2 py-0.5 text-[11px] text-violet-200">
                        <KeyRound className="h-3 w-3" aria-hidden="true" />
                        Identity B: {t.test_config_summary.secondary_identity_label}
                      </span>
                    )}
                  </div>
                </dl>
              </div>

              <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-slate-800/80 pt-3">
                {!t.is_verified && (
                  <button
                    type="button"
                    onClick={() => void handleVerify(t)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/25"
                  >
                    <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Verify Ownership</span>
                  </button>
                )}
                <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800">
                  <FileUp className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Upload OpenAPI</span>
                  <input
                    type="file"
                    accept=".json,.yaml,.yml"
                    className="visually-hidden"
                    onChange={(e) => void handleSpecUpload(t.id, e.target.files?.[0])}
                  />
                </label>
                <button
                  type="button"
                  onClick={() => void openHistoryModal(t)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
                >
                  <History className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Scans</span>
                </button>
                <button
                  type="button"
                  onClick={() => openEditModal(t)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
                >
                  <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Edit</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleToggle(t)}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium ${
                    t.is_enabled
                      ? 'border-blue-500/40 bg-blue-500/15 text-blue-200'
                      : 'border-slate-700 bg-slate-900 text-slate-400'
                  }`}
                >
                  <Power className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t.is_enabled ? 'Enabled' : 'Disabled'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleDelete(t)}
                  aria-label={`Delete target ${t.name}`}
                  className="ml-auto inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20"
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </article>
          ))}
        </div>
      )}

      {/* Create / Edit Modal */}
      <ModalDialog
        open={modalOpen}
        title={editingTarget ? `Edit Target: ${editingTarget.name}` : 'Register Authorized API Target'}
        onClose={() => setModalOpen(false)}
      >
        <form onSubmit={handleSave} className="space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="t-name" className="block text-xs font-medium text-slate-300">
                API Project Name
              </label>
              <input
                id="t-name"
                required
                autoFocus
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="Payments Staging API"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="t-url" className="block text-xs font-medium text-slate-300">
                Base URL
              </label>
              <input
                id="t-url"
                type="url"
                required
                value={form.base_url}
                onChange={(e) => setForm({ ...form, base_url: e.target.value })}
                placeholder="http://127.0.0.1:8001"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="t-env" className="block text-xs font-medium text-slate-300">
                Environment
              </label>
              <select
                id="t-env"
                value={form.environment}
                onChange={(e) =>
                  setForm({ ...form, environment: e.target.value as TargetFormState['environment'] })
                }
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              >
                <option value="development">Development</option>
                <option value="staging">Staging</option>
                <option value="production">Production (Passive-safe only)</option>
              </select>
            </div>
            <div>
              <label htmlFor="t-auth" className="block text-xs font-medium text-slate-300">
                Authentication Type
              </label>
              <select
                id="t-auth"
                value={form.auth_type}
                onChange={(e) =>
                  setForm({ ...form, auth_type: e.target.value as TargetFormState['auth_type'] })
                }
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              >
                <option value="bearer_jwt">Bearer JWT</option>
                <option value="api_key">API Key</option>
                <option value="oauth2">OAuth2</option>
                <option value="basic">Basic Auth</option>
                <option value="none">None</option>
              </select>
            </div>
          </div>

          <div>
            <label htmlFor="t-desc" className="block text-xs font-medium text-slate-300">
              Description
            </label>
            <input
              id="t-desc"
              value={form.description}
              onChange={(e) => setForm({ ...form, description: e.target.value })}
              placeholder="Core customer orders & profile REST service"
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
            />
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="t-openapi-url" className="block text-xs font-medium text-slate-300">
                OpenAPI / Swagger URL (Optional)
              </label>
              <input
                id="t-openapi-url"
                value={form.openapi_url}
                onChange={(e) => setForm({ ...form, openapi_url: e.target.value })}
                placeholder="http://127.0.0.1:8001/openapi.json"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="t-domains" className="block text-xs font-medium text-slate-300">
                Allowlisted Domains (comma-separated)
              </label>
              <input
                id="t-domains"
                value={form.allowed_domains}
                onChange={(e) => setForm({ ...form, allowed_domains: e.target.value })}
                placeholder="api.staging.example.com"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              />
            </div>
          </div>

          <div>
            <label htmlFor="t-scope" className="block text-xs font-medium text-slate-300">
              Authorized Testing Scope
            </label>
            <input
              id="t-scope"
              required
              value={form.authorized_scope}
              onChange={(e) => setForm({ ...form, authorized_scope: e.target.value })}
              placeholder="/api/v1/* safe GET assessment using synthetic test accounts"
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
            />
          </div>

          <fieldset className="space-y-3 rounded-lg border border-slate-800 bg-slate-900/50 p-3.5">
            <legend className="px-1 text-xs font-semibold text-blue-300">
              Encrypted Test Identities (Optional — for Auth & BOLA/BFLA Checks)
            </legend>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div>
                <label htmlFor="t-p-label" className="block text-[11px] text-slate-400">
                  Identity A Label
                </label>
                <input
                  id="t-p-label"
                  value={form.primary_label}
                  onChange={(e) => setForm({ ...form, primary_label: e.target.value })}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="t-p-role" className="block text-[11px] text-slate-400">
                  Identity A Role
                </label>
                <input
                  id="t-p-role"
                  value={form.primary_role}
                  onChange={(e) => setForm({ ...form, primary_role: e.target.value })}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="t-p-token" className="block text-[11px] text-slate-400">
                  Identity A Token {editingTarget?.test_config_summary.has_primary_identity ? '(Saved)' : ''}
                </label>
                <input
                  id="t-p-token"
                  type="password"
                  value={form.primary_token}
                  onChange={(e) => setForm({ ...form, primary_token: e.target.value })}
                  placeholder="Paste test token"
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
                />
              </div>

              <div>
                <label htmlFor="t-s-label" className="block text-[11px] text-slate-400">
                  Identity B Label
                </label>
                <input
                  id="t-s-label"
                  value={form.secondary_label}
                  onChange={(e) => setForm({ ...form, secondary_label: e.target.value })}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="t-s-role" className="block text-[11px] text-slate-400">
                  Identity B Role
                </label>
                <input
                  id="t-s-role"
                  value={form.secondary_role}
                  onChange={(e) => setForm({ ...form, secondary_role: e.target.value })}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="t-s-token" className="block text-[11px] text-slate-400">
                  Identity B Token {editingTarget?.test_config_summary.has_secondary_identity ? '(Saved)' : ''}
                </label>
                <input
                  id="t-s-token"
                  type="password"
                  value={form.secondary_token}
                  onChange={(e) => setForm({ ...form, secondary_token: e.target.value })}
                  placeholder="Paste second user token"
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="t-res-paths" className="block text-[11px] text-slate-400">
                  Identity A Test Resource Paths (comma-separated, for BOLA)
                </label>
                <input
                  id="t-res-paths"
                  value={form.test_resource_paths}
                  onChange={(e) => setForm({ ...form, test_resource_paths: e.target.value })}
                  placeholder="/api/v1/orders/101"
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="t-adm-paths" className="block text-[11px] text-slate-400">
                  Admin/Privileged Paths (comma-separated, for BFLA)
                </label>
                <input
                  id="t-adm-paths"
                  value={form.admin_test_paths}
                  onChange={(e) => setForm({ ...form, admin_test_paths: e.target.value })}
                  placeholder="/api/v1/admin/users"
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
                />
              </div>
            </div>
          </fieldset>

          <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
            <label className="flex items-center gap-2 text-slate-200">
              <input
                type="checkbox"
                checked={form.allow_local_lab}
                onChange={(e) => setForm({ ...form, allow_local_lab: e.target.checked })}
              />
              <span>Target is an explicitly allowlisted Local Vulnerable Lab host (e.g., 127.0.0.1:8001)</span>
            </label>
            {!editingTarget && (
              <label className="flex items-center gap-2 text-amber-200">
                <input
                  type="checkbox"
                  required
                  checked={form.ownership_attested}
                  onChange={(e) => setForm({ ...form, ownership_attested: e.target.checked })}
                />
                <span>
                  I confirm I own this API or hold explicit written authorization for security assessment.
                </span>
              </label>
            )}
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setModalOpen(false)}
              className="rounded-lg border border-slate-700 px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="rounded-lg bg-gradient-to-r from-blue-600 to-violet-600 px-4 py-2 text-xs font-semibold text-white hover:from-blue-500 hover:to-violet-500 disabled:opacity-60"
            >
              {submitting ? 'Saving…' : editingTarget ? 'Update Target' : 'Register Target'}
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* Target Scan History Modal */}
      <ModalDialog
        open={historyOpen}
        title={`Scan History: ${historyTarget?.name || ''}`}
        onClose={() => setHistoryOpen(false)}
      >
        {targetScans.length === 0 ? (
          <p className="text-sm text-slate-400">No scans executed for this target yet.</p>
        ) : (
          <div className="table-wrapper" tabIndex={0} role="region" aria-label="Target scan history">
            <table className="w-full text-left text-xs">
              <caption className="visually-hidden">Scan history for {historyTarget?.name}</caption>
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th scope="col" className="py-2 pr-3">Scan ID</th>
                  <th scope="col" className="py-2 pr-3">Status</th>
                  <th scope="col" className="py-2 pr-3">Score</th>
                  <th scope="col" className="py-2 pr-3">Findings</th>
                  <th scope="col" className="py-2">Date</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {targetScans.map((s) => (
                  <tr key={String(s.id)}>
                    <td className="py-2 pr-3 font-mono text-blue-300">{String(s.scan_uid)}</td>
                    <td className="py-2 pr-3 capitalize">{String(s.status)}</td>
                    <td className="py-2 pr-3 font-semibold">{String(s.overall_security_score)}/100</td>
                    <td className="py-2 pr-3">{String(s.total_findings)}</td>
                    <td className="py-2 text-slate-400">{formatDateTime(String(s.created_at))}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </ModalDialog>
    </AppLayout>
  )
}
