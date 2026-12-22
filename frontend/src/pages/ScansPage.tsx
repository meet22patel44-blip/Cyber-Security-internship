import React, { useEffect, useState } from 'react'
import { CheckCircle2, Clock, Play, Radar, RefreshCw, ShieldAlert, XCircle } from 'lucide-react'
import { AppLayout } from '../layouts/AppLayout'
import { apiClient, extractErrorMessage } from '../services/api'
import type { ApiTarget, ScanJob } from '../types'
import { formatDateTime, scoreColorClass } from '../utils/formatters'

const ALL_MODULES = [
  { id: 'discovery', label: 'API Discovery', desc: 'OpenAPI parsing & sensitive route inventory' },
  { id: 'auth', label: 'Authentication & JWT', desc: 'Missing auth, invalid/expired token, JWT claim checks' },
  { id: 'authz', label: 'Authorization (BOLA/BFLA)', desc: 'Safe dual-identity resource & role checks' },
  { id: 'headers', label: 'Security Headers & CORS', desc: 'API vs browser headers and CORS validation' },
  { id: 'misconfig', label: 'Misconfig & Exposure', desc: 'Docs exposure, stack traces, data leakage, rate-limit headers' },
  { id: 'zap', label: 'OWASP ZAP Integration', desc: 'Passive or isolated active ZAP scan if enabled' },
]

export function ScansPage() {
  const [targets, setTargets] = useState<ApiTarget[]>([])
  const [scans, setScans] = useState<ScanJob[]>([])
  const [targetId, setTargetId] = useState<string>('')
  const [scanType, setScanType] = useState<'full' | 'passive' | 'targeted'>('full')
  const [modules, setModules] = useState<string[]>([
    'discovery',
    'auth',
    'authz',
    'headers',
    'misconfig',
  ])
  const [zapMode, setZapMode] = useState<'disabled' | 'passive_only' | 'active_isolated'>('disabled')
  const [launching, setLaunching] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const selectedTarget = targets.find((t) => String(t.id) === targetId)

  const loadData = async () => {
    try {
      const [tRes, sRes] = await Promise.all([
        apiClient.get<ApiTarget[]>('/targets'),
        apiClient.get<ScanJob[]>('/scans'),
      ])
      setTargets(tRes.data)
      setScans(sRes.data)
      if (!targetId && tRes.data.length > 0) {
        const verified = tRes.data.find((t) => t.is_verified && t.is_enabled)
        setTargetId(String((verified || tRes.data[0]).id))
      }
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load scans.'))
    }
  }

  useEffect(() => {
    void loadData()
  }, [])

  // Poll automatically while any scan is queued or running
  useEffect(() => {
    const hasActive = scans.some((s) => s.status === 'queued' || s.status === 'running')
    if (!hasActive) return
    const timer = window.setInterval(() => {
      void loadData()
    }, 2000)
    return () => window.clearInterval(timer)
  }, [scans])

  const toggleModule = (modId: string) => {
    setModules((prev) =>
      prev.includes(modId) ? prev.filter((m) => m !== modId) : [...prev, modId]
    )
  }

  const handleLaunchScan = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!targetId) return
    setError('')
    setNotice('')
    setLaunching(true)
    try {
      const res = await apiClient.post<ScanJob>('/scans', {
        target_id: Number(targetId),
        scan_type: scanType,
        modules_selected: modules,
        zap_mode: modules.includes('zap') ? zapMode : 'disabled',
      })
      setNotice(`Scan ${res.data.scan_uid} launched.`)
      await loadData()
    } catch (err) {
      setError(extractErrorMessage(err, 'Unable to start security scan.'))
    } finally {
      setLaunching(false)
    }
  }

  return (
    <AppLayout
      title="Security Scans"
      subtitle="Configure assessment modules, enforce safety gates, and track real-time scan execution"
      actions={
        <button
          type="button"
          onClick={() => void loadData()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Refresh</span>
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

      {/* Launch Panel */}
      <section className="soc-panel mb-6 p-6" aria-labelledby="launch-scan-heading">
        <div className="mb-4 flex items-center gap-2">
          <Radar className="h-5 w-5 text-blue-400" aria-hidden="true" />
          <h2 id="launch-scan-heading" className="text-base font-semibold text-white">
            Launch Authorized Security Assessment
          </h2>
        </div>

        <form onSubmit={handleLaunchScan} className="space-y-5">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <div>
              <label htmlFor="scan-target" className="block text-xs font-medium text-slate-300">
                Verified API Target
              </label>
              <select
                id="scan-target"
                required
                value={targetId}
                onChange={(e) => setTargetId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
              >
                <option value="">Select target…</option>
                {targets.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} ({t.environment}) {t.is_verified ? '✓ Verified' : '— Unverified'}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="scan-type" className="block text-xs font-medium text-slate-300">
                Assessment Profile
              </label>
              <select
                id="scan-type"
                value={scanType}
                onChange={(e) => setScanType(e.target.value as 'full' | 'passive' | 'targeted')}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
              >
                <option value="full">Full Safe Assessment</option>
                <option value="passive">Passive-Only Inspection</option>
                <option value="targeted">Targeted Access Control Audit</option>
              </select>
            </div>

            <div>
              <label htmlFor="zap-mode" className="block text-xs font-medium text-slate-300">
                OWASP ZAP Mode
              </label>
              <select
                id="zap-mode"
                value={zapMode}
                onChange={(e) =>
                  setZapMode(e.target.value as 'disabled' | 'passive_only' | 'active_isolated')
                }
                disabled={!modules.includes('zap')}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 disabled:opacity-50"
              >
                <option value="disabled">Disabled</option>
                <option value="passive_only">Passive Scan Only</option>
                {selectedTarget?.environment !== 'production' && (
                  <option value="active_isolated">Active Scan (Isolated Non-Prod Only)</option>
                )}
              </select>
            </div>
          </div>

          <div>
            <span className="block text-xs font-medium text-slate-300">Assessment Modules</span>
            <div className="mt-2 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {ALL_MODULES.map((m) => {
                const active = modules.includes(m.id)
                return (
                  <label
                    key={m.id}
                    className={`flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 text-xs transition ${
                      active
                        ? 'border-blue-500/40 bg-blue-500/10 text-slate-100'
                        : 'border-slate-800 bg-slate-950/60 text-slate-400'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={active}
                      onChange={() => toggleModule(m.id)}
                      className="mt-0.5"
                    />
                    <div>
                      <div className="font-semibold text-slate-200">{m.label}</div>
                      <div className="mt-0.5 text-[11px] text-slate-400">{m.desc}</div>
                    </div>
                  </label>
                )
              })}
            </div>
          </div>

          {selectedTarget && !selectedTarget.is_verified && (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200">
              Selected target "{selectedTarget.name}" is not verified yet. Go to API Targets and click "Verify Ownership" before scanning.
            </div>
          )}

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={launching || !targetId || modules.length === 0}
              className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-blue-600 to-violet-600 px-5 py-2.5 text-xs font-semibold text-white hover:from-blue-500 hover:to-violet-500 disabled:opacity-50"
            >
              <Play className="h-4 w-4" aria-hidden="true" />
              <span>{launching ? 'Starting Scan…' : 'Start Security Scan'}</span>
            </button>
          </div>
        </form>
      </section>

      {/* Recent Scans */}
      <section className="space-y-4" aria-label="Scan executions">
        {scans.length === 0 ? (
          <div className="soc-panel p-8 text-center text-sm text-slate-400">
            No scans executed yet. Select a verified target above to run your first assessment.
          </div>
        ) : (
          scans.map((s) => (
            <article key={s.id} className="soc-panel p-5">
              <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-3">
                <div>
                  <div className="flex items-center gap-2.5">
                    <span className="font-mono text-sm font-semibold text-blue-300">{s.scan_uid}</span>
                    <span className="text-sm font-medium text-white">{s.target_name}</span>
                    <span className="inline-flex items-center gap-1 rounded-full border border-slate-700 bg-slate-900 px-2.5 py-0.5 text-[11px] capitalize text-slate-200">
                      {s.status === 'completed' ? (
                        <CheckCircle2 className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                      ) : s.status === 'failed' ? (
                        <XCircle className="h-3 w-3 text-rose-400" aria-hidden="true" />
                      ) : (
                        <Clock className="h-3 w-3 animate-pulse text-blue-400" aria-hidden="true" />
                      )}
                      {s.status}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-400">
                    Started {formatDateTime(s.created_at)} · Duration {s.duration_seconds}s · {s.endpoints_scanned} endpoints
                  </p>
                </div>

                <div className="flex items-center gap-5 text-right">
                  <div>
                    <div className="text-[11px] text-slate-400">Findings</div>
                    <div className="flex items-center gap-1 text-sm font-bold text-slate-100">
                      <ShieldAlert className="h-4 w-4 text-amber-400" aria-hidden="true" />
                      <span>{s.total_findings}</span>
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-400">Security Score (Heuristic)</div>
                    <div className={`text-xl font-bold ${scoreColorClass(s.overall_security_score)}`}>
                      {s.overall_security_score}/100 ({s.risk_grade})
                    </div>
                  </div>
                </div>
              </div>

              {s.error_message && (
                <div className="mt-3 rounded border border-rose-500/30 bg-rose-500/10 p-2.5 text-xs text-rose-200">
                  {s.error_message}
                </div>
              )}

              <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {s.modules.map((m) => (
                  <div
                    key={m.id}
                    className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold uppercase text-slate-200">{m.module_name}</span>
                      <span
                        className={`text-[11px] capitalize ${
                          m.status === 'completed'
                            ? 'text-emerald-400'
                            : m.status === 'failed'
                              ? 'text-rose-400'
                              : m.status === 'skipped'
                                ? 'text-slate-400'
                                : 'text-blue-400'
                        }`}
                      >
                        {m.status} ({m.findings_count})
                      </span>
                    </div>
                    <p className="mt-1 text-[11px] text-slate-400">{m.summary_text || m.error_message || 'Queued'}</p>
                  </div>
                ))}
              </div>
            </article>
          ))
        )}
      </section>
    </AppLayout>
  )
}
