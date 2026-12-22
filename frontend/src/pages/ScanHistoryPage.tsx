import React, { useEffect, useState } from 'react'
import { ArrowDownRight, ArrowUpRight, GitCompare, History } from 'lucide-react'
import { SeverityBadge } from '../components/SeverityBadge'
import { AppLayout } from '../layouts/AppLayout'
import { apiClient, extractErrorMessage } from '../services/api'
import type { ScanJob } from '../types'
import { formatDateTime, scoreColorClass } from '../utils/formatters'

interface CompareResult {
  baseline: ScanJob
  current: ScanJob
  score_delta: number
  findings_delta: number
  new_findings: Array<{ finding_uid: string; title: string; severity: string; endpoint: string }>
  resolved_findings: Array<{ finding_uid: string; title: string; severity: string; endpoint: string }>
  persisting_findings: Array<{ finding_uid: string; title: string; severity: string; endpoint: string }>
}

export function ScanHistoryPage() {
  const [scans, setScans] = useState<ScanJob[]>([])
  const [baselineId, setBaselineId] = useState('')
  const [currentId, setCurrentId] = useState('')
  const [compare, setCompare] = useState<CompareResult | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    const load = async () => {
      try {
        const res = await apiClient.get<ScanJob[]>('/scans')
        setScans(res.data)
        if (res.data.length >= 2) {
          setCurrentId(String(res.data[0].id))
          setBaselineId(String(res.data[1].id))
        }
      } catch (err) {
        setError(extractErrorMessage(err, 'Failed to load scan history.'))
      }
    }
    void load()
  }, [])

  const handleCompare = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!baselineId || !currentId) return
    setError('')
    try {
      const res = await apiClient.get<CompareResult>('/scans/compare', {
        params: { baseline_scan_id: baselineId, current_scan_id: currentId },
      })
      setCompare(res.data)
    } catch (err) {
      setError(extractErrorMessage(err, 'Comparison failed.'))
    }
  }

  return (
    <AppLayout
      title="Scan History & Trend Comparison"
      subtitle="Track security score evolution, scan duration, and resolved vs new vulnerabilities across runs"
    >
      {error && (
        <div role="alert" className="mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      )}

      {/* Comparison Builder */}
      <section className="soc-panel mb-6 p-5" aria-labelledby="compare-h">
        <div className="mb-4 flex items-center gap-2">
          <GitCompare className="h-5 w-5 text-violet-400" aria-hidden="true" />
          <h2 id="compare-h" className="text-base font-semibold text-white">
            Compare Baseline vs Current Scan
          </h2>
        </div>

        <form onSubmit={handleCompare} className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <div>
            <label htmlFor="cmp-base" className="block text-xs font-medium text-slate-300">
              Baseline Scan
            </label>
            <select
              id="cmp-base"
              value={baselineId}
              onChange={(e) => setBaselineId(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="">Select baseline…</option>
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.scan_uid} — {s.target_name} ({s.overall_security_score}/100)
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="cmp-curr" className="block text-xs font-medium text-slate-300">
              Current Scan
            </label>
            <select
              id="cmp-curr"
              value={currentId}
              onChange={(e) => setCurrentId(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="">Select current…</option>
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.scan_uid} — {s.target_name} ({s.overall_security_score}/100)
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-end">
            <button
              type="submit"
              disabled={!baselineId || !currentId}
              className="w-full rounded-lg bg-gradient-to-r from-blue-600 to-violet-600 px-4 py-2 text-xs font-semibold text-white hover:from-blue-500 hover:to-violet-500 disabled:opacity-50"
            >
              Compare Scans
            </button>
          </div>
        </form>

        {compare && (
          <div className="mt-5 space-y-4 border-t border-slate-800 pt-4 text-xs">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                <div className="text-slate-400">Security Score Delta</div>
                <div
                  className={`mt-1 flex items-center gap-1 text-lg font-bold ${
                    compare.score_delta >= 0 ? 'text-emerald-400' : 'text-rose-400'
                  }`}
                >
                  {compare.score_delta >= 0 ? (
                    <ArrowUpRight className="h-4 w-4" aria-hidden="true" />
                  ) : (
                    <ArrowDownRight className="h-4 w-4" aria-hidden="true" />
                  )}
                  {compare.score_delta > 0 ? `+${compare.score_delta}` : compare.score_delta} pts
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                <div className="text-slate-400">Resolved Findings</div>
                <div className="mt-1 text-lg font-bold text-emerald-400">
                  {compare.resolved_findings.length}
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                <div className="text-slate-400">Newly Detected</div>
                <div className="mt-1 text-lg font-bold text-rose-400">
                  {compare.new_findings.length}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="rounded-lg border border-rose-500/20 bg-rose-500/5 p-3">
                <h3 className="mb-2 font-semibold text-rose-300">
                  New Findings ({compare.new_findings.length})
                </h3>
                {compare.new_findings.length === 0 ? (
                  <p className="text-slate-400">None.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {compare.new_findings.map((f) => (
                      <li key={f.finding_uid} className="flex items-center justify-between gap-2">
                        <span className="truncate text-slate-200">{f.title}</span>
                        <SeverityBadge severity={f.severity} />
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3">
                <h3 className="mb-2 font-semibold text-emerald-300">
                  Resolved Findings ({compare.resolved_findings.length})
                </h3>
                {compare.resolved_findings.length === 0 ? (
                  <p className="text-slate-400">None.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {compare.resolved_findings.map((f) => (
                      <li key={f.finding_uid} className="flex items-center justify-between gap-2">
                        <span className="truncate text-slate-200">{f.title}</span>
                        <SeverityBadge severity={f.severity} />
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Historical Scans Table */}
      <section className="soc-panel p-5" aria-labelledby="hist-table-h">
        <div className="mb-3 flex items-center gap-2">
          <History className="h-4 w-4 text-blue-400" aria-hidden="true" />
          <h2 id="hist-table-h" className="text-sm font-semibold text-white">
            All Scan Executions ({scans.length})
          </h2>
        </div>

        <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="hist-table-h">
          <table className="w-full text-left text-xs">
            <caption className="visually-hidden">Chronological security scan history</caption>
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th scope="col" className="py-2.5 pr-4">Scan ID</th>
                <th scope="col" className="py-2.5 pr-4">API Target</th>
                <th scope="col" className="py-2.5 pr-4">Status</th>
                <th scope="col" className="py-2.5 pr-4">Duration</th>
                <th scope="col" className="py-2.5 pr-4">Security Score</th>
                <th scope="col" className="py-2.5 pr-4">Findings (C/H/M/L)</th>
                <th scope="col" className="py-2.5">Date</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {scans.map((s) => (
                <tr key={s.id} className="hover:bg-slate-900/50">
                  <td className="py-3 pr-4 font-mono text-blue-300">{s.scan_uid}</td>
                  <td className="py-3 pr-4 font-medium text-slate-100">{s.target_name}</td>
                  <td className="py-3 pr-4 capitalize text-slate-300">{s.status}</td>
                  <td className="py-3 pr-4 text-slate-300">{s.duration_seconds}s</td>
                  <td className={`py-3 pr-4 font-bold ${scoreColorClass(s.overall_security_score)}`}>
                    {s.overall_security_score}/100 ({s.risk_grade})
                  </td>
                  <td className="py-3 pr-4 font-mono text-[11px] text-slate-300">
                    {s.critical_count}/{s.high_count}/{s.medium_count}/{s.low_count}
                  </td>
                  <td className="py-3 text-slate-400">{formatDateTime(s.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </AppLayout>
  )
}
