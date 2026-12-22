import React, { useEffect, useState } from 'react'
import { Eye, Filter, Search, ShieldAlert } from 'lucide-react'
import { ModalDialog } from '../components/ModalDialog'
import { SeverityBadge, VerificationBadge } from '../components/SeverityBadge'
import { AppLayout } from '../layouts/AppLayout'
import { apiClient, extractErrorMessage } from '../services/api'
import type { ApiTarget, Vulnerability } from '../types'

export function VulnerabilitiesPage() {
  const [targets, setTargets] = useState<ApiTarget[]>([])
  const [vulns, setVulns] = useState<Vulnerability[]>([])
  const [targetFilter, setTargetFilter] = useState('')
  const [severityFilter, setSeverityFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [owaspFilter, setOwaspFilter] = useState('')
  const [search, setSearch] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [selectedVuln, setSelectedVuln] = useState<Vulnerability | null>(null)
  const [updatingStatus, setUpdatingStatus] = useState(false)

  const loadData = async () => {
    setLoading(true)
    try {
      const [tRes, vRes] = await Promise.all([
        apiClient.get<ApiTarget[]>('/targets'),
        apiClient.get<Vulnerability[]>('/vulnerabilities', {
          params: {
            target_id: targetFilter || undefined,
            severity: severityFilter || undefined,
            verification_status: statusFilter || undefined,
            owasp_category: owaspFilter || undefined,
            search: search || undefined,
          },
        }),
      ])
      setTargets(tRes.data)
      setVulns(vRes.data)
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load vulnerabilities.'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void loadData()
  }, [targetFilter, severityFilter, statusFilter, owaspFilter])

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault()
    void loadData()
  }

  const handleStatusChange = async (vulnId: number, newStatus: string) => {
    setUpdatingStatus(true)
    try {
      const res = await apiClient.patch<Vulnerability>(`/vulnerabilities/${vulnId}`, {
        verification_status: newStatus,
      })
      setSelectedVuln(res.data)
      await loadData()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to update finding status.'))
    } finally {
      setUpdatingStatus(false)
    }
  }

  return (
    <AppLayout
      title="Vulnerability Findings"
      subtitle="Inspect confirmed vs potential findings, review redacted evidence, and triage remediation state"
    >
      {error && (
        <div role="alert" className="mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      )}

      {/* Filter Bar */}
      <section className="soc-panel mb-6 p-4" aria-label="Filter vulnerability findings">
        <form onSubmit={handleSearch} className="grid grid-cols-1 gap-3 md:grid-cols-6">
          <div className="md:col-span-2">
            <label htmlFor="v-search" className="block text-[11px] font-medium text-slate-400">
              Search Findings
            </label>
            <div className="mt-1 flex gap-2">
              <input
                id="v-search"
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="BOLA, CORS, /orders, APISENT…"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
              />
              <button
                type="submit"
                aria-label="Apply vulnerability search"
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-200 hover:bg-slate-800"
              >
                <Search className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
          </div>

          <div>
            <label htmlFor="v-target" className="block text-[11px] font-medium text-slate-400">
              Target
            </label>
            <select
              id="v-target"
              value={targetFilter}
              onChange={(e) => setTargetFilter(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="">All Targets</option>
              {targets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="v-sev" className="block text-[11px] font-medium text-slate-400">
              Severity
            </label>
            <select
              id="v-sev"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="informational">Informational</option>
            </select>
          </div>

          <div>
            <label htmlFor="v-status" className="block text-[11px] font-medium text-slate-400">
              Verification
            </label>
            <select
              id="v-status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="">All Statuses</option>
              <option value="confirmed">Confirmed</option>
              <option value="potential">Potential</option>
              <option value="remediated">Remediated</option>
              <option value="false_positive">False Positive</option>
              <option value="accepted_risk">Accepted Risk</option>
            </select>
          </div>

          <div>
            <label htmlFor="v-owasp" className="block text-[11px] font-medium text-slate-400">
              OWASP Category
            </label>
            <select
              id="v-owasp"
              value={owaspFilter}
              onChange={(e) => setOwaspFilter(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="">All Categories</option>
              {Array.from({ length: 10 }, (_, idx) => `API${idx + 1}:2023`).map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </select>
          </div>
        </form>
      </section>

      {/* Findings Table */}
      <section className="soc-panel p-5" aria-labelledby="vuln-table-h">
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-rose-400" aria-hidden="true" />
            <h2 id="vuln-table-h" className="text-sm font-semibold text-white">
              Detected Findings ({vulns.length})
            </h2>
          </div>
          <span className="inline-flex items-center gap-1 text-[11px] text-slate-400">
            <Filter className="h-3 w-3" aria-hidden="true" />
            Internal CVSS-inspired heuristic risk scores (0–10)
          </span>
        </div>

        {loading ? (
          <p className="py-8 text-center text-sm text-slate-400">Loading findings…</p>
        ) : vulns.length === 0 ? (
          <p className="py-8 text-center text-sm text-slate-400">
            No findings match the current filter.
          </p>
        ) : (
          <div className="table-wrapper max-h-[65vh]" tabIndex={0} role="region" aria-labelledby="vuln-table-h">
            <table className="w-full text-left text-xs">
              <caption className="visually-hidden">Detected API security vulnerabilities and verification statuses</caption>
              <thead className="sticky top-0 border-b border-slate-800 bg-[#0d1424] text-slate-400">
                <tr>
                  <th scope="col" className="py-2.5 pr-4">Finding ID</th>
                  <th scope="col" className="py-2.5 pr-4">Vulnerability & Endpoint</th>
                  <th scope="col" className="py-2.5 pr-4">Severity</th>
                  <th scope="col" className="py-2.5 pr-4">Status</th>
                  <th scope="col" className="py-2.5 pr-4">OWASP</th>
                  <th scope="col" className="py-2.5 pr-4">Risk Score</th>
                  <th scope="col" className="py-2.5">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {vulns.map((v) => (
                  <tr key={v.id} className="hover:bg-slate-900/50">
                    <td className="py-3 pr-4 font-mono text-[11px] text-blue-300">{v.finding_uid}</td>
                    <td className="py-3 pr-4">
                      <div className="font-medium text-slate-100">{v.title}</div>
                      <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                        {v.http_method} {v.affected_endpoint} · {v.target_name}
                      </div>
                    </td>
                    <td className="py-3 pr-4">
                      <SeverityBadge severity={v.severity} />
                    </td>
                    <td className="py-3 pr-4">
                      <VerificationBadge status={v.verification_status} />
                    </td>
                    <td className="py-3 pr-4 font-mono text-violet-300">{v.owasp_category}</td>
                    <td className="py-3 pr-4 font-semibold text-slate-200">{v.risk_score}/10</td>
                    <td className="py-3">
                      <button
                        type="button"
                        onClick={() => setSelectedVuln(v)}
                        className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-slate-800"
                      >
                        <Eye className="h-3 w-3" aria-hidden="true" />
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Finding Inspection & Triage Modal */}
      <ModalDialog
        open={Boolean(selectedVuln)}
        title={selectedVuln ? `${selectedVuln.finding_uid}: ${selectedVuln.title}` : 'Finding'}
        onClose={() => setSelectedVuln(null)}
      >
        {selectedVuln && (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={selectedVuln.severity} />
                <VerificationBadge status={selectedVuln.verification_status} />
                <span className="rounded bg-violet-500/15 px-2 py-0.5 font-mono text-violet-300">
                  {selectedVuln.owasp_category} · {selectedVuln.owasp_name}
                </span>
              </div>
              <div className="flex items-center gap-2">
                <label htmlFor="triage-status" className="text-slate-400">
                  Triage:
                </label>
                <select
                  id="triage-status"
                  disabled={updatingStatus}
                  value={selectedVuln.verification_status}
                  onChange={(e) => void handleStatusChange(selectedVuln.id, e.target.value)}
                  className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100"
                >
                  <option value="confirmed">Confirmed</option>
                  <option value="potential">Potential</option>
                  <option value="remediated">Remediated</option>
                  <option value="false_positive">False Positive</option>
                  <option value="accepted_risk">Accepted Risk</option>
                </select>
              </div>
            </div>

            <div>
              <h2 className="mb-1 font-semibold text-slate-200">Description</h2>
              <p className="text-slate-300">{selectedVuln.description}</p>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <h2 className="mb-1 font-semibold text-slate-200">Reproduction Steps</h2>
                <p className="whitespace-pre-line text-slate-300">{selectedVuln.reproduction_steps}</p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <h2 className="mb-1 font-semibold text-slate-200">Business Impact</h2>
                <p className="text-slate-300">{selectedVuln.business_impact}</p>
              </div>
            </div>

            <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3">
              <h2 className="mb-1 font-semibold text-emerald-300">Recommended Remediation</h2>
              <p className="text-slate-200">{selectedVuln.recommended_remediation}</p>
            </div>

            <div>
              <h2 className="mb-1.5 font-semibold text-slate-200">
                Internal Risk Score Breakdown ({selectedVuln.risk_score}/10.0)
              </h2>
              <pre className="overflow-x-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-slate-300">
                {JSON.stringify(selectedVuln.risk_breakdown, null, 2)}
              </pre>
            </div>

            <div>
              <h2 className="mb-1.5 font-semibold text-slate-200">
                Redacted Evidence ({selectedVuln.evidences.length})
              </h2>
              <div className="space-y-2.5">
                {selectedVuln.evidences.map((ev) => (
                  <div key={ev.id} className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                    <div className="flex flex-wrap justify-between gap-2 font-mono text-[11px] text-blue-300">
                      <span>
                        {ev.request_method} {ev.request_url}
                      </span>
                      <span>
                        {ev.test_identity_label ? `Identity: ${ev.test_identity_label}` : ev.evidence_type}
                        {ev.response_status ? ` · HTTP ${ev.response_status}` : ''}
                      </span>
                    </div>
                    {ev.expected_behavior && (
                      <div className="mt-1.5 text-slate-400">
                        <strong className="text-slate-300">Expected:</strong> {ev.expected_behavior}
                      </div>
                    )}
                    {ev.actual_behavior && (
                      <div className="mt-0.5 text-amber-200">
                        <strong className="text-slate-300">Actual:</strong> {ev.actual_behavior}
                      </div>
                    )}
                    {ev.response_excerpt && (
                      <pre className="mt-2 overflow-x-auto rounded bg-slate-900 p-2 font-mono text-[11px] text-slate-300">
                        {ev.response_excerpt}
                      </pre>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </ModalDialog>
    </AppLayout>
  )
}
