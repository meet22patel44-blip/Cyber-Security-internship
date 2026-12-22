import React, { useEffect, useState } from 'react'
import { Compass, Eye, Lock, Play, Search, Unlock } from 'lucide-react'
import { ModalDialog } from '../components/ModalDialog'
import { AppLayout } from '../layouts/AppLayout'
import { apiClient, extractErrorMessage } from '../services/api'
import type { ApiEndpoint, ApiTarget } from '../types'

export function DiscoveryPage() {
  const [targets, setTargets] = useState<ApiTarget[]>([])
  const [endpoints, setEndpoints] = useState<ApiEndpoint[]>([])
  const [selectedTargetId, setSelectedTargetId] = useState<string>('')
  const [search, setSearch] = useState('')
  const [methodFilter, setMethodFilter] = useState('')
  const [authFilter, setAuthFilter] = useState('')
  const [loading, setLoading] = useState(true)
  const [running, setRunning] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [detailEp, setDetailEp] = useState<ApiEndpoint | null>(null)

  const loadData = async () => {
    setLoading(true)
    try {
      const [tRes, eRes] = await Promise.all([
        apiClient.get<ApiTarget[]>('/targets'),
        apiClient.get<ApiEndpoint[]>('/discovery/endpoints', {
          params: {
            target_id: selectedTargetId || undefined,
            search: search || undefined,
            method: methodFilter || undefined,
            auth_required: authFilter === '' ? undefined : authFilter === 'true',
          },
        }),
      ])
      setTargets(tRes.data)
      setEndpoints(eRes.data)
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load discovered endpoints.'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void loadData()
  }, [selectedTargetId, methodFilter, authFilter])

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    void loadData()
  }

  const handleRunDiscovery = async () => {
    if (!selectedTargetId) {
      setError('Select an API Target to run OpenAPI endpoint discovery.')
      return
    }
    setError('')
    setNotice('')
    setRunning(true)
    try {
      const res = await apiClient.post<{ endpoints_discovered: number; source: string }>(
        `/discovery/targets/${selectedTargetId}/run`
      )
      setNotice(
        `Discovered ${res.data.endpoints_discovered} endpoints (source: ${res.data.source}).`
      )
      await loadData()
    } catch (err) {
      setError(extractErrorMessage(err, 'Endpoint discovery failed.'))
    } finally {
      setRunning(false)
    }
  }

  const sensitivityBadge = (level: string) => {
    const map: Record<string, string> = {
      critical: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
      high: 'border-orange-500/40 bg-orange-500/15 text-orange-300',
      medium: 'border-amber-500/40 bg-amber-500/15 text-amber-200',
      low: 'border-slate-700 bg-slate-900 text-slate-300',
    }
    return map[level] || map.low
  }

  return (
    <AppLayout
      title="API Endpoint Discovery"
      subtitle="Parse OpenAPI 3.x / Swagger 2.0 specs to inventory endpoints, parameters, auth requirements, and sensitive routes"
      actions={
        <button
          type="button"
          onClick={() => void handleRunDiscovery()}
          disabled={running || !selectedTargetId}
          className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-blue-600 to-violet-600 px-3.5 py-2 text-xs font-semibold text-white hover:from-blue-500 hover:to-violet-500 disabled:opacity-50"
        >
          <Play className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{running ? 'Discovering…' : 'Run Discovery'}</span>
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

      {/* Search & Filters */}
      <section className="soc-panel mb-6 p-4" aria-label="Filter discovered endpoints">
        <form onSubmit={handleSearchSubmit} className="grid grid-cols-1 gap-3 md:grid-cols-5">
          <div>
            <label htmlFor="disc-target" className="block text-[11px] font-medium text-slate-400">
              API Target
            </label>
            <select
              id="disc-target"
              value={selectedTargetId}
              onChange={(e) => setSelectedTargetId(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="">All Registered Targets</option>
              {targets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-2">
            <label htmlFor="disc-search" className="block text-[11px] font-medium text-slate-400">
              Search Path or Summary
            </label>
            <div className="mt-1 flex gap-2">
              <input
                id="disc-search"
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="/api/v1/orders, admin, token…"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
              />
              <button
                type="submit"
                aria-label="Search endpoints"
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-200 hover:bg-slate-800"
              >
                <Search className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
          </div>

          <div>
            <label htmlFor="disc-method" className="block text-[11px] font-medium text-slate-400">
              HTTP Method
            </label>
            <select
              id="disc-method"
              value={methodFilter}
              onChange={(e) => setMethodFilter(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="">All Methods</option>
              {['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'].map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="disc-auth" className="block text-[11px] font-medium text-slate-400">
              Auth Requirement
            </label>
            <select
              id="disc-auth"
              value={authFilter}
              onChange={(e) => setAuthFilter(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="">All</option>
              <option value="true">Auth Required</option>
              <option value="false">Public / Unspecified</option>
            </select>
          </div>
        </form>
      </section>

      {/* Endpoints Table */}
      <section className="soc-panel p-5" aria-labelledby="disc-table-title">
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Compass className="h-4 w-4 text-blue-400" aria-hidden="true" />
            <h2 id="disc-table-title" className="text-sm font-semibold text-white">
              Discovered Endpoints ({endpoints.length})
            </h2>
          </div>
        </div>

        {loading ? (
          <p className="py-8 text-center text-sm text-slate-400">Loading endpoints…</p>
        ) : endpoints.length === 0 ? (
          <p className="py-8 text-center text-sm text-slate-400">
            No endpoints discovered yet. Select a target above and click "Run Discovery".
          </p>
        ) : (
          <div className="table-wrapper max-h-[65vh]" tabIndex={0} role="region" aria-labelledby="disc-table-title">
            <table className="w-full text-left text-xs">
              <caption className="visually-hidden">Discovered API endpoints and security metadata</caption>
              <thead className="sticky top-0 border-b border-slate-800 bg-[#0d1424] text-slate-400">
                <tr>
                  <th scope="col" className="py-2.5 pr-4">Endpoint</th>
                  <th scope="col" className="py-2.5 pr-4">HTTP Method</th>
                  <th scope="col" className="py-2.5 pr-4">Authentication Required</th>
                  <th scope="col" className="py-2.5 pr-4">Parameters</th>
                  <th scope="col" className="py-2.5 pr-4">Discovery Status</th>
                  <th scope="col" className="py-2.5 pr-4">Security Assessment Status</th>
                  <th scope="col" className="py-2.5">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {endpoints.map((ep) => (
                  <tr key={ep.id} className="hover:bg-slate-900/50">
                    <td className="py-3 pr-4">
                      <div className="font-mono font-medium text-blue-200">{ep.path}</div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-400">
                        <span>{ep.target_name}</span>
                        <span
                          className={`rounded border px-1.5 py-0.2 capitalize ${sensitivityBadge(
                            ep.sensitivity_level
                          )}`}
                        >
                          {ep.sensitivity_level} sensitivity
                        </span>
                      </div>
                    </td>
                    <td className="py-3 pr-4">
                      <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-200">
                        {ep.method}
                      </span>
                    </td>
                    <td className="py-3 pr-4">
                      {ep.auth_required ? (
                        <span className="inline-flex items-center gap-1 text-emerald-300">
                          <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                          Required
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-amber-300">
                          <Unlock className="h-3.5 w-3.5" aria-hidden="true" />
                          Public / None
                        </span>
                      )}
                    </td>
                    <td className="py-3 pr-4 text-slate-300">
                      {ep.parameters.length > 0
                        ? ep.parameters.map((p) => `${p.name} (${p.in})`).slice(0, 3).join(', ') +
                          (ep.parameters.length > 3 ? ` +${ep.parameters.length - 3}` : '')
                        : 'None'}
                    </td>
                    <td className="py-3 pr-4 capitalize text-slate-300">{ep.discovery_status}</td>
                    <td className="py-3 pr-4 capitalize">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[11px] ${
                          ep.assessment_status === 'assessed'
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : 'bg-slate-800 text-slate-300'
                        }`}
                      >
                        {ep.assessment_status}
                      </span>
                    </td>
                    <td className="py-3">
                      <button
                        type="button"
                        onClick={() => setDetailEp(ep)}
                        aria-label={`Inspect ${ep.method} ${ep.path}`}
                        className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-800"
                      >
                        <Eye className="h-3 w-3" aria-hidden="true" />
                        Details
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <ModalDialog
        open={Boolean(detailEp)}
        title={detailEp ? `${detailEp.method} ${detailEp.path}` : 'Endpoint Details'}
        onClose={() => setDetailEp(null)}
      >
        {detailEp && (
          <div className="space-y-4 text-xs">
            <p className="text-slate-300">{detailEp.summary || 'No summary documented in OpenAPI spec.'}</p>

            <div>
              <h2 className="mb-1.5 font-semibold text-slate-200">Sensitivity Analysis</h2>
              {detailEp.sensitivity_reasons.length > 0 ? (
                <ul className="list-disc space-y-1 pl-4 text-amber-200">
                  {detailEp.sensitivity_reasons.map((r, idx) => (
                    <li key={idx}>{r}</li>
                  ))}
                </ul>
              ) : (
                <p className="text-slate-400">Standard low-sensitivity endpoint.</p>
              )}
            </div>

            <div>
              <h2 className="mb-1.5 font-semibold text-slate-200">Request Parameters</h2>
              <pre className="overflow-x-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-slate-300">
                {JSON.stringify(detailEp.parameters, null, 2)}
              </pre>
            </div>

            <div>
              <h2 className="mb-1.5 font-semibold text-slate-200">Response Schema Structure</h2>
              <pre className="overflow-x-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-slate-300">
                {JSON.stringify(detailEp.response_schema, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </ModalDialog>
    </AppLayout>
  )
}
