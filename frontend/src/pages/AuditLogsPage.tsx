import React, { useEffect, useState } from 'react'
import { ScrollText, Search } from 'lucide-react'
import { AppLayout } from '../layouts/AppLayout'
import { apiClient, extractErrorMessage } from '../services/api'
import type { AuditLogRecord } from '../types'
import { formatDateTime } from '../utils/formatters'

export function AuditLogsPage() {
  const [logs, setLogs] = useState<AuditLogRecord[]>([])
  const [actionFilter, setActionFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [error, setError] = useState('')

  const loadLogs = async () => {
    try {
      const res = await apiClient.get<AuditLogRecord[]>('/audit-logs', {
        params: {
          action: actionFilter || undefined,
          status: statusFilter || undefined,
        },
      })
      setLogs(res.data)
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load audit logs.'))
    }
  }

  useEffect(() => {
    void loadLogs()
  }, [statusFilter])

  const handleFilterSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    void loadLogs()
  }

  return (
    <AppLayout
      title="Security Audit Logs"
      subtitle="Immutable chronological record of user sign-ins, target verification, scans, triage, and report downloads"
    >
      {error && (
        <div role="alert" className="mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      )}

      <section className="soc-panel mb-6 p-4" aria-label="Filter audit logs">
        <form onSubmit={handleFilterSubmit} className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <div className="sm:col-span-2">
            <label htmlFor="al-action" className="block text-[11px] font-medium text-slate-400">
              Action Filter
            </label>
            <div className="mt-1 flex gap-2">
              <input
                id="al-action"
                value={actionFilter}
                onChange={(e) => setActionFilter(e.target.value)}
                placeholder="SCAN_STARTED, REPORT_DOWNLOADED, TARGET_CREATED…"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
              />
              <button
                type="submit"
                aria-label="Filter audit logs"
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-200 hover:bg-slate-800"
              >
                <Search className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
          </div>

          <div>
            <label htmlFor="al-status" className="block text-[11px] font-medium text-slate-400">
              Outcome
            </label>
            <select
              id="al-status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="">All Outcomes</option>
              <option value="success">Success</option>
              <option value="denied">Denied</option>
              <option value="error">Error</option>
            </select>
          </div>
        </form>
      </section>

      <section className="soc-panel p-5" aria-labelledby="al-table-h">
        <div className="mb-3 flex items-center gap-2">
          <ScrollText className="h-4 w-4 text-blue-400" aria-hidden="true" />
          <h2 id="al-table-h" className="text-sm font-semibold text-white">
            Recorded Audit Events ({logs.length})
          </h2>
        </div>

        <div className="table-wrapper max-h-[65vh]" tabIndex={0} role="region" aria-labelledby="al-table-h">
          <table className="w-full text-left text-xs">
            <caption className="visually-hidden">Chronological security audit trail</caption>
            <thead className="sticky top-0 border-b border-slate-800 bg-[#0d1424] text-slate-400">
              <tr>
                <th scope="col" className="py-2.5 pr-4">Timestamp</th>
                <th scope="col" className="py-2.5 pr-4">Actor</th>
                <th scope="col" className="py-2.5 pr-4">Action</th>
                <th scope="col" className="py-2.5 pr-4">Resource</th>
                <th scope="col" className="py-2.5 pr-4">Outcome</th>
                <th scope="col" className="py-2.5">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {logs.map((entry) => (
                <tr key={entry.id}>
                  <td className="py-2.5 pr-4 text-slate-400">{formatDateTime(entry.created_at)}</td>
                  <td className="py-2.5 pr-4 font-medium text-slate-200">{entry.username_snapshot}</td>
                  <td className="py-2.5 pr-4 font-mono text-blue-300">{entry.action}</td>
                  <td className="py-2.5 pr-4 font-mono text-slate-300">
                    {entry.resource_type} {entry.resource_id ? `#${entry.resource_id}` : ''}
                  </td>
                  <td className="py-2.5 pr-4">
                    <span
                      className={`rounded-full px-2 py-0.5 text-[11px] capitalize ${
                        entry.status === 'success'
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'bg-rose-500/15 text-rose-300'
                      }`}
                    >
                      {entry.status}
                    </span>
                  </td>
                  <td className="py-2.5 font-mono text-[11px] text-slate-400">
                    {JSON.stringify(entry.details_json)}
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
