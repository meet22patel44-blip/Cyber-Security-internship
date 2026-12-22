import React, { useEffect, useState } from 'react'
import { Download, FileSpreadsheet, FileText, FileJson, Plus } from 'lucide-react'
import { AppLayout } from '../layouts/AppLayout'
import { apiClient, extractErrorMessage } from '../services/api'
import type { ReportRecord, ScanJob } from '../types'
import { formatDateTime } from '../utils/formatters'

export function ReportsPage() {
  const [scans, setScans] = useState<ScanJob[]>([])
  const [reports, setReports] = useState<ReportRecord[]>([])
  const [selectedScanId, setSelectedScanId] = useState('')
  const [format, setFormat] = useState<'pdf' | 'json' | 'csv'>('pdf')
  const [generating, setGenerating] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const loadData = async () => {
    try {
      const [sRes, rRes] = await Promise.all([
        apiClient.get<ScanJob[]>('/scans'),
        apiClient.get<ReportRecord[]>('/reports'),
      ])
      setScans(sRes.data)
      setReports(rRes.data)
      if (!selectedScanId && sRes.data.length > 0) {
        setSelectedScanId(String(sRes.data[0].id))
      }
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load reports.'))
    }
  }

  useEffect(() => {
    void loadData()
  }, [])

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!selectedScanId) return
    setError('')
    setNotice('')
    setGenerating(true)
    try {
      const res = await apiClient.post<ReportRecord>('/reports/generate', {
        scan_id: Number(selectedScanId),
        format,
      })
      setNotice(`Generated ${res.data.format.toUpperCase()} report ${res.data.report_uid}.`)
      await loadData()
    } catch (err) {
      setError(extractErrorMessage(err, 'Report generation failed.'))
    } finally {
      setGenerating(false)
    }
  }

  const handleDownload = async (report: ReportRecord) => {
    try {
      const res = await apiClient.get(`/reports/${report.id}/download`, {
        responseType: 'blob',
      })
      const blobUrl = URL.createObjectURL(res.data)
      const link = document.createElement('a')
      link.href = blobUrl
      link.download = `${report.report_uid}.${report.format}`
      document.body.appendChild(link)
      link.click()
      link.remove()
      URL.revokeObjectURL(blobUrl)
      await loadData()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to download report.'))
    }
  }

  return (
    <AppLayout
      title="Security Audit Reports"
      subtitle="Generate and download 12-section executive PDF, JSON, and CSV audit reports"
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

      <section className="soc-panel mb-6 p-5" aria-labelledby="gen-report-h">
        <h2 id="gen-report-h" className="mb-4 text-base font-semibold text-white">
          Generate Security Audit Report
        </h2>
        <form onSubmit={handleGenerate} className="grid grid-cols-1 gap-4 md:grid-cols-4">
          <div className="md:col-span-2">
            <label htmlFor="rep-scan" className="block text-xs font-medium text-slate-300">
              Scan Assessment
            </label>
            <select
              id="rep-scan"
              required
              value={selectedScanId}
              onChange={(e) => setSelectedScanId(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="">Select scan…</option>
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.scan_uid} — {s.target_name} ({s.status}, {s.total_findings} findings)
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="rep-fmt" className="block text-xs font-medium text-slate-300">
              Export Format
            </label>
            <select
              id="rep-fmt"
              value={format}
              onChange={(e) => setFormat(e.target.value as 'pdf' | 'json' | 'csv')}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="pdf">PDF Executive Report (12 Sections)</option>
              <option value="json">JSON Machine Export</option>
              <option value="csv">CSV Tabular Export</option>
            </select>
          </div>

          <div className="flex items-end">
            <button
              type="submit"
              disabled={generating || !selectedScanId}
              className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-blue-600 to-violet-600 px-4 py-2 text-xs font-semibold text-white hover:from-blue-500 hover:to-violet-500 disabled:opacity-50"
            >
              <Plus className="h-4 w-4" aria-hidden="true" />
              <span>{generating ? 'Generating…' : 'Generate Report'}</span>
            </button>
          </div>
        </form>
      </section>

      <section className="soc-panel p-5" aria-labelledby="rep-list-h">
        <h2 id="rep-list-h" className="mb-3 text-sm font-semibold text-white">
          Report Archive ({reports.length})
        </h2>

        {reports.length === 0 ? (
          <p className="py-8 text-center text-sm text-slate-400">No reports generated yet.</p>
        ) : (
          <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="rep-list-h">
            <table className="w-full text-left text-xs">
              <caption className="visually-hidden">Generated security audit reports and download counts</caption>
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th scope="col" className="py-2.5 pr-4">Report ID</th>
                  <th scope="col" className="py-2.5 pr-4">Target / Scan</th>
                  <th scope="col" className="py-2.5 pr-4">Format</th>
                  <th scope="col" className="py-2.5 pr-4">Size</th>
                  <th scope="col" className="py-2.5 pr-4">Downloads</th>
                  <th scope="col" className="py-2.5 pr-4">Generated</th>
                  <th scope="col" className="py-2.5">Download</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {reports.map((r) => (
                  <tr key={r.id}>
                    <td className="py-3 pr-4 font-mono text-blue-300">{r.report_uid}</td>
                    <td className="py-3 pr-4">
                      <div className="font-medium text-slate-100">{r.target_name}</div>
                      <div className="font-mono text-[11px] text-slate-400">{r.scan_uid}</div>
                    </td>
                    <td className="py-3 pr-4 uppercase">
                      <span className="inline-flex items-center gap-1 rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-200">
                        {r.format === 'pdf' ? (
                          <FileText className="h-3 w-3 text-rose-300" aria-hidden="true" />
                        ) : r.format === 'json' ? (
                          <FileJson className="h-3 w-3 text-blue-300" aria-hidden="true" />
                        ) : (
                          <FileSpreadsheet className="h-3 w-3 text-emerald-300" aria-hidden="true" />
                        )}
                        {r.format}
                      </span>
                    </td>
                    <td className="py-3 pr-4 text-slate-300">{(r.file_size_bytes / 1024).toFixed(1)} KB</td>
                    <td className="py-3 pr-4 text-slate-300">{r.download_count}</td>
                    <td className="py-3 pr-4 text-slate-400">{formatDateTime(r.created_at)}</td>
                    <td className="py-3">
                      <button
                        type="button"
                        onClick={() => void handleDownload(r)}
                        className="inline-flex items-center gap-1 rounded-lg border border-blue-500/40 bg-blue-500/15 px-2.5 py-1.5 text-[11px] font-medium text-blue-200 hover:bg-blue-500/25"
                      >
                        <Download className="h-3.5 w-3.5" aria-hidden="true" />
                        Download
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </AppLayout>
  )
}
