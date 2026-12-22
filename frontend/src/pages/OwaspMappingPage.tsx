import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { ShieldCheck } from 'lucide-react'
import { AppLayout } from '../layouts/AppLayout'
import { apiClient, extractErrorMessage } from '../services/api'
import { OWASP_API_TOP_10 } from '../utils/formatters'

interface OwaspSummaryRow {
  category: string
  name: string
  total: number
  critical: number
  high: number
  medium: number
  low: number
  informational: number
}

export function OwaspMappingPage() {
  const [rows, setRows] = useState<OwaspSummaryRow[]>([])
  const [error, setError] = useState('')

  useEffect(() => {
    const run = async () => {
      try {
        const res = await apiClient.get<OwaspSummaryRow[]>('/owasp/summary')
        setRows(res.data)
      } catch (err) {
        setError(extractErrorMessage(err, 'Failed to load OWASP API Top 10 summary.'))
      }
    }
    void run()
  }, [])

  return (
    <AppLayout
      title="OWASP API Security Top 10 (2023)"
      subtitle="Live vulnerability mapping across all ten OWASP API Security categories"
    >
      {error && (
        <div role="alert" className="mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {rows.map((row) => {
          const meta = OWASP_API_TOP_10[row.category]
          return (
            <article key={row.category} className="soc-panel flex flex-col justify-between p-5">
              <div>
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <span className="inline-block rounded bg-violet-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-violet-300">
                      {row.category}
                    </span>
                    <h2 className="mt-1.5 text-base font-semibold text-white">{row.name}</h2>
                  </div>
                  <div className="text-right">
                    <div className="text-[11px] text-slate-400">Active Findings</div>
                    <div className="text-xl font-bold text-slate-100">{row.total}</div>
                  </div>
                </div>

                {meta && (
                  <>
                    <p className="mt-2.5 text-xs text-slate-300">{meta.summary}</p>
                    <div className="mt-3 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs">
                      <div className="flex items-center gap-1.5 font-semibold text-emerald-300">
                        <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Prevention Baseline</span>
                      </div>
                      <p className="mt-1 text-slate-400">{meta.prevention}</p>
                    </div>
                  </>
                )}
              </div>

              <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-3 text-xs">
                <div className="flex gap-2 text-[11px]">
                  <span className="text-rose-300">Crit: {row.critical}</span>
                  <span className="text-orange-300">High: {row.high}</span>
                  <span className="text-amber-200">Med: {row.medium}</span>
                  <span className="text-sky-300">Low: {row.low}</span>
                </div>
                <Link
                  to="/vulnerabilities"
                  className="text-xs font-medium text-blue-400 hover:text-blue-300"
                >
                  View Findings →
                </Link>
              </div>
            </article>
          )
        })}
      </div>
    </AppLayout>
  )
}
