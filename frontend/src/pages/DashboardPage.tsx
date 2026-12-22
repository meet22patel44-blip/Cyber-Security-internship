import React, { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Activity,
  AlertOctagon,
  Award,
  CheckCircle2,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Target,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { AppLayout } from '../layouts/AppLayout'
import { apiClient, extractErrorMessage } from '../services/api'
import type { DashboardData } from '../types'
import { SEVERITY_STYLES, scoreColorClass } from '../utils/formatters'

const STATUS_COLORS: Record<string, string> = {
  confirmed: '#fb7185',
  potential: '#fbbf24',
  remediated: '#34d399',
  false_positive: '#94a3b8',
  accepted_risk: '#a78bfa',
}

export function DashboardPage() {
  const [data, setData] = useState<DashboardData | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const loadDashboard = async () => {
    setLoading(true)
    setError('')
    try {
      const res = await apiClient.get<DashboardData>('/analytics/dashboard')
      setData(res.data)
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load live dashboard metrics.'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void loadDashboard()
  }, [])

  const m = data?.metrics

  const metricCards = [
    { label: 'Total API Targets', value: m?.total_targets ?? 0, icon: Target, tone: 'text-blue-400' },
    { label: 'Total Scans', value: m?.total_scans ?? 0, icon: Radar, tone: 'text-violet-400' },
    {
      label: 'Vulnerabilities Detected',
      value: m?.vulnerabilities_detected ?? 0,
      icon: ShieldAlert,
      tone: 'text-amber-300',
    },
    {
      label: 'Critical Vulnerabilities',
      value: m?.critical_vulnerabilities ?? 0,
      icon: AlertOctagon,
      tone: 'text-rose-400',
    },
    {
      label: 'High-Risk Vulnerabilities',
      value: m?.high_risk_vulnerabilities ?? 0,
      icon: ShieldAlert,
      tone: 'text-orange-400',
    },
    {
      label: 'APIs Secured',
      value: m?.apis_secured ?? 0,
      icon: ShieldCheck,
      tone: 'text-emerald-400',
    },
    {
      label: 'Average Security Score',
      value: m ? `${m.average_security_score}/100` : '0/100',
      icon: Award,
      tone: scoreColorClass(m?.average_security_score),
    },
    {
      label: 'Active Scan Jobs',
      value: m?.active_scan_jobs ?? 0,
      icon: Activity,
      tone: 'text-sky-400',
    },
  ]

  return (
    <AppLayout
      title="Security Operations Dashboard"
      subtitle="Live vulnerability telemetry and API posture derived directly from completed scans"
      actions={
        <button
          type="button"
          onClick={() => void loadDashboard()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Refresh</span>
        </button>
      }
    >
      {error && (
        <div role="alert" className="mb-5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      )}

      {/* 8 Metric Cards */}
      <section aria-label="Security Key Metrics" className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {metricCards.map((card) => {
          const Icon = card.icon
          return (
            <div key={card.label} className="soc-panel p-4 transition hover:border-blue-500/30">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-400">{card.label}</span>
                <Icon className={`h-4 w-4 ${card.tone}`} aria-hidden="true" />
              </div>
              <div className={`mt-2.5 text-2xl font-bold tracking-tight ${card.tone}`}>{card.value}</div>
            </div>
          )
        })}
      </section>

      {/* Onboarding CTA if empty */}
      {!loading && data && data.metrics.total_targets === 0 && (
        <section className="soc-panel mt-6 flex flex-wrap items-center justify-between gap-4 border-blue-500/30 p-6">
          <div>
            <h2 className="text-base font-semibold text-white">No API Targets Assessed Yet</h2>
            <p className="mt-1 text-sm text-slate-400">
              Register an authorized API target (or connect the local vulnerable API lab on port 8001) to begin automated discovery and scanning.
            </p>
          </div>
          <Link
            to="/targets"
            className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-blue-600 to-violet-600 px-4 py-2 text-sm font-semibold text-white hover:from-blue-500 hover:to-violet-500"
          >
            <Target className="h-4 w-4" aria-hidden="true" />
            <span>Register API Target</span>
          </Link>
        </section>
      )}

      {/* 6 Charts */}
      <section aria-label="Security Analytics Charts" className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-2">
        <ChartPanel title="Vulnerability Severity Distribution">
          {data?.severity_distribution?.some((d) => d.count > 0) ? (
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={data.severity_distribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="severity" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', color: '#f1f5f9' }} />
                <Bar dataKey="count" name="Findings" radius={[6, 6, 0, 0]}>
                  {data.severity_distribution.map((entry) => (
                    <Cell
                      key={entry.key}
                      fill={SEVERITY_STYLES[entry.key]?.color || '#60a5fa'}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <EmptyChartState text="Complete a security scan to view severity distribution." />
          )}
        </ChartPanel>

        <ChartPanel title="Security Score Trend">
          {data?.score_trend?.length ? (
            <ResponsiveContainer width="100%" height={260}>
              <AreaChart data={data.score_trend}>
                <defs>
                  <linearGradient id="scoreGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.45} />
                    <stop offset="95%" stopColor="#8b5cf6" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="date" stroke="#94a3b8" fontSize={11} />
                <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={12} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', color: '#f1f5f9' }} />
                <Area
                  type="monotone"
                  dataKey="security_score"
                  name="Security Score"
                  stroke="#60a5fa"
                  fill="url(#scoreGrad)"
                  strokeWidth={2}
                />
              </AreaChart>
            </ResponsiveContainer>
          ) : (
            <EmptyChartState text="Historical security score points appear after scans complete." />
          )}
        </ChartPanel>

        <ChartPanel title="Vulnerabilities by OWASP Category">
          {data?.owasp_distribution?.length ? (
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={data.owasp_distribution} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis type="number" stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <YAxis type="category" dataKey="category" stroke="#cbd5e1" width={92} fontSize={12} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', color: '#f1f5f9' }} />
                <Bar dataKey="count" name="Findings" fill="#8b5cf6" radius={[0, 6, 6, 0]} />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <EmptyChartState text="OWASP API Top 10 counts appear once vulnerabilities are detected." />
          )}
        </ChartPanel>

        <ChartPanel title="Scan Activity Timeline">
          {data?.scan_activity_timeline?.length ? (
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={data.scan_activity_timeline}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="date" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', color: '#f1f5f9' }} />
                <Legend />
                <Bar dataKey="completed" name="Completed Scans" fill="#3b82f6" radius={[4, 4, 0, 0]} />
                <Bar dataKey="findings" name="Findings" fill="#a855f7" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <EmptyChartState text="No scan activity recorded yet." />
          )}
        </ChartPanel>

        <ChartPanel title="API Security Comparison">
          {data?.api_security_comparison?.length ? (
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={data.api_security_comparison}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="target_name" stroke="#94a3b8" fontSize={11} />
                <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={12} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', color: '#f1f5f9' }} />
                <Bar dataKey="security_score" name="Security Score" fill="#10b981" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <EmptyChartState text="Register and scan API targets to compare scores." />
          )}
        </ChartPanel>

        <ChartPanel title="Vulnerability Remediation Progress">
          {data?.remediation_progress?.length ? (
            <ResponsiveContainer width="100%" height={260}>
              <PieChart>
                <Pie
                  data={data.remediation_progress}
                  dataKey="count"
                  nameKey="status"
                  cx="50%"
                  cy="50%"
                  innerRadius={52}
                  outerRadius={88}
                  paddingAngle={3}
                >
                  {data.remediation_progress.map((entry) => (
                    <Cell
                      key={entry.key}
                      fill={STATUS_COLORS[entry.key] || '#60a5fa'}
                    />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', color: '#f1f5f9' }} />
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <EmptyChartState text="Triage findings to track remediation progress." />
          )}
        </ChartPanel>
      </section>
    </AppLayout>
  )
}

function ChartPanel({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="soc-panel p-5">
      <h2 className="mb-4 text-sm font-semibold text-slate-200">{title}</h2>
      {children}
    </div>
  )
}

function EmptyChartState({ text }: { text: string }) {
  return (
    <div className="flex h-[260px] flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-slate-800 text-center text-xs text-slate-400">
      <CheckCircle2 className="h-5 w-5 text-slate-500" aria-hidden="true" />
      <span>{text}</span>
    </div>
  )
}
