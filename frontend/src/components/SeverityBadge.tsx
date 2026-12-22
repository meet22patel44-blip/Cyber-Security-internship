import { AlertOctagon, AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react'
import { SEVERITY_STYLES } from '../utils/formatters'

export function SeverityBadge({ severity }: { severity: string }) {
  const key = severity.toLowerCase()
  const style = SEVERITY_STYLES[key] || SEVERITY_STYLES.informational

  const Icon =
    key === 'critical'
      ? AlertOctagon
      : key === 'high'
        ? ShieldAlert
        : key === 'medium'
          ? AlertTriangle
          : key === 'low'
            ? Info
            : Info

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${style.badge}`}
    >
      <Icon className="h-3.5 w-3.5" aria-hidden="true" />
      <span>{style.label}</span>
    </span>
  )
}

export function VerificationBadge({ status }: { status: string }) {
  const normalized = status.toLowerCase()
  const map: Record<string, string> = {
    confirmed: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
    potential: 'bg-amber-500/15 text-amber-200 border-amber-500/40',
    remediated: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
    false_positive: 'bg-slate-500/20 text-slate-300 border-slate-500/40',
    accepted_risk: 'bg-purple-500/15 text-purple-300 border-purple-500/40',
  }
  const cls = map[normalized] || map.potential
  const label = normalized.replace('_', ' ').replace(/\b\w/g, (m) => m.toUpperCase())
  return (
    <span className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-medium ${cls}`}>
      {normalized === 'remediated' && <CheckCircle2 className="h-3 w-3" aria-hidden="true" />}
      <span>{label}</span>
    </span>
  )
}
