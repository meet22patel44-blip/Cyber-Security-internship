import React, { useEffect, useState } from 'react'
import { NavLink, useLocation, useNavigate } from 'react-router-dom'
import {
  Activity,
  Bot,
  Compass,
  FileText,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Radar,
  ScrollText,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Target,
  User as UserIcon,
  X,
} from 'lucide-react'
import { useAuth } from '../context/AuthContext'

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/targets', label: 'API Targets', icon: Target },
  { to: '/discovery', label: 'API Discovery', icon: Compass },
  { to: '/scans', label: 'Security Scans', icon: Radar },
  { to: '/vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlert },
  { to: '/owasp', label: 'OWASP Mapping', icon: ShieldCheck },
  { to: '/ai-assistant', label: 'AI Security Assistant', icon: Bot },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/history', label: 'Scan History', icon: History },
  { to: '/audit-logs', label: 'Audit Logs', icon: ScrollText },
  { to: '/settings', label: 'Settings', icon: Settings },
  { to: '/profile', label: 'Profile', icon: UserIcon },
]

export function AppLayout({
  title,
  subtitle,
  actions,
  children,
}: {
  title: string
  subtitle?: string
  actions?: React.ReactNode
  children: React.ReactNode
}) {
  const { user, logout } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)

  useEffect(() => {
    document.title = `${title} | APISentinel`
    setMobileMenuOpen(false)
  }, [title, location.pathname])

  const handleLogout = async () => {
    await logout()
    navigate('/login')
  }

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100 lg:flex">
      <a
        href="#main-content"
        className="visually-hidden fixed left-4 top-4 z-50 rounded-md bg-blue-600 px-3 py-2 text-sm font-medium text-white shadow-lg"
      >
        Skip to content
      </a>

      {/* Desktop Sidebar & Responsive Drawer */}
      <aside
        className={`${
          mobileMenuOpen ? 'fixed inset-0 z-40 flex' : 'hidden'
        } lg:sticky lg:top-0 lg:flex lg:h-screen lg:w-64 lg:shrink-0 lg:flex-col`}
      >
        <div
          className={`${
            mobileMenuOpen ? 'fixed inset-0 bg-slate-950/75 lg:hidden' : 'hidden'
          }`}
          onClick={() => setMobileMenuOpen(false)}
          aria-hidden="true"
        />

        <div className="relative z-50 flex h-full w-64 flex-col border-r border-slate-800/80 bg-[#0a101f]">
          <div className="flex items-center justify-between border-b border-slate-800/80 px-5 py-4">
            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-blue-600 to-violet-600 shadow-md shadow-blue-950/60">
                <Shield className="h-5 w-5 text-white" aria-hidden="true" />
              </div>
              <div>
                <div className="text-sm font-bold tracking-wide text-white">APISentinel</div>
                <div className="text-[11px] text-slate-400">API Security SOC</div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              aria-label="Close navigation menu"
              className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white lg:hidden"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>

          <nav aria-label="Primary" className="flex-1 space-y-1 overflow-y-auto px-3 py-4">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.to === '/'}
                  className={({ isActive }) =>
                    `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                      isActive
                        ? 'bg-gradient-to-r from-blue-600/25 to-violet-600/20 text-blue-200 border border-blue-500/30'
                        : 'text-slate-300 hover:bg-slate-800/60 hover:text-white border border-transparent'
                    }`
                  }
                >
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{item.label}</span>
                </NavLink>
              )
            })}
          </nav>

          <div className="border-t border-slate-800/80 p-3">
            <div className="mb-2 flex items-center gap-2.5 rounded-lg bg-slate-900/80 px-3 py-2">
              <div className="flex h-8 w-8 items-center justify-center rounded-full bg-blue-600/20 text-xs font-semibold text-blue-300">
                {(user?.full_name || user?.username || 'U').slice(0, 2).toUpperCase()}
              </div>
              <div className="min-w-0 flex-1">
                <div className="truncate text-xs font-medium text-slate-100">
                  {user?.full_name || user?.username}
                </div>
                <div className="truncate text-[11px] uppercase tracking-wider text-violet-300">
                  {user?.role?.name || 'analyst'}
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={handleLogout}
              className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700/80 bg-slate-900/70 px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-200"
            >
              <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Sign Out</span>
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Workspace */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#070b14]/90 px-4 py-3.5 backdrop-blur-md sm:px-6 lg:px-8">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => setMobileMenuOpen(true)}
                aria-expanded={mobileMenuOpen}
                aria-label="Open navigation menu"
                className="rounded-lg border border-slate-800 bg-slate-900 p-2 text-slate-300 hover:bg-slate-800 lg:hidden"
              >
                <Menu className="h-4 w-4" aria-hidden="true" />
              </button>
              <div>
                <h1 id="main-content" tabIndex={-1} className="text-lg font-semibold text-white sm:text-xl">
                  {title}
                </h1>
                {subtitle && <p className="text-xs text-slate-400 sm:text-sm">{subtitle}</p>}
              </div>
            </div>
            <div className="flex items-center gap-2.5">
              <span className="hidden items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs text-emerald-300 sm:inline-flex">
                <Activity className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Authorized Testing Mode</span>
              </span>
              {actions}
            </div>
          </div>
        </header>

        <main className="flex-1 px-4 py-6 sm:px-6 lg:px-8">{children}</main>
      </div>
    </div>
  )
}
