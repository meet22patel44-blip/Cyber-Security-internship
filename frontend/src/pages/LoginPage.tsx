import React, { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Lock, Shield, Terminal } from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { extractErrorMessage } from '../services/api'

export function LoginPage() {
  const { login } = useAuth()
  const navigate = useNavigate()
  const [identifier, setIdentifier] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setSubmitting(true)
    try {
      await login(identifier, password)
      navigate('/')
    } catch (err) {
      setError(extractErrorMessage(err, 'Unable to sign in.'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <main className="flex min-h-screen items-center justify-center bg-[#070b14] px-4 py-12">
      <div className="w-full max-w-md space-y-6">
        <div className="text-center">
          <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-gradient-to-br from-blue-600 to-violet-600 shadow-lg shadow-blue-950/60">
            <Shield className="h-6 w-6 text-white" aria-hidden="true" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-white">APISentinel</h1>
          <p className="mt-1 text-sm text-slate-400">
            Discover Vulnerabilities. Analyze Risks. Secure Your APIs.
          </p>
        </div>

        <section className="soc-panel p-6 sm:p-8" aria-labelledby="login-heading">
          <h2 id="login-heading" className="text-lg font-semibold text-white">
            Operator Sign In
          </h2>
          <p className="mt-1 text-xs text-slate-400">
            Authenticate to access authorized API assessments and audit reports.
          </p>

          {error && (
            <div
              role="alert"
              className="mt-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-sm text-rose-200"
            >
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="mt-5 space-y-4">
            <div>
              <label htmlFor="login-identifier" className="block text-xs font-medium text-slate-300">
                Username or Email
              </label>
              <input
                id="login-identifier"
                type="text"
                autoComplete="username"
                required
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
                placeholder="analyst@apisentinel.local"
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950/80 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500"
              />
            </div>

            <div>
              <label htmlFor="login-password" className="block text-xs font-medium text-slate-300">
                Password
              </label>
              <input
                id="login-password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950/80 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500"
              />
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-blue-600 to-violet-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:from-blue-500 hover:to-violet-500 disabled:opacity-60"
            >
              <Lock className="h-4 w-4" aria-hidden="true" />
              <span>{submitting ? 'Authenticating…' : 'Sign In'}</span>
            </button>
          </form>

          <div className="mt-5 rounded-lg border border-slate-800 bg-slate-900/60 p-3 text-xs text-slate-400">
            <div className="mb-1 flex items-center gap-1.5 font-medium text-slate-300">
              <Terminal className="h-3.5 w-3.5 text-blue-400" aria-hidden="true" />
              <span>Local Dev Seed Accounts</span>
            </div>
            <div>Admin: <code>admin</code> / <code>Admin@Sentinel123!</code></div>
            <div>Analyst: <code>analyst</code> / <code>Analyst@Sentinel123!</code></div>
          </div>

          <p className="mt-5 text-center text-xs text-slate-400">
            Need an analyst account?{' '}
            <Link to="/register" className="font-medium text-blue-400 hover:text-blue-300">
              Register here
            </Link>
          </p>
        </section>
      </div>
    </main>
  )
}
