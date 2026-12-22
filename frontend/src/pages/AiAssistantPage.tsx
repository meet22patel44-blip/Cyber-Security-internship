import React, { useEffect, useState } from 'react'
import { Bot, Sparkles } from 'lucide-react'
import { AppLayout } from '../layouts/AppLayout'
import { apiClient, extractErrorMessage } from '../services/api'
import type { ScanJob, Vulnerability } from '../types'

export function AiAssistantPage() {
  const [scans, setScans] = useState<ScanJob[]>([])
  const [vulns, setVulns] = useState<Vulnerability[]>([])
  const [modeType, setModeType] = useState<'vulnerability' | 'scan'>('vulnerability')
  const [selectedVulnId, setSelectedVulnId] = useState('')
  const [selectedScanId, setSelectedScanId] = useState('')
  const [audience, setAudience] = useState<'developer' | 'executive'>('developer')
  const [question, setQuestion] = useState('')
  const [responseText, setResponseText] = useState('')
  const [engineUsed, setEngineUsed] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    const load = async () => {
      try {
        const [sRes, vRes] = await Promise.all([
          apiClient.get<ScanJob[]>('/scans'),
          apiClient.get<Vulnerability[]>('/vulnerabilities'),
        ])
        setScans(sRes.data)
        setVulns(vRes.data)
        if (vRes.data.length > 0) setSelectedVulnId(String(vRes.data[0].id))
        if (sRes.data.length > 0) setSelectedScanId(String(sRes.data[0].id))
      } catch (err) {
        setError(extractErrorMessage(err, 'Failed to load scans and findings.'))
      }
    }
    void load()
  }, [])

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      if (modeType === 'vulnerability') {
        const res = await apiClient.post<{ explanation: string; mode: string }>(
          '/ai/explain-vulnerability',
          {
            vulnerability_id: Number(selectedVulnId),
            audience,
            question,
          }
        )
        setResponseText(res.data.explanation)
        setEngineUsed(res.data.mode)
      } else {
        const res = await apiClient.post<{ summary: string; mode: string }>('/ai/summarize-scan', {
          scan_id: Number(selectedScanId),
          question,
        })
        setResponseText(res.data.summary)
        setEngineUsed(res.data.mode)
      }
    } catch (err) {
      setError(extractErrorMessage(err, 'Unable to generate remediation guidance.'))
    } finally {
      setLoading(false)
    }
  }

  return (
    <AppLayout
      title="AI Security Assistant"
      subtitle="Grounded finding explanations and developer remediation snippets (works offline without an API key; redacts secrets when external LLM is enabled)"
    >
      {error && (
        <div role="alert" className="mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <section className="soc-panel p-5" aria-labelledby="ai-form-h">
          <div className="mb-4 flex items-center gap-2">
            <Bot className="h-5 w-5 text-violet-400" aria-hidden="true" />
            <h2 id="ai-form-h" className="text-base font-semibold text-white">
              Analysis Context
            </h2>
          </div>

          <form onSubmit={handleAnalyze} className="space-y-4">
            <div>
              <label htmlFor="ai-mode" className="block text-xs font-medium text-slate-300">
                Context Scope
              </label>
              <select
                id="ai-mode"
                value={modeType}
                onChange={(e) => setModeType(e.target.value as 'vulnerability' | 'scan')}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
              >
                <option value="vulnerability">Explain Specific Vulnerability</option>
                <option value="scan">Summarize Full Security Scan</option>
              </select>
            </div>

            {modeType === 'vulnerability' ? (
              <>
                <div>
                  <label htmlFor="ai-vuln" className="block text-xs font-medium text-slate-300">
                    Recorded Vulnerability Finding
                  </label>
                  <select
                    id="ai-vuln"
                    required
                    value={selectedVulnId}
                    onChange={(e) => setSelectedVulnId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
                  >
                    <option value="">Select finding…</option>
                    {vulns.map((v) => (
                      <option key={v.id} value={v.id}>
                        [{v.severity.toUpperCase()}] {v.finding_uid} — {v.title}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label htmlFor="ai-audience" className="block text-xs font-medium text-slate-300">
                    Explanation Style
                  </label>
                  <select
                    id="ai-audience"
                    value={audience}
                    onChange={(e) => setAudience(e.target.value as 'developer' | 'executive')}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
                  >
                    <option value="developer">Technical Developer Remediation</option>
                    <option value="executive">Plain-Language Business Impact</option>
                  </select>
                </div>
              </>
            ) : (
              <div>
                <label htmlFor="ai-scan" className="block text-xs font-medium text-slate-300">
                  Completed Scan
                </label>
                <select
                  id="ai-scan"
                  required
                  value={selectedScanId}
                  onChange={(e) => setSelectedScanId(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
                >
                  <option value="">Select scan…</option>
                  {scans.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.scan_uid} — {s.target_name} ({s.total_findings} findings)
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div>
              <label htmlFor="ai-q" className="block text-xs font-medium text-slate-300">
                Optional Question
              </label>
              <textarea
                id="ai-q"
                rows={3}
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder="How should we fix this safely in FastAPI without breaking clients?"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
              />
            </div>

            <button
              type="submit"
              disabled={
                loading ||
                (modeType === 'vulnerability' ? !selectedVulnId : !selectedScanId)
              }
              className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-blue-600 to-violet-600 px-4 py-2.5 text-xs font-semibold text-white hover:from-blue-500 hover:to-violet-500 disabled:opacity-50"
            >
              <Sparkles className="h-4 w-4" aria-hidden="true" />
              <span>{loading ? 'Analyzing Finding…' : 'Generate Remediation Brief'}</span>
            </button>
          </form>
        </section>

        <section className="soc-panel p-6 lg:col-span-2" aria-labelledby="ai-out-h">
          <div className="mb-3 flex items-center justify-between border-b border-slate-800 pb-3">
            <h2 id="ai-out-h" className="text-base font-semibold text-white">
              Security Explanation & Remediation Guidance
            </h2>
            {engineUsed && (
              <span className="rounded-full border border-blue-500/30 bg-blue-500/10 px-2.5 py-0.5 text-[11px] text-blue-300">
                Engine: {engineUsed}
              </span>
            )}
          </div>

          {responseText ? (
            <pre className="whitespace-pre-wrap font-sans text-sm leading-relaxed text-slate-200">
              {responseText}
            </pre>
          ) : (
            <p className="py-12 text-center text-sm text-slate-400">
              Select a recorded scan or vulnerability finding and click "Generate Remediation Brief".
              <br />
              <span className="text-xs text-slate-500">
                All sensitive credentials and tokens are scrubbed before any external LLM request; works offline automatically.
              </span>
            </p>
          )}
        </section>
      </div>
    </AppLayout>
  )
}
