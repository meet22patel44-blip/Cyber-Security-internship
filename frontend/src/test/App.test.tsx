import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import { SeverityBadge, VerificationBadge } from '../components/SeverityBadge'
import { AuthProvider } from '../context/AuthContext'
import { DashboardPage } from '../pages/DashboardPage'
import { LoginPage } from '../pages/LoginPage'
import { apiClient } from '../services/api'

describe('APISentinel Frontend Components', () => {
  it('renders severity and verification badges with accessible labels', () => {
    render(
      <div>
        <SeverityBadge severity="critical" />
        <VerificationBadge status="potential" />
      </div>
    )
    expect(screen.getByText('Critical')).toBeInTheDocument()
    expect(screen.getByText('Potential')).toBeInTheDocument()
  })

  it('renders login form with accessible labeled controls', () => {
    render(
      <AuthProvider>
        <MemoryRouter>
          <LoginPage />
        </MemoryRouter>
      </AuthProvider>
    )
    expect(screen.getByLabelText(/username or email/i)).toBeInTheDocument()
    expect(screen.getByLabelText(/password/i)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument()
  })

  it('renders live dashboard metrics fetched from backend API', async () => {
    vi.spyOn(apiClient, 'get').mockImplementation(async (url: string) => {
      if (url === '/auth/me') {
        return {
          data: {
            id: 1,
            email: 'admin@apisentinel.local',
            username: 'admin',
            full_name: 'Admin',
            is_active: true,
            role: { id: 1, name: 'admin', description: 'Admin', permissions_json: [] },
            last_login_at: null,
            created_at: new Date().toISOString(),
          },
        }
      }
      return {
        data: {
          metrics: {
            total_targets: 3,
            total_scans: 5,
            vulnerabilities_detected: 9,
            critical_vulnerabilities: 2,
            high_risk_vulnerabilities: 3,
            apis_secured: 1,
            average_security_score: 72.5,
            active_scan_jobs: 0,
          },
          severity_distribution: [],
          score_trend: [],
          owasp_distribution: [],
          scan_activity_timeline: [],
          api_security_comparison: [],
          remediation_progress: [],
        },
      }
    })

    localStorage.setItem('apisentinel_access_token', 'test-token')
    render(
      <AuthProvider>
        <MemoryRouter>
          <DashboardPage />
        </MemoryRouter>
      </AuthProvider>
    )

    await waitFor(() => {
      expect(screen.getByText('72.5/100')).toBeInTheDocument()
    })
    expect(screen.getByText('Total API Targets')).toBeInTheDocument()
    localStorage.clear()
    vi.restoreAllMocks()
  })
})
