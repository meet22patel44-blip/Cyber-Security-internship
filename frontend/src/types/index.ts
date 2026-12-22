export interface Role {
  id: number
  name: string
  description: string
  permissions_json: string[]
}

export interface User {
  id: number
  email: string
  username: string
  full_name: string
  is_active: boolean
  role: Role
  last_login_at: string | null
  created_at: string
}

export interface SessionInfo {
  id: number
  token_jti: string
  user_agent: string
  ip_address: string
  is_revoked: boolean
  expires_at: string
  created_at: string
  is_current: boolean
}

export interface TestIdentityInput {
  label: string
  header_name: string
  header_prefix: string
  token_value: string
  role: string
}

export interface TargetTestConfigInput {
  primary_identity?: TestIdentityInput
  secondary_identity?: TestIdentityInput
  expired_test_token?: string
  test_resource_paths: string[]
  admin_test_paths: string[]
}

export interface TargetTestConfigSummary {
  has_primary_identity: boolean
  primary_identity_label: string
  primary_identity_role: string
  has_secondary_identity: boolean
  secondary_identity_label: string
  secondary_identity_role: string
  has_expired_token: boolean
  test_resource_paths: string[]
  admin_test_paths: string[]
}

export interface ApiTarget {
  id: number
  owner_id: number
  name: string
  base_url: string
  description: string
  environment: 'development' | 'staging' | 'production'
  auth_type: 'none' | 'bearer_jwt' | 'api_key' | 'basic' | 'oauth2'
  openapi_url: string | null
  has_openapi_spec: boolean
  authorized_scope: string
  allowed_domains: string[]
  verification_token: string
  is_verified: boolean
  ownership_attested: boolean
  allow_local_lab: boolean
  is_enabled: boolean
  test_config_summary: TargetTestConfigSummary
  endpoint_count: number
  latest_score: number | null
  latest_scan_status: string | null
  created_at: string
  updated_at: string
}

export interface ApiEndpoint {
  id: number
  target_id: number
  target_name?: string
  path: string
  method: string
  summary: string
  operation_id: string
  auth_required: boolean
  security_schemes: string[]
  parameters: Array<{
    name: string
    in: string
    required: boolean
    schema_type?: string
  }>
  response_schema: Record<string, unknown>
  sensitivity_level: 'low' | 'medium' | 'high' | 'critical'
  sensitivity_reasons: string[]
  discovery_status: string
  assessment_status: string
  last_assessed_at: string | null
  created_at: string
}

export interface ScanModuleItem {
  id: number
  module_name: string
  status: string
  findings_count: number
  summary_text: string
  error_message: string | null
  started_at: string | null
  completed_at: string | null
}

export interface ScanJob {
  id: number
  scan_uid: string
  target_id: number
  target_name?: string
  status: string
  scan_type: string
  modules_selected: string[]
  zap_mode: string
  started_at: string | null
  completed_at: string | null
  duration_seconds: number
  overall_security_score: number
  risk_grade: string
  total_findings: number
  critical_count: number
  high_count: number
  medium_count: number
  low_count: number
  info_count: number
  endpoints_scanned: number
  error_message: string | null
  ai_summary: string | null
  created_at: string
  modules: ScanModuleItem[]
}

export interface VulnerabilityEvidence {
  id: number
  evidence_type: string
  request_method: string
  request_url: string
  request_headers_redacted: Record<string, string>
  response_status: number | null
  response_headers: Record<string, string>
  response_excerpt: string
  test_identity_label: string
  expected_behavior: string
  actual_behavior: string
  raw_notes: string
}

export interface Vulnerability {
  id: number
  finding_uid: string
  scan_id: number
  target_id: number
  target_name?: string
  endpoint_id: number | null
  title: string
  description: string
  affected_endpoint: string
  http_method: string
  module_source: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'informational'
  confidence: 'high' | 'medium' | 'low'
  verification_status: 'confirmed' | 'potential' | 'false_positive' | 'remediated' | 'accepted_risk'
  owasp_category: string
  owasp_name: string
  risk_score: number
  risk_breakdown: Record<string, unknown>
  reproduction_steps: string
  business_impact: string
  recommended_remediation: string
  ai_explanation: string | null
  fingerprint: string
  created_at: string
  updated_at: string
  evidences: VulnerabilityEvidence[]
}

export interface ReportRecord {
  id: number
  report_uid: string
  scan_id: number
  target_id: number
  target_name?: string
  scan_uid?: string
  format: 'pdf' | 'json' | 'csv'
  file_size_bytes: number
  download_count: number
  created_at: string
}

export interface AuditLogRecord {
  id: number
  user_id: number | null
  username_snapshot: string
  action: string
  resource_type: string
  resource_id: string
  details_json: Record<string, unknown>
  ip_address: string
  status: string
  created_at: string
}

export interface DashboardData {
  metrics: {
    total_targets: number
    total_scans: number
    vulnerabilities_detected: number
    critical_vulnerabilities: number
    high_risk_vulnerabilities: number
    apis_secured: number
    average_security_score: number
    active_scan_jobs: number
  }
  severity_distribution: Array<{ severity: string; key: string; count: number }>
  score_trend: Array<{
    scan_uid: string
    target_name: string
    security_score: number
    findings: number
    date: string
  }>
  owasp_distribution: Array<{ category: string; count: number }>
  scan_activity_timeline: Array<{
    date: string
    completed: number
    failed: number
    findings: number
  }>
  api_security_comparison: Array<{
    target_id: number
    target_name: string
    security_score: number
    critical: number
    high: number
    medium: number
    low: number
  }>
  remediation_progress: Array<{ status: string; key: string; count: number }>
}

export interface PlatformSettingsState {
  zap: {
    enabled: boolean
    api_url: string
    default_mode: string
    has_api_key: boolean
  }
  ai: {
    enabled: boolean
    provider: string
    api_url: string
    model: string
    has_api_key: boolean
  }
}
