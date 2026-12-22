export const OWASP_API_TOP_10: Record<
  string,
  { name: string; summary: string; prevention: string }
> = {
  'API1:2023': {
    name: 'Broken Object Level Authorization',
    summary:
      'Endpoints fail to verify that the authenticated subject owns or is permitted to access the requested object ID.',
    prevention:
      'Enforce server-side object ownership and policy checks using the authenticated token subject on every endpoint.',
  },
  'API2:2023': {
    name: 'Broken Authentication',
    summary:
      'Authentication tokens, session cookies, or endpoint protections are weak, missing, or accept invalid/expired credentials.',
    prevention:
      'Require verified signed tokens with short expirations, enforce auth middleware globally, and set HttpOnly/Secure cookies.',
  },
  'API3:2023': {
    name: 'Broken Object Property Level Authorization',
    summary:
      'API responses expose sensitive internal properties or allow unauthorized modification of object fields.',
    prevention:
      'Use explicit DTO / Pydantic response schemas to return only safe client-facing fields.',
  },
  'API4:2023': {
    name: 'Unrestricted Resource Consumption',
    summary:
      'Lack of rate limiting, pagination caps, or payload limits allows resource exhaustion or excessive billing.',
    prevention:
      'Apply per-identity and per-IP rate limiting with standard RateLimit headers and strict request/pagination limits.',
  },
  'API5:2023': {
    name: 'Broken Function Level Authorization',
    summary:
      'Administrative or privileged API functions fail to verify caller role or group permissions.',
    prevention:
      'Deny access by default and enforce explicit RBAC guards on administrative routes.',
  },
  'API6:2023': {
    name: 'Unrestricted Access to Sensitive Business Flows',
    summary:
      'Business-critical workflows lack abuse detection, step validation, or protective controls.',
    prevention:
      'Protect sensitive workflows with strong authentication, idempotency, and anomaly/rate controls.',
  },
  'API7:2023': {
    name: 'Server Side Request Forgery',
    summary:
      'API fetches user-supplied URLs without strict scheme, DNS, and private-network egress controls.',
    prevention:
      'Validate schemes, block RFC1918/loopback/link-local IPs after DNS resolution, and disable blind redirects.',
  },
  'API8:2023': {
    name: 'Security Misconfiguration',
    summary:
      'Missing security headers, overly permissive CORS, verbose stack traces, or unsafe HTTP methods weaken defense in depth.',
    prevention:
      'Harden CORS allowlists, set X-Content-Type-Options and HSTS, disable debug tracebacks, and restrict HTTP methods.',
  },
  'API9:2023': {
    name: 'Improper Inventory Management',
    summary:
      'Undocumented, deprecated, or public Swagger/OpenAPI endpoints expose internal API attack surfaces in non-dev environments.',
    prevention:
      'Maintain an authenticated API inventory and disable public Swagger/OpenAPI UIs in staging and production.',
  },
  'API10:2023': {
    name: 'Unsafe Consumption of APIs',
    summary:
      'Downstream third-party API responses are trusted blindly without schema validation, TLS verification, or timeouts.',
    prevention:
      'Enforce strict TLS, timeouts, size limits, and schema validation on external API integrations.',
  },
}

export const SEVERITY_STYLES: Record<
  string,
  { badge: string; dot: string; label: string; color: string }
> = {
  critical: {
    badge: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
    dot: 'bg-rose-400',
    label: 'Critical',
    color: '#fb7185',
  },
  high: {
    badge: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
    dot: 'bg-orange-400',
    label: 'High',
    color: '#fb923c',
  },
  medium: {
    badge: 'bg-amber-500/15 text-amber-200 border-amber-500/40',
    dot: 'bg-amber-400',
    label: 'Medium',
    color: '#fbbf24',
  },
  low: {
    badge: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
    dot: 'bg-sky-400',
    label: 'Low',
    color: '#38bdf8',
  },
  informational: {
    badge: 'bg-slate-500/20 text-slate-300 border-slate-500/40',
    dot: 'bg-slate-400',
    label: 'Info',
    color: '#94a3b8',
  },
}

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return '—'
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return value
  return d.toLocaleString()
}

export function scoreColorClass(score: number | null | undefined): string {
  if (score === null || score === undefined) return 'text-slate-400'
  if (score >= 85) return 'text-emerald-400'
  if (score >= 70) return 'text-sky-400'
  if (score >= 50) return 'text-amber-400'
  return 'text-rose-400'
}
