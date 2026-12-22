# APISentinel Architecture & Implementation Roadmap

**Tagline:** *"Discover Vulnerabilities. Analyze Risks. Secure Your APIs."*

## 1. System Overview

APISentinel is an authorized API Security & Vulnerability Assessment Platform built with a decoupled architecture separating the React/TypeScript operator console, the FastAPI control plane, the SQLAlchemy persistence layer, the modular safe scanning engine, optional OWASP ZAP integration, and an intentionally vulnerable demo API lab.

```
┌─────────────────────────────────────────────────────────────────────────┐
│                    React + Vite + TypeScript UI (5173)                  │
│   Dashboard · Targets · Discovery · Scans · Vulns · OWASP · AI · Reports│
└──────────────────────────────────┬──────────────────────────────────────┘
                                   │ HTTPS / JSON (JWT Bearer)
                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                     FastAPI Control Plane (8000)                        │
│  Auth & RBAC │ Rate Limit (SlowAPI) │ SSRF Guard │ Audit Logger │ API   │
├──────────────────────────────────┬──────────────────────────────────────┤
│        Service Layer             │         Scanning Engine              │
│  · Auth & Session Service        │  · OpenAPI 2.0/3.x Discovery         │
│  · Target & Scope Service        │  · Auth & JWT Config Analyzer        │
│  · Scan Orchestrator (Async BG)  │  · BOLA/BFLA Differential Checker    │
│  · Finding Normalizer            │  · Security Headers & CORS Analyzer  │
│  · CVSS-Inspired Risk Scorer     │  · Misconfig / Exposure Checks       │
│  · AI Security Assistant         │  · OWASP ZAP REST Integration        │
│  · PDF / JSON / CSV Reports      │                                      │
└───────────────┬──────────────────┴──────────────────┬───────────────────┘
                │                                     │ Safe HTTPX + SSRF Guard
                ▼                                     ▼
┌──────────────────────────────┐     ┌────────────────────────────────────┐
│  SQLite (dev) / PostgreSQL   │     │ Authorized Targets / Local Lab     │
│  12 Relational Tables        │     │ OWASP ZAP Daemon (8080, optional)  │
└──────────────────────────────┘     └────────────────────────────────────┘
```

## 2. Database Entity Architecture

1. `roles` — Role definitions (`admin`, `analyst`) and capability scopes.
2. `users` — Authenticated operators with bcrypt password hashes and role FKs.
3. `user_sessions` — Active JWT session JTIs, client metadata, and explicit revocation state.
4. `api_targets` — Registered target APIs, environment tier, ownership attestation, verification status, allowlisted domains, and Fernet-encrypted test credentials.
5. `api_endpoints` — Discovered endpoints parsed from OpenAPI/Swagger specs or probing, including parameters, auth requirements, sensitivity classification, and assessment status.
6. `scan_configurations` — Reusable scan module presets and ZAP scan modes.
7. `scans` — Scan job records, status, duration, overall security score (0–100), risk grade, and severity counts.
8. `scan_modules` — Per-module execution tracking (`discovery`, `auth`, `authz`, `headers`, `misconfig`, `zap`) within each scan.
9. `vulnerabilities` — Normalized findings mapped to OWASP API Security Top 10 (2023), verification status (`confirmed`, `potential`, `false_positive`, `remediated`, `accepted_risk`), confidence, CVSS-inspired risk score, and fingerprint for trend tracking.
10. `vulnerability_evidence` — Redacted HTTP request/response snapshots, dual-identity access comparison logs, header audits, and ZAP alert payloads.
11. `reports` — Generated PDF/JSON/CSV audit artifacts, storage paths, and download counters.
12. `audit_logs` — Tamper-evident chronological log of authentication, target, scan, triage, and report actions.
13. `app_settings` — Encrypted platform configuration (OWASP ZAP endpoint/key, optional LLM API endpoint/key, scanner safety limits).

## 3. Platform Security Controls

- **SSRF Protection (`app/security/ssrf_guard.py`)**: Strict `http`/`https` scheme validation; DNS resolution checking blocking loopback, RFC1918 private, link-local (`169.254.0.0/16`), multicast, and reserved networks by default; manual redirect hop validation; domain allowlisting against registered target hosts; and an explicit opt-in local-lab allowlist (`LOCAL_LAB_ALLOWED_HOSTS`) so only the configured lab address can run locally.
- **Zero Plaintext Secrets (`app/security/crypto.py`)**: Passwords hashed via `bcrypt`; target test tokens, ZAP API keys, and LLM API keys encrypted at rest with Fernet; all Bearer tokens, cookies, and API keys redacted in stored HTTP evidence, structured logs, and external AI payloads.
- **Non-Destructive Assessment Policy**: Read-only (`GET`/`HEAD`/`OPTIONS`) safety probes; zero brute-force, credential stuffing, flooding/DoS, or destructive mutation payloads; unverified heuristics strictly marked `potential`.

## 4. Implementation Roadmap

- **Phase 1**: Workspace structure, backend FastAPI core, SQLAlchemy + Alembic schema, JWT + RBAC + session management, seed data.
- **Phase 2**: React + Vite + Tailwind dark SOC UI shell, Auth pages, Dashboard overview, API Target CRUD with SSRF/ownership validation.
- **Phase 3**: OpenAPI 2.0/3.x parser & intelligent endpoint discovery table.
- **Phase 4**: Auth/JWT scanner, BOLA/BFLA dual-identity authorization scanner, Security Headers & CORS analyzer.
- **Phase 5**: OWASP ZAP REST integration, Misconfiguration engine, finding deduplication & normalization.
- **Phase 6**: CVSS-inspired Risk Scoring engine, Vulnerability management & OWASP API Top 10 mapping UI.
- **Phase 7**: Optional AI Security Assistant (with automatic offline deterministic fallback & token scrubbing).
- **Phase 8**: 12-section PDF (ReportLab), JSON, and CSV audit report generator.
- **Phase 9**: Scan comparison analytics, Audit Logs viewer, and Local Intentionally Vulnerable API Lab.
- **Phase 10**: Comprehensive pytest & Vitest suite, Docker Compose configuration, Windows VS Code verification & documentation.
