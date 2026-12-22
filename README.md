# APISentinel

**Discover Vulnerabilities. Analyze Risks. Secure Your APIs.**

APISentinel is a full-stack, authorized **API Security & Vulnerability Assessment Platform** built with React, TypeScript, Tailwind CSS, FastAPI, SQLAlchemy, ReportLab, and optional OWASP ZAP & LLM integrations.

---

## Core Capabilities

1. **Authentication, RBAC & Session Management**
   - Bcrypt password hashing, signed HS256 JWT sessions tracked in `user_sessions`, explicit logout revocation, session history revocation, and `admin` / `analyst` Role-Based Access Control.
2. **Authorized Target Management & SSRF Protection**
   - Mandatory ownership attestation, domain allowlisting, DNS-backed SSRF protection blocking RFC1918/loopback/cloud metadata (`169.254.169.254`) by default, manual redirect validation, Fernet-encrypted test credentials, and `/.well-known/apisentinel-verification.txt` verification.
3. **Intelligent OpenAPI Discovery**
   - Parses OpenAPI 3.x and Swagger 2.0 (JSON or YAML), extracts endpoints, HTTP methods, parameters, response schemas, auth requirements, and heuristic sensitivity ratings.
4. **Safe Security Assessment Modules**
   - **Authentication & JWT Scanner**: Detects missing auth on protected routes, invalid/expired token acceptance, missing JWT `exp`, insecure `alg`, sensitive claims, and cookie flags (zero brute force).
   - **Authorization (BOLA / BFLA) Scanner**: Safe differential `GET` comparison across two configured test identities and explicit test resource/admin paths.
   - **Security Headers & CORS Analyzer**: Distinguishes API-relevant headers (`HSTS`, `X-Content-Type-Options`, `Cache-Control`, `CORS`, header leakage) from browser-oriented headers (`CSP`, `Referrer-Policy`).
   - **Misconfiguration & Exposure Engine**: Checks unencrypted HTTP transport, exposed docs in non-dev, `OPTIONS`/`TRACE`, stack trace leakage, sensitive JSON field exposure (with redacted evidence), and passive rate-limit header presence (`potential` finding).
5. **OWASP ZAP Integration**
   - Connects via ZAP REST API (`passive_only` or gated non-production `active_isolated`), maps alerts to OWASP API Security Top 10 (2023), and skips gracefully if ZAP is offline.
6. **CVSS-Inspired Internal Risk Scoring**
   - Computes transparent `0.0–10.0` finding scores and `0–100` scan scores (`A`–`F`), explicitly documented as an internal heuristic (not an official FIRST CVSS score).
7. **AI Security Assistant (Works Offline Without API Key)**
   - Deterministic remediation synthesizer offline; optional OpenAI-compatible or Google Gemini integration with automatic secret/token scrubbing.
8. **12-Section PDF, JSON & CSV Audit Reporting**
   - Generates structured executive/technical PDFs (ReportLab), JSON, and CSV exports with download auditing.
9. **Scan History Comparison & Audit Trail**
   - Side-by-side baseline vs current scan diffing (score delta, resolved, new, persisting) and chronological audit logging.
10. **Dedicated Local Vulnerable API Lab**
    - Isolated synthetic FastAPI target (`lab/vulnerable_api/`) demonstrating accurate detection of `API1`–`API5`, `API8`, and `API9`.

---

## Project Structure

```
├── backend/                # FastAPI, SQLAlchemy, Alembic, Scanners, Reports, Pytest
├── frontend/               # React, Vite, TypeScript, Tailwind, Recharts, Vitest
├── lab/vulnerable_api/     # Intentionally vulnerable local demo API (port 8001)
├── docker/                 # Backend, Frontend (Nginx), and Lab Dockerfiles
├── docs/                   # Architecture, Methodology, Windows Local Dev Guide
├── reports/                # Generated PDF/JSON/CSV audit reports
├── docker-compose.yml      # Full stack + optional OWASP ZAP profile
└── .env.example            # Environment variable template
```

---

## Quick Start on Windows (VS Code)

See [docs/LOCAL_DEV_WINDOWS.md](docs/LOCAL_DEV_WINDOWS.md) for detailed instructions.

```powershell
# 1. Backend
cd backend
python -m pip install -r requirements.txt
python -m alembic upgrade head
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

# 2. Local Vulnerable Lab (separate terminal)
cd lab/vulnerable_api
python -m uvicorn main:app --host 127.0.0.1 --port 8001 --reload

# 3. Frontend (separate terminal)
cd frontend
npm install
npm run dev
```

Default seeded local accounts:
- **Admin:** `admin` / `Admin@Sentinel123!`
- **Analyst:** `analyst` / `Analyst@Sentinel123!`

---

## Docker Compose Deployment

```bash
cp .env.example .env
docker compose up --build
# Optional: include OWASP ZAP daemon
docker compose --profile zap up --build
```

---

## Running Automated Tests

**Backend (`pytest`):**
```powershell
cd backend
python -m pytest
```

**Frontend (`vitest` & production build):**
```powershell
cd frontend
npm test
npm run build
```

---

## Documentation & Methodology
- Architecture & DB Schema: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Risk Scoring & Limitations (False Positives / Negatives / Unsupported Checks): [docs/METHODOLOGY.md](docs/METHODOLOGY.md)
- Windows Setup: [docs/LOCAL_DEV_WINDOWS.md](docs/LOCAL_DEV_WINDOWS.md)
