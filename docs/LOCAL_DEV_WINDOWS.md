# Local Windows & VS Code Execution Guide

## Prerequisites
- **Python 3.12+** (`python --version`)
- **Node.js 20+** and **npm** (`node --version`, `npm --version`)
- **VS Code** with Python and TypeScript extensions

## 1. Initial Setup (PowerShell)

```powershell
cd c:\internship
copy .env.example .env

cd c:\internship\backend
python -m pip install -r requirements.txt
python -m alembic upgrade head

cd c:\internship\frontend
npm install
```

## 2. Running APISentinel Locally (3 VS Code Terminals)

**Terminal 1 — FastAPI Backend (Port 8000):**
```powershell
cd c:\internship\backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

**Terminal 2 — Intentionally Vulnerable Demo API Lab (Port 8001):**
```powershell
cd c:\internship\lab\vulnerable_api
python -m uvicorn main:app --host 127.0.0.1 --port 8001 --reload
```

**Terminal 3 — React + Vite Frontend (Port 5173):**
```powershell
cd c:\internship\frontend
npm run dev
```

Open `http://localhost:5173` in your browser.

## 3. Seeded Local Credentials
- **Admin:** `admin` / `Admin@Sentinel123!`
- **Analyst:** `analyst` / `Analyst@Sentinel123!`

## 4. Scanning the Local Vulnerable Lab
1. Open `http://127.0.0.1:8001/api/v1/lab/sample-credentials` to inspect the synthetic test identities (`Alice`, `Bob`, `expired_test_token`, `/api/v1/orders/101`, `/api/v1/admin/users`).
2. In **API Targets -> Register API Target**, enter:
   - Name: `ShopDemo Vulnerable Lab`
   - Base URL: `http://127.0.0.1:8001`
   - OpenAPI URL: `http://127.0.0.1:8001/openapi.json`
   - Environment: `staging` (to inspect non-dev header/doc checks)
   - Paste Identity A, Identity B, and test paths from step 1.
   - Check **"Target is an explicitly allowlisted Local Vulnerable Lab host"** and the ownership attestation checkbox.
3. Click **Verify Ownership**, then go to **API Discovery -> Run Discovery**, then **Security Scans -> Start Security Scan**.
4. View results on **Dashboard**, **Vulnerabilities**, **OWASP Mapping**, **AI Security Assistant**, and **Reports** (PDF/JSON/CSV).
