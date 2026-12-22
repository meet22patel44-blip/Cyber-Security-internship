# APISentinel Assessment Methodology & Known Limitations

## 1. Risk Scoring Methodology (Internal Heuristic — Not Official CVSS)

APISentinel computes an **internal risk score (`0.0`–`10.0`)** per vulnerability and an **overall security score (`0`–`100`)** per scan.

> **Important Disclaimer:** APISentinel risk scores are **CVSS-inspired internal heuristics** designed for prioritization and trend tracking across scans. They are **not** official FIRST CVSS v3.1 / v4.0 scores.

### Finding Risk Score Formula (`0.0`–`10.0`)
Each finding stores an explicit `risk_breakdown` JSON object showing:
- **Base Severity Weight**: `critical=9.2`, `high=7.5`, `medium=5.0`, `low=2.6`, `informational=0.8`
- **Confidence Factor**: `high=1.0`, `medium=0.88`, `low=0.72` (plus `-0.5` penalty when `verification_status == "potential"`)
- **Exploitability Indicator**: `+0.5` for unauthenticated network exposure; `+0.2` for authenticated single-user exposure; `-0.3` for configuration/hardening-only issues
- **Environment & Sensitivity Adjustment**: `+0.5` for `production` targets or `critical`/`high` sensitivity endpoints; `-0.3` for `development` targets

Final finding score = `clamp(round(base * confidence + exploitability + impact_adj, 1), 0.0, 10.0)`.

### Target Security Score Formula (`0`–`100`)
Starting from `100.0`, active (non-remediated, non-false-positive) findings deduct weighted points with diminishing returns per severity bucket so one category cannot infinitely distort all others:
- Critical: `18.0` first + `10.0` each additional (capped deduction `45.0`)
- High: `10.0` first + `5.5` each additional (capped deduction `30.0`)
- Medium: `4.5` first + `2.5` each additional (capped deduction `15.0`)
- Low: `1.5` first + `0.8` each additional (capped deduction `7.0`)
- Informational: `0.3` each (capped deduction `3.0`)

Grade mapping: `A` (90–100), `B` (75–89), `C` (60–74), `D` (40–59), `F` (0–39).

## 2. OWASP API Security Top 10 (2023) Coverage

| Category | Module(s) | Safe Detection Approach |
| :--- | :--- | :--- |
| `API1:2023` Broken Object Level Authorization | `authz` | Differential `GET` check using two user-configured test identities on explicit test resource paths |
| `API2:2023` Broken Authentication | `auth` | Unauthenticated probe on protected routes, invalid/expired token checks, local JWT header/claim audit, cookie flags |
| `API3:2023` Broken Object Property Level Authorization | `misconfig`, `discovery` | Excessive sensitive property indicators in JSON responses (`password_hash`, `secret`, `ssn`, `internal_notes`) |
| `API4:2023` Unrestricted Resource Consumption | `misconfig`, `zap` | Passive check for missing rate-limit headers (`X-RateLimit-*`, `RateLimit-*`, `Retry-After`) — labeled `potential` |
| `API5:2023` Broken Function Level Authorization | `authz`, `auth` | Low-privilege test identity `GET` probe against admin/privileged endpoints |
| `API6:2023` Unrestricted Access to Sensitive Business Flows | `discovery`, `zap` | Heuristic flagging of sensitive business endpoints (checkout, transfer, reset) requiring manual review |
| `API7:2023` Server Side Request Forgery | `discovery`, `zap` | URL/webhook parameter detection in OpenAPI + ZAP passive/active alerts (no exploit probing) |
| `API8:2023` Security Misconfiguration | `headers`, `misconfig`, `zap` | Missing security headers, permissive CORS (`*` / origin reflection), `TRACE`/unsafe methods, verbose stack traces |
| `API9:2023` Improper Inventory Management | `discovery`, `misconfig` | Exposed `/docs`, `/swagger.json`, `/openapi.json` in staging/production; unauthenticated endpoint discovery |
| `API10:2023` Unsafe Consumption of APIs | `zap`, `discovery` | Upstream/third-party integration flags and ZAP alerts |

## 3. False Positives, False Negatives & Unsupported Checks

- **False Positives**:
  - Public intentionally unauthenticated endpoints (e.g., `/health`, `/public/*`) missing OpenAPI `security: []` override may be flagged as `potential` missing auth until documented in OpenAPI or marked `false_positive`.
  - Permissive CORS (`Access-Control-Allow-Origin: *`) on strictly public read-only APIs without credentials may be benign.
  - Missing `X-RateLimit-*` headers do not prove absence of an upstream WAF/API gateway rate limiter (hence always labeled `potential` / `low` confidence).
- **False Negatives**:
  - Endpoints absent from the OpenAPI specification or requiring complex multi-step `POST` state workflows are not automatically exercised unless registered as test paths.
  - BOLA checks require two explicit test identities and a configured test resource ID; without them, the `authz` BOLA check is skipped.
  - Rate-limiting enforcement threshold cannot be verified without load/flooding (excluded by design for safety).
- **Unsupported Checks (By Safety Design)**:
  - Brute-force, credential stuffing, password spraying.
  - Denial-of-Service / volumetric load testing.
  - Destructive SQLi, RCE, or data exfiltration exploits.
  - Scanning unverified third-party targets or internal/cloud-metadata IP addresses.
