# APISentinel Vulnerable API Lab

This directory provides a **local intentionally vulnerable demo API** built with FastAPI and **exclusively synthetic dummy data** to demonstrate and validate APISentinel's security assessment modules.

## Running Locally (Windows PowerShell)

```powershell
cd c:\internship\lab\vulnerable_api
python -m uvicorn main:app --host 127.0.0.1 --port 8001
```

## Seeded Intentional Vulnerabilities

| Endpoint / Surface | Vulnerability | OWASP API Top 10 |
| :--- | :--- | :--- |
| `GET /api/v1/orders/{order_id}` | Broken Object Level Authorization (BOLA) | `API1:2023` |
| `GET /api/v1/admin/audit-preview` | Missing Authentication Enforcement | `API2:2023` |
| `ALICE_DEMO_JWT` + expired verification bypass | JWT missing `exp`, sensitive claims, expired token accepted | `API2:2023` |
| `GET /api/v1/users/profile` | Excessive Data Exposure (`password_hash`, `api_key`) | `API3:2023` |
| All endpoints | Missing rate-limit headers (potential indicator) | `API4:2023` |
| `GET /api/v1/admin/users` | Broken Function Level Authorization (BFLA) | `API5:2023` |
| CORS / Headers / Error probe | Wildcard CORS `*`, missing `nosniff`, `Server` leakage, stack trace | `API8:2023` |
| `/docs`, `/openapi.json` | Public documentation exposure (when registered as staging) | `API9:2023` |

## Retrieving Synthetic Test Credentials

Open `http://127.0.0.1:8001/api/v1/lab/sample-credentials` (or use `curl` / browser) to copy `primary_identity`, `secondary_identity`, `expired_test_token`, `test_resource_paths`, and `admin_test_paths` into the **Register API Target** modal in APISentinel (`allow_local_lab = true`).

## Additional Mounted Demo Services (Port 8001)

To demonstrate multi-API portfolio comparison across hardened and vulnerable services, `lab/vulnerable_api/main.py` also mounts:
- `/finvault` — **FinVault Core Banking API** (hardened reference service with strict JWT `exp`, BOLA/RBAC enforcement, restrictive CORS/security headers, and disabled public docs)
- `/telemetry` — **CloudOps Telemetry Gateway** (API key auth on `/devices`, exposed `/metrics`, `X-Powered-By` header leakage)
- `/webhooks` — **Partner Webhook Relay API** (wildcard CORS `*`, BOLA on `/deliveries/{delivery_id}`, `callback_url` parameter sensitivity)
