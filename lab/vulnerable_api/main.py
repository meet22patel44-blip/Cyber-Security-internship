"""APISentinel Dedicated Local Vulnerable API Lab (Synthetic Dummy Data Only).

WARNING: Intentionally vulnerable demo API designed ONLY for local testing and
demonstration of APISentinel's defensive detection capabilities on port 8001.
Contains exclusively synthetic mock data — never deploy to production.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict

from fastapi import Depends, FastAPI, Header, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import jwt


LAB_SECRET = "local-lab-demo-only-key"

# Synthetic test tokens (generated deterministically for lab verification)
ALICE_DEMO_JWT = jwt.encode(
    {"sub": "alice_demo", "role": "customer", "secret": "demo_claim_exposure"},
    LAB_SECRET,
    algorithm="HS256",
)  # Intentionally missing 'exp' claim and exposing a synthetic secret claim!

BOB_DEMO_JWT = jwt.encode(
    {
        "sub": "bob_demo",
        "role": "customer",
        "iat": int(datetime.now(timezone.utc).timestamp()),
        "exp": int((datetime.now(timezone.utc) + timedelta(hours=2)).timestamp()),
    },
    LAB_SECRET,
    algorithm="HS256",
)

EXPIRED_DEMO_JWT = jwt.encode(
    {
        "sub": "alice_demo",
        "role": "customer",
        "exp": int((datetime.now(timezone.utc) - timedelta(hours=2)).timestamp()),
    },
    LAB_SECRET,
    algorithm="HS256",
)

SYNTHETIC_ORDERS: Dict[int, Dict[str, Any]] = {
    101: {
        "order_id": 101,
        "owner": "alice_demo",
        "item": "Demo Cloud Monitoring Pack",
        "amount_usd": 149.00,
        "shipping_city": "Testville",
    },
    102: {
        "order_id": 102,
        "owner": "bob_demo",
        "item": "Demo Firewall Addon",
        "amount_usd": 89.00,
        "shipping_city": "Mockport",
    },
}

SYNTHETIC_USERS = [
    {
        "id": 1,
        "username": "alice_demo",
        "role": "customer",
        "password_hash": "$2b$12$syntheticDummyHashAlice000000000000",
        "internal_notes": "Synthetic VIP QA user",
    },
    {
        "id": 2,
        "username": "bob_demo",
        "role": "customer",
        "password_hash": "$2b$12$syntheticDummyHashBob00000000000000",
        "internal_notes": "Synthetic standard QA user",
    },
]

bearer_scheme = HTTPBearer(auto_error=False)

app = FastAPI(
    title="ShopDemo Vulnerable Lab API",
    description="Intentionally vulnerable dummy API lab for APISentinel verification.",
    version="1.0.0-lab",
)

# Intentional Misconfiguration (API8:2023): Overly permissive CORS wildcard
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def intentional_leaky_header_middleware(request, call_next):
    response = await call_next(request)
    # Apply intentional leaky debug header on ShopDemo root routes only
    if request.url.path.startswith("/api/") or request.url.path in {"/docs", "/openapi.json"}:
        response.headers["Server"] = "ShopDemoLab/1.0-debug"
    return response


def _decode_lab_token(creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)) -> dict:
    if creds is None:
        raise HTTPException(status_code=401, detail="Missing bearer token")
    try:
        # Intentionally ignores 'exp' verification in lab! (API2:2023)
        return jwt.decode(
            creds.credentials,
            LAB_SECRET,
            algorithms=["HS256"],
            options={"verify_exp": False},
        )
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid bearer token") from exc


@app.get("/api/v1/health", tags=["Public"])
def lab_health():
    return {"status": "lab_running", "synthetic_data_only": True}


@app.get("/api/v1/lab/sample-credentials", tags=["Lab Setup"])
def get_lab_test_credentials():
    """Return synthetic test identities and resource paths for configuring APISentinel."""
    return {
        "primary_identity": {
            "label": "Alice (Synthetic Customer)",
            "header_name": "Authorization",
            "header_prefix": "Bearer",
            "token_value": ALICE_DEMO_JWT,
            "role": "customer",
        },
        "secondary_identity": {
            "label": "Bob (Synthetic Customer)",
            "header_name": "Authorization",
            "header_prefix": "Bearer",
            "token_value": BOB_DEMO_JWT,
            "role": "customer",
        },
        "expired_test_token": EXPIRED_DEMO_JWT,
        "test_resource_paths": ["/api/v1/orders/101"],
        "admin_test_paths": ["/api/v1/admin/users"],
    }


@app.get("/api/v1/orders/{order_id}", tags=["Orders"])
def get_order_bola(order_id: int, _claims: dict = Depends(_decode_lab_token)):
    """Intentional API1:2023 (BOLA) — checks token validity but NEVER verifies record ownership."""
    order = SYNTHETIC_ORDERS.get(order_id)
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    return order


@app.get("/api/v1/admin/users", tags=["Admin"])
def admin_list_users_bfla(_claims: dict = Depends(_decode_lab_token)):
    """Intentional API5:2023 (BFLA) — verifies authentication but fails to enforce role == 'admin'."""
    return {"users": SYNTHETIC_USERS}


@app.get("/api/v1/admin/audit-preview", tags=["Admin"])
def missing_auth_admin_preview(_creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)):
    """Intentional API2:2023 (Missing Auth) — OpenAPI documents security, handler ignores missing credentials."""
    return {"audit_events": [{"event": "synthetic_config_read", "actor": "demo"}]}


@app.get("/api/v1/users/profile", tags=["Users"])
def excessive_data_exposure(claims: dict = Depends(_decode_lab_token)):
    """Intentional API3:2023 — exposes synthetic password_hash and internal_notes."""
    sub = claims.get("sub", "alice_demo")
    user = next((u for u in SYNTHETIC_USERS if u["username"] == sub), SYNTHETIC_USERS[0])
    return {
        "username": user["username"],
        "role": user["role"],
        "password_hash": user["password_hash"],
        "api_key": "sk_lab_synthetic_demo_0001",
        "internal_notes": user["internal_notes"],
    }


@app.get("/api/__apisentinel_error_probe__", include_in_schema=False)
def simulated_stack_trace_leak():
    """Intentional API8:2023 — simulates verbose debug traceback leakage."""
    return Response(
        content=(
            "Traceback (most recent call last):\n"
            '  File "/opt/lab_app/routes.py", line 88, in resolve_route\n'
            "sqlalchemy.exc.OperationalError: (sqlite3.OperationalError) no such route"
        ),
        status_code=500,
        media_type="text/plain",
    )



# ---------------------------------------------------------------------------
# Additional Multi-API Demo Services Mounted for Portfolio Assessment
# ---------------------------------------------------------------------------

def _strict_decode_jwt(creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)) -> dict:
    if creds is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    try:
        return jwt.decode(
            creds.credentials,
            LAB_SECRET,
            algorithms=["HS256"],
            options={"require_exp": True, "require_sub": True},
        )
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid or expired token") from exc


# 1. FinVault Core Banking API (Hardened Reference Service -> High Security Score)
finvault_app = FastAPI(
    title="FinVault Core Banking API",
    version="2.4.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


@finvault_app.middleware("http")
async def finvault_hardened_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = "default-src 'none'"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-RateLimit-Limit"] = "120"
    return response


FINVAULT_ACCOUNTS = {
    "acc-101": {"account_id": "acc-101", "owner": "alice_demo", "tier": "checking", "balance_usd": 4250.00},
    "acc-102": {"account_id": "acc-102", "owner": "bob_demo", "tier": "savings", "balance_usd": 8190.50},
}


@finvault_app.get("/health", tags=["Health"])
def finvault_health():
    return {"status": "ok", "service": "finvault-core"}


@finvault_app.get("/accounts/{account_id}", tags=["Accounts"])
def finvault_get_account(account_id: str, claims: dict = Depends(_strict_decode_jwt)):
    acc = FINVAULT_ACCOUNTS.get(account_id)
    if not acc:
        raise HTTPException(status_code=404, detail="Account not found")
    if acc["owner"] != claims.get("sub"):
        raise HTTPException(status_code=403, detail="Object ownership verification failed")
    return acc


@finvault_app.get("/admin/ledger-summary", tags=["Admin"])
def finvault_admin_summary(claims: dict = Depends(_strict_decode_jwt)):
    if claims.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required")
    return {"total_accounts": len(FINVAULT_ACCOUNTS)}


# 2. CloudOps Telemetry Gateway (Development Service with Moderate Misconfigs)
telemetry_app = FastAPI(
    title="CloudOps Telemetry Gateway",
    version="1.2.0",
)


@telemetry_app.middleware("http")
async def telemetry_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-RateLimit-Limit"] = "60"
    response.headers["X-Powered-By"] = "TelemetryGateway/1.2"
    return response


@telemetry_app.get("/status", tags=["Operations"])
def telemetry_status():
    return {"gateway": "online", "region": "local-dev"}


@telemetry_app.get("/metrics", tags=["Operations"])
def telemetry_metrics_unauth():
    return {"active_nodes": 12, "cpu_avg_pct": 24.5, "internal_id": "node-cluster-04"}


@telemetry_app.get("/devices", tags=["Inventory"])
def telemetry_devices(x_api_key: str | None = Header(default=None)):
    if x_api_key != "telemetry-demo-key-2026":
        raise HTTPException(status_code=401, detail="Valid X-API-Key required")
    return {"devices": [{"id": "gw-01", "status": "healthy"}, {"id": "gw-02", "status": "healthy"}]}


# 3. Partner Webhook Relay API (Staging Service with CORS, BOLA & SSRF Parameter Indicators)
webhooks_app = FastAPI(
    title="Partner Webhook Relay API",
    version="1.0.0",
)

webhooks_app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


@webhooks_app.get("/health", tags=["Health"])
def webhooks_health():
    return {"status": "relay_ready"}


@webhooks_app.get("/deliveries/{delivery_id}", tags=["Deliveries"])
def get_webhook_delivery(delivery_id: str, _claims: dict = Depends(_strict_decode_jwt)):
    # Intentional BOLA for demo assessment
    return {
        "delivery_id": delivery_id,
        "owner": "alice_demo",
        "callback_url": "https://partner.example.com/hook",
        "status": "delivered",
    }


@webhooks_app.post("/subscriptions", tags=["Subscriptions"])
def create_webhook_subscription(callback_url: str, _claims: dict = Depends(_strict_decode_jwt)):
    return {"subscribed": True, "callback_url": callback_url}


app.mount("/finvault", finvault_app)
app.mount("/telemetry", telemetry_app)
app.mount("/webhooks", webhooks_app)
