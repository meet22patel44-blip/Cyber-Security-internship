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
    # Intentional leakage header (missing X-Content-Type-Options & Cache-Control)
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
