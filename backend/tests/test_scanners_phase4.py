"""Phase 4 automated tests: Auth, Authz (BOLA/BFLA), and Security Headers scanners."""

from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi import FastAPI, Header, HTTPException, Response
from jose import jwt

from app.models.target import ApiEndpoint, ApiTarget
from app.scanners.auth_scanner import run_auth_scanner
from app.scanners.authz_scanner import run_authz_scanner
from app.scanners.base import ScannerContext
from app.scanners.headers_scanner import run_headers_scanner


def _build_mock_vulnerable_app() -> FastAPI:
    mock_app = FastAPI()

    @mock_app.get("/api/v1/public-orders")
    def unprotected_route(response: Response):
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Server"] = "MockVulnerableServer/1.0"
        return {"orders": [{"id": 101, "owner": "alice"}]}

    @mock_app.get("/api/v1/protected")
    def protected_route(authorization: str | None = Header(default=None)):
        if authorization != "Bearer valid-alice":
            raise HTTPException(status_code=401, detail="Unauthorized")
        return {"ok": True}

    @mock_app.get("/api/v1/orders/101")
    def bola_order(authorization: str | None = Header(default=None)):
        if not authorization:
            raise HTTPException(status_code=401, detail="Unauthorized")
        # Intentional BOLA: ignores which user owns order 101
        return {"order_id": 101, "owner": "alice", "amount": 499.0}

    @mock_app.get("/api/v1/admin/users")
    def bfla_admin(authorization: str | None = Header(default=None)):
        if not authorization:
            raise HTTPException(status_code=401, detail="Unauthorized")
        # Intentional BFLA: fails to check admin role
        return {"users": ["alice", "bob"]}

    return mock_app


@pytest.mark.anyio
async def test_phase4_auth_authz_and_headers_scanners():
    mock_app = _build_mock_vulnerable_app()
    transport = httpx.ASGITransport(app=mock_app)

    # Create a test JWT without 'exp' to test JWT inspection
    jwt_no_exp = jwt.encode({"sub": "alice", "secret": "leak"}, "dev-key", algorithm="HS256")
    expired_jwt = jwt.encode(
        {"sub": "alice", "exp": int((datetime.now(timezone.utc) - timedelta(hours=1)).timestamp())},
        "dev-key",
        algorithm="HS256",
    )

    target = ApiTarget(
        id=99,
        owner_id=1,
        name="Mock Lab",
        base_url="http://127.0.0.1:8001",
        environment="development",
        auth_type="bearer_jwt",
        authorized_scope="All",
        allowed_domains=["127.0.0.1"],
        allow_local_lab=True,
        ownership_attested=True,
    )
    endpoints = [
        ApiEndpoint(
            id=1,
            target_id=99,
            path="/api/v1/public-orders",
            method="GET",
            auth_required=True,
            sensitivity_level="high",
        ),
        ApiEndpoint(
            id=2,
            target_id=99,
            path="/api/v1/protected",
            method="GET",
            auth_required=True,
            sensitivity_level="medium",
        ),
    ]
    test_config = {
        "primary_identity": {
            "label": "Alice",
            "header_name": "Authorization",
            "header_prefix": "Bearer",
            "token_value": jwt_no_exp,
            "role": "user",
        },
        "secondary_identity": {
            "label": "Bob",
            "header_name": "Authorization",
            "header_prefix": "Bearer",
            "token_value": "bob-token",
            "role": "user",
        },
        "expired_test_token": expired_jwt,
        "test_resource_paths": ["/api/v1/orders/101"],
        "admin_test_paths": ["/api/v1/admin/users"],
    }

    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8001") as client:
        ctx = ScannerContext(target=target, endpoints=endpoints, test_config=test_config, client=client)

        auth_findings = await run_auth_scanner(ctx)
        authz_findings = await run_authz_scanner(ctx)
        header_findings = await run_headers_scanner(ctx)

    auth_titles = {f.title for f in auth_findings}
    assert "Missing Authentication Enforcement on Protected Endpoint" in auth_titles
    assert "JWT Issued Without Expiration ('exp') Claim" in auth_titles
    assert "Sensitive Attributes Stored in Unencrypted JWT Payload" in auth_titles

    authz_titles = {f.title for f in authz_findings}
    assert "Broken Object Level Authorization (BOLA / Cross-User Resource Access)" in authz_titles
    assert "Broken Function Level Authorization (BFLA / Privilege Escalation)" in authz_titles

    header_titles = {f.title for f in header_findings}
    assert "Missing X-Content-Type-Options: nosniff Header" in header_titles
    assert "Overly Permissive Wildcard CORS Policy (Access-Control-Allow-Origin: *)" in header_titles
    assert "Browser-Oriented Security Headers Absent on API Endpoint" in header_titles
