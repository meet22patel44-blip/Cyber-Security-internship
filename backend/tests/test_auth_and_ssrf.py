"""Phase 1 automated tests: Authentication, RBAC, Session Management, and SSRF Guard."""

import pytest
from fastapi.testclient import TestClient

from app.security.ssrf_guard import SSRFValidationError, validate_target_url
from tests.conftest import auth_headers


def test_health_endpoint_and_security_headers(client: TestClient):
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "healthy"
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"


def test_register_login_profile_and_logout_revokes_session(client: TestClient):
    reg_resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": "newsec@example.com",
            "username": "newsec",
            "full_name": "New Security User",
            "password": "StrongPassword!99",
        },
    )
    assert reg_resp.status_code == 201, reg_resp.text
    reg_data = reg_resp.json()
    assert reg_data["user"]["role"]["name"] == "analyst"
    token = reg_data["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    me_resp = client.get("/api/v1/auth/me", headers=headers)
    assert me_resp.status_code == 200
    assert me_resp.json()["username"] == "newsec"

    sessions_resp = client.get("/api/v1/auth/sessions", headers=headers)
    assert sessions_resp.status_code == 200
    assert len(sessions_resp.json()) == 1
    assert sessions_resp.json()[0]["is_current"] is True

    logout_resp = client.post("/api/v1/auth/logout", headers=headers)
    assert logout_resp.status_code == 200

    # Revoked session must be rejected immediately
    me_after = client.get("/api/v1/auth/me", headers=headers)
    assert me_after.status_code == 401


def test_rbac_blocks_analyst_from_admin_users_endpoint(client: TestClient):
    analyst_hdrs = auth_headers(client, "analyst", "Analyst@Sentinel123!")
    resp = client.get("/api/v1/auth/users", headers=analyst_hdrs)
    assert resp.status_code == 403

    admin_hdrs = auth_headers(client, "admin", "Admin@Sentinel123!")
    admin_resp = client.get("/api/v1/auth/users", headers=admin_hdrs)
    assert admin_resp.status_code == 200
    assert len(admin_resp.json()) >= 2


def test_ssrf_guard_blocks_private_loopback_and_metadata_ips():
    for dangerous_url in [
        "http://127.0.0.1:8001/api",
        "http://localhost:8000/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://192.168.1.10/api",
        "file:///etc/passwd",
        "http://user:pass@example.com/api",
    ]:
        with pytest.raises(SSRFValidationError):
            validate_target_url(dangerous_url, allow_local_lab=False, resolve_dns=False)

    # Even with allow_local_lab=True, metadata and non-allowlisted ports remain blocked
    with pytest.raises(SSRFValidationError):
        validate_target_url("http://169.254.169.254/latest/meta-data/", allow_local_lab=True, resolve_dns=False)
    with pytest.raises(SSRFValidationError):
        validate_target_url("http://127.0.0.1:9999/internal", allow_local_lab=True, resolve_dns=False)

    # Explicitly allowlisted lab host:port succeeds when allow_local_lab=True
    validated = validate_target_url(
        "http://127.0.0.1:8001/api/v1/health",
        allow_local_lab=True,
        allowed_domains=["127.0.0.1"],
        resolve_dns=False,
    )
    assert validated == "http://127.0.0.1:8001/api/v1/health"
