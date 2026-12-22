"""Phase 2 automated tests: API Target Management, Encryption, Verification, and Dashboard Analytics."""

from fastapi.testclient import TestClient

from app.models.target import ApiTarget
from tests.conftest import auth_headers


def test_target_crud_encrypts_credentials_and_blocks_ssrf(client: TestClient, db_session):
    hdrs = auth_headers(client, "analyst", "Analyst@Sentinel123!")

    # SSRF attempt against metadata IP must be rejected
    bad_resp = client.post(
        "/api/v1/targets",
        headers=hdrs,
        json={
            "name": "Metadata Target",
            "base_url": "http://169.254.169.254/latest",
            "environment": "staging",
            "auth_type": "none",
            "authorized_scope": "Full metadata check",
            "ownership_attested": True,
            "allow_local_lab": True,
        },
    )
    assert bad_resp.status_code == 400

    # Must attest ownership
    unattested = client.post(
        "/api/v1/targets",
        headers=hdrs,
        json={
            "name": "Example API",
            "base_url": "https://api.example.com",
            "environment": "development",
            "auth_type": "bearer_jwt",
            "authorized_scope": "Read-only staging check",
            "ownership_attested": False,
        },
    )
    assert unattested.status_code == 422

    # Valid local lab target creation with encrypted test identities
    create_resp = client.post(
        "/api/v1/targets",
        headers=hdrs,
        json={
            "name": "Local Vulnerable Lab",
            "base_url": "http://127.0.0.1:8001",
            "description": "Intentionally vulnerable demo lab",
            "environment": "development",
            "auth_type": "bearer_jwt",
            "authorized_scope": "/api/v1/* safe GET assessment",
            "ownership_attested": True,
            "allow_local_lab": True,
            "test_config": {
                "primary_identity": {
                    "label": "Alice (User A)",
                    "header_name": "Authorization",
                    "header_prefix": "Bearer",
                    "token_value": "super-secret-alice-token",
                    "role": "user",
                },
                "secondary_identity": {
                    "label": "Bob (User B)",
                    "header_name": "Authorization",
                    "header_prefix": "Bearer",
                    "token_value": "super-secret-bob-token",
                    "role": "user",
                },
                "test_resource_paths": ["/api/v1/orders/101"],
                "admin_test_paths": ["/api/v1/admin/users"],
            },
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    created = create_resp.json()
    target_id = created["id"]

    # Raw token must NEVER appear in API response
    assert "super-secret-alice-token" not in create_resp.text
    assert created["test_config_summary"]["has_primary_identity"] is True
    assert created["test_config_summary"]["has_secondary_identity"] is True

    # Verify DB stores encrypted ciphertext, not plaintext
    db_target = db_session.query(ApiTarget).filter(ApiTarget.id == target_id).first()
    assert db_target is not None
    assert "super-secret-alice-token" not in db_target.encrypted_test_credentials

    # Verify local lab allowlist verification succeeds
    verify_resp = client.post(f"/api/v1/targets/{target_id}/verify", headers=hdrs)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["is_verified"] is True

    # Toggle disable/enable
    toggle_resp = client.post(f"/api/v1/targets/{target_id}/toggle", headers=hdrs)
    assert toggle_resp.status_code == 200
    assert toggle_resp.json()["is_enabled"] is False

    # Dashboard overview reflects real DB target count
    dash_resp = client.get("/api/v1/analytics/dashboard", headers=hdrs)
    assert dash_resp.status_code == 200
    assert dash_resp.json()["metrics"]["total_targets"] == 1

    # Delete target
    del_resp = client.delete(f"/api/v1/targets/{target_id}", headers=hdrs)
    assert del_resp.status_code == 200
    assert client.get(f"/api/v1/targets/{target_id}", headers=hdrs).status_code == 404
