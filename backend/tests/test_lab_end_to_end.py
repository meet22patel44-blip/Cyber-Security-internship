"""Phase 9 end-to-end integration test running APISentinel scanners against the Local Vulnerable API Lab."""

import json
import sys
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

LAB_DIR = Path(__file__).resolve().parents[2] / "lab" / "vulnerable_api"
sys.path.insert(0, str(LAB_DIR))
import main as lab_main  # noqa: E402

from app.models.target import ApiTarget  # noqa: E402
from app.scanners.auth_scanner import run_auth_scanner  # noqa: E402
from app.scanners.authz_scanner import run_authz_scanner  # noqa: E402
from app.scanners.base import ScannerContext  # noqa: E402
from app.scanners.headers_scanner import run_headers_scanner  # noqa: E402
from app.scanners.misconfig_scanner import run_misconfig_scanner  # noqa: E402
from app.scanners.openapi_parser import parse_openapi_spec  # noqa: E402
from app.services.discovery_service import discover_target_endpoints  # noqa: E402
from app.services.normalization_service import persist_normalized_findings  # noqa: E402
from app.services.risk_scoring import calculate_scan_security_score  # noqa: E402
from tests.conftest import auth_headers  # noqa: E402


@pytest.mark.anyio
async def test_lab_full_detection_accuracy_against_vulnerable_api(db_session):
    """Verify APISentinel detects all seeded vulnerabilities in lab/vulnerable_api/main.py."""
    lab_app = lab_main.app
    openapi_dict = lab_app.openapi()
    spec_raw = json.dumps(openapi_dict)
    specs = parse_openapi_spec(spec_raw)
    assert len(specs) >= 5

    creds = lab_main.get_lab_test_credentials()

    target = ApiTarget(
        owner_id=1,
        name="ShopDemo Lab",
        base_url="http://127.0.0.1:8001",
        environment="staging",
        auth_type="bearer_jwt",
        authorized_scope="Full local lab verification",
        allowed_domains=["127.0.0.1"],
        allow_local_lab=True,
        ownership_attested=True,
        is_verified=True,
        openapi_spec_raw=spec_raw,
    )
    db_session.add(target)
    db_session.commit()
    db_session.refresh(target)

    endpoints, source = await discover_target_endpoints(db_session, target)
    assert source == "uploaded_spec"
    assert len(endpoints) >= 5

    transport = httpx.ASGITransport(app=lab_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8001") as client:
        ctx = ScannerContext(
            target=target,
            endpoints=endpoints,
            test_config=creds,
            client=client,
        )
        findings = []
        findings.extend(await run_auth_scanner(ctx))
        findings.extend(await run_authz_scanner(ctx))
        findings.extend(await run_headers_scanner(ctx))
        findings.extend(await run_misconfig_scanner(ctx))

    titles = {f.title for f in findings}
    owasp_cats = {f.owasp_category for f in findings}

    # Verify all seeded vulnerabilities in the lab are accurately caught
    assert "Broken Object Level Authorization (BOLA / Cross-User Resource Access)" in titles
    assert "Broken Function Level Authorization (BFLA / Privilege Escalation)" in titles
    assert "Missing Authentication Enforcement on Protected Endpoint" in titles
    assert "API Accepts Expired Authentication Token" in titles
    assert "JWT Issued Without Expiration ('exp') Claim" in titles
    assert "Excessive Data Exposure: Sensitive Credential/PII Fields Returned" in titles
    assert "Verbose Stack Trace / Internal Error Leakage" in titles
    assert "Overly Permissive Wildcard CORS Policy (Access-Control-Allow-Origin: *)" in titles
    assert "Missing X-Content-Type-Options: nosniff Header" in titles
    assert "Public API Documentation / Schema Endpoints Exposed" in titles

    for expected_cat in ("API1:2023", "API2:2023", "API3:2023", "API4:2023", "API5:2023", "API8:2023", "API9:2023"):
        assert expected_cat in owasp_cats

    score, grade, counts = calculate_scan_security_score([f.severity for f in findings])
    assert score < 50.0
    assert grade in {"D", "F"}
    assert counts["critical"] >= 2


def test_audit_logs_settings_and_scan_comparison(client: TestClient):
    admin_hdrs = auth_headers(client, "admin", "Admin@Sentinel123!")
    analyst_hdrs = auth_headers(client, "analyst", "Analyst@Sentinel123!")

    # Analyst cannot edit settings
    forbidden_set = client.put(
        "/api/v1/settings/zap",
        headers=analyst_hdrs,
        json={"enabled": True, "api_url": "http://localhost:8080", "default_mode": "passive_only"},
    )
    assert forbidden_set.status_code == 403

    # Admin saves ZAP & AI settings encrypted at rest
    ok_zap = client.put(
        "/api/v1/settings/zap",
        headers=admin_hdrs,
        json={
            "enabled": True,
            "api_url": "http://localhost:8080",
            "default_mode": "passive_only",
            "api_key": "secret-zap-key-999",
        },
    )
    assert ok_zap.status_code == 200

    settings_view = client.get("/api/v1/settings", headers=analyst_hdrs).json()
    assert settings_view["zap"]["enabled"] is True
    assert settings_view["zap"]["has_api_key"] is True
    assert "secret-zap-key-999" not in json.dumps(settings_view)

    # Create target & run 2 scans for comparison
    t = client.post(
        "/api/v1/targets",
        headers=admin_hdrs,
        json={
            "name": "Compare Target",
            "base_url": "http://127.0.0.1:8001",
            "environment": "staging",
            "auth_type": "bearer_jwt",
            "authorized_scope": "Compare test",
            "ownership_attested": True,
            "allow_local_lab": True,
        },
    ).json()
    client.post(f"/api/v1/targets/{t['id']}/verify", headers=admin_hdrs)

    s1 = client.post("/api/v1/scans", headers=admin_hdrs, json={"target_id": t["id"], "modules_selected": ["misconfig"]}).json()
    s2 = client.post("/api/v1/scans", headers=admin_hdrs, json={"target_id": t["id"], "modules_selected": ["misconfig"]}).json()

    cmp_resp = client.get(
        "/api/v1/scans/compare",
        headers=admin_hdrs,
        params={"baseline_scan_id": s1["id"], "current_scan_id": s2["id"]},
    )
    assert cmp_resp.status_code == 200
    assert cmp_resp.json()["score_delta"] == 0.0

    logs_resp = client.get("/api/v1/audit-logs", headers=admin_hdrs)
    assert logs_resp.status_code == 200
    actions = {item["action"] for item in logs_resp.json()}
    assert "ZAP_SETTINGS_UPDATED" in actions
    assert "SCAN_STARTED" in actions
