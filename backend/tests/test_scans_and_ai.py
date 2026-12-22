"""Phase 6 & 7 automated tests: Scan execution, Vulnerability triage, OWASP summary, and AI Assistant."""

import json
import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.models.scan import Scan, Vulnerability
from app.services.ai_assistant import explain_vulnerability, summarize_scan_with_ai
from tests.conftest import auth_headers


def test_scan_compare_triage_and_offline_ai_assistant(client: TestClient, db_session):
    hdrs = auth_headers(client, "analyst", "Analyst@Sentinel123!")

    # Register verified local lab target (does not need live socket if we create scan or mock)
    sample_spec = {
        "openapi": "3.0.3",
        "info": {"title": "Test", "version": "1.0"},
        "paths": {"/api/v1/health": {"get": {"security": [], "responses": {"200": {"description": "ok"}}}}},
    }
    t_resp = client.post(
        "/api/v1/targets",
        headers=hdrs,
        json={
            "name": "Local Service",
            "base_url": "http://127.0.0.1:8001",
            "environment": "staging",
            "auth_type": "bearer_jwt",
            "authorized_scope": "Full scan",
            "ownership_attested": True,
            "allow_local_lab": True,
            "openapi_spec_raw": json.dumps(sample_spec),
        },
    )
    assert t_resp.status_code == 201, t_resp.text
    target_id = t_resp.json()["id"]

    # Unverified target cannot start scan
    unverified_scan = client.post(
        "/api/v1/scans",
        headers=hdrs,
        json={"target_id": target_id, "modules_selected": ["discovery"]},
    )
    assert unverified_scan.status_code == 400

    # Verify target ownership
    assert client.post(f"/api/v1/targets/{target_id}/verify", headers=hdrs).json()["is_verified"] is True

    # Run discovery-only scan (background task runs automatically inside TestClient)
    s_resp = client.post(
        "/api/v1/scans",
        headers=hdrs,
        json={"target_id": target_id, "modules_selected": ["discovery", "misconfig"]},
    )
    assert s_resp.status_code == 201, s_resp.text
    scan_id = s_resp.json()["id"]

    scan_detail = client.get(f"/api/v1/scans/{scan_id}", headers=hdrs).json()
    assert scan_detail["status"] == "completed"
    assert scan_detail["endpoints_scanned"] == 1
    initial_score = scan_detail["overall_security_score"]

    # Misconfig detects http:// in staging even when lab port isn't running
    vulns = client.get("/api/v1/vulnerabilities", headers=hdrs, params={"scan_id": scan_id}).json()
    assert len(vulns) >= 1
    first_vuln_id = vulns[0]["id"]

    # Triage all findings as remediated -> score improves to 100.0
    for v in vulns:
        triage_resp = client.patch(
            f"/api/v1/vulnerabilities/{v['id']}",
            headers=hdrs,
            json={"verification_status": "remediated"},
        )
        assert triage_resp.status_code == 200
        assert triage_resp.json()["verification_status"] == "remediated"

    updated_scan = client.get(f"/api/v1/scans/{scan_id}", headers=hdrs).json()
    assert updated_scan["overall_security_score"] >= initial_score
    assert updated_scan["overall_security_score"] == 100.0

    # OWASP summary reflects active counts
    owasp_resp = client.get("/api/v1/owasp/summary", headers=hdrs)
    assert owasp_resp.status_code == 200
    assert len(owasp_resp.json()) == 10

    # Offline AI assistant explains finding & summarizes scan without API key
    ai_vuln = client.post(
        "/api/v1/ai/explain-vulnerability",
        headers=hdrs,
        json={"vulnerability_id": first_vuln_id, "audience": "developer"},
    )
    assert ai_vuln.status_code == 200
    assert ai_vuln.json()["mode"] == "offline_rule_engine"
    assert vulns[0]["finding_uid"] in ai_vuln.json()["explanation"]

    ai_scan = client.post(
        "/api/v1/ai/summarize-scan",
        headers=hdrs,
        json={"scan_id": scan_id},
    )
    assert ai_scan.status_code == 200
    assert ai_scan.json()["mode"] == "offline_rule_engine"
