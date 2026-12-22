"""Phase 5 automated tests: Misconfiguration scanner, OWASP ZAP integration, and Risk Scoring."""

import httpx
import pytest
from fastapi import FastAPI, Response

from app.integrations.zap_client import ZapClient, map_zap_alert_to_owasp_api
from app.models.target import ApiEndpoint, ApiTarget
from app.scanners.base import RawFinding, ScannerContext
from app.scanners.misconfig_scanner import run_misconfig_scanner
from app.services.risk_scoring import calculate_finding_risk, calculate_scan_security_score


def _build_misconfig_app() -> FastAPI:
    app = FastAPI()

    @app.get("/api/v1/users/me")
    def leaky_profile():
        return {
            "username": "alice",
            "password_hash": "$2b$12$examplehash",
            "internal_notes": "VIP beta account",
        }

    @app.get("/docs")
    def exposed_docs():
        return Response("Swagger UI Documentation Content Placeholder", media_type="text/html")

    @app.get("/api/__apisentinel_error_probe__")
    def stack_trace_error():
        return Response(
            'Traceback (most recent call last):\n  File "/app/main.py", line 42, in query\nsqlalchemy.exc.OperationalError',
            status_code=500,
        )

    return app


def _build_mock_zap_app() -> FastAPI:
    zap = FastAPI()

    @zap.get("/JSON/core/view/version/")
    def version():
        return {"version": "2.15.0"}

    @zap.get("/JSON/context/action/newContext/")
    def new_ctx():
        return {"contextId": "1"}

    @zap.get("/JSON/context/action/includeInContext/")
    def inc_ctx():
        return {"Result": "OK"}

    @zap.get("/JSON/core/action/accessUrl/")
    def access_url():
        return {"Result": "OK"}

    @zap.get("/JSON/spider/action/scan/")
    def spider_scan():
        return {"scan": "1"}

    @zap.get("/JSON/spider/view/status/")
    def spider_status():
        return {"status": "100"}

    @zap.get("/JSON/pscan/view/recordsToScan/")
    def pscan():
        return {"recordsToScan": "0"}

    @zap.get("/JSON/core/view/alerts/")
    def alerts():
        return {
            "alerts": [
                {
                    "alert": "Cross-Domain Misconfiguration",
                    "risk": "Medium",
                    "confidence": "High",
                    "url": "http://127.0.0.1:8001/api/v1/users/me",
                    "method": "GET",
                    "cweid": "264",
                    "description": "CORS header allows wildcard origins.",
                    "solution": "Restrict Access-Control-Allow-Origin.",
                    "evidence": "Access-Control-Allow-Origin: *",
                }
            ]
        }

    return zap


@pytest.mark.anyio
async def test_misconfig_scanner_detects_exposure_docs_stacktrace_and_ratelimit():
    target = ApiTarget(
        id=1,
        owner_id=1,
        name="Staging API",
        base_url="http://127.0.0.1:8001",
        environment="staging",
        auth_type="bearer_jwt",
        authorized_scope="Full",
        allowed_domains=["127.0.0.1"],
        allow_local_lab=True,
        ownership_attested=True,
    )
    endpoints = [
        ApiEndpoint(id=1, target_id=1, path="/api/v1/users/me", method="GET", auth_required=True)
    ]
    transport = httpx.ASGITransport(app=_build_misconfig_app())
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8001") as client:
        ctx = ScannerContext(target=target, endpoints=endpoints, test_config={}, client=client)
        findings = await run_misconfig_scanner(ctx)

    titles = {f.title for f in findings}
    assert "Unencrypted HTTP Transport Configured for API Target" in titles
    assert "Public API Documentation / Schema Endpoints Exposed" in titles
    assert "Verbose Stack Trace / Internal Error Leakage" in titles
    assert "Excessive Data Exposure: Sensitive Credential/PII Fields Returned" in titles
    assert "Potential Missing Rate-Limiting Controls (No Rate-Limit Headers Observed)" in titles

    # Sensitive values must be redacted in evidence
    for f in findings:
        for ev in f.evidences:
            assert "$2b$12$examplehash" not in ev.response_excerpt


@pytest.mark.anyio
async def test_zap_integration_passive_scan_and_safety_gate():
    zap_transport = httpx.ASGITransport(app=_build_mock_zap_app())
    client = ZapClient("http://zap.local:8080", api_key="test-key")
    status, summary, findings = await client.run_assessment(
        target_name="Prod API",
        base_url="http://127.0.0.1:8001",
        environment="production",
        zap_mode="active_isolated",  # Must downgrade to passive_only in production!
        is_verified_or_lab=True,
        transport=zap_transport,
    )
    assert status == "completed"
    assert "passive_only" in summary
    assert len(findings) == 1
    assert findings[0].owasp_category == "API8:2023"
    assert map_zap_alert_to_owasp_api({"alert": "Insecure Direct Object Reference", "cweid": "639"}) == "API1:2023"


def test_risk_scoring_methodology_and_scan_grades():
    prod_target = ApiTarget(
        id=2,
        owner_id=1,
        name="Prod",
        base_url="https://api.example.com",
        environment="production",
        authorized_scope="Scope",
        ownership_attested=True,
    )
    finding = RawFinding(
        title="BOLA",
        description="BOLA",
        affected_endpoint="/orders/1",
        http_method="GET",
        module_source="authz",
        severity="critical",
        confidence="high",
        verification_status="confirmed",
        owasp_category="API1:2023",
        reproduction_steps="steps",
        business_impact="impact",
        recommended_remediation="fix",
        sensitivity_level="critical",
    )
    score, breakdown = calculate_finding_risk(finding, prod_target)
    assert score == 10.0
    assert "Not an official FIRST CVSS score" in breakdown["methodology"]

    overall, grade, counts = calculate_scan_security_score(["critical", "high", "low"])
    assert counts["critical"] == 1
    assert overall < 80
    assert grade in {"B", "C", "D"}
