"""Module 8: Safe Vulnerability & Misconfiguration Detection Engine."""

import json
import re
from typing import Any, List, Set

from app.scanners.base import RawEvidence, RawFinding, ScannerContext, make_http_evidence


STACK_TRACE_RE = re.compile(
    r"(Traceback \(most recent call last\)|sqlalchemy\.exc|psycopg2\.|OperationalError|SyntaxError|"
    r"NullPointerException|at\s+[A-Za-z0-9_$.]+\([A-Za-z0-9_.]+\.java:\d+\)|"
    r"File \"[^\"]+\", line \d+|SQLSTATE\[)",
    re.I,
)

HIGH_RISK_DATA_KEY_RE = re.compile(
    r"^(password|password_hash|passwd|secret|api_key|apikey|private_key|jwt_secret|salt|ssn|credit_card|cvv)$",
    re.I,
)

MEDIUM_RISK_DATA_KEY_RE = re.compile(
    r"^(internal_notes|debug_info|internal_id|secret_hint|temp_token|reset_token)$",
    re.I,
)

RATE_LIMIT_HEADERS = {
    "x-ratelimit-limit",
    "ratelimit-limit",
    "x-rate-limit-limit",
    "retry-after",
    "x-ratelimit-remaining",
}


def _collect_sensitive_keys(obj: Any, prefix: str = "") -> List[tuple[str, str]]:
    found: List[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_path = f"{prefix}.{k}" if prefix else str(k)
            if HIGH_RISK_DATA_KEY_RE.match(str(k)):
                found.append((key_path, "high"))
            elif MEDIUM_RISK_DATA_KEY_RE.match(str(k)):
                found.append((key_path, "medium"))
            if isinstance(v, (dict, list)):
                found.extend(_collect_sensitive_keys(v, key_path))
    elif isinstance(obj, list):
        for item in obj[:5]:
            found.extend(_collect_sensitive_keys(item, f"{prefix}[]"))
    return found


async def run_misconfig_scanner(ctx: ScannerContext) -> List[RawFinding]:
    """Run non-destructive security misconfiguration, inventory, data exposure, and rate-limit indicator checks."""
    findings: List[RawFinding] = []
    env = ctx.target.environment.lower()

    # 1. Unencrypted HTTP Transport check
    if ctx.target.base_url.lower().startswith("http://"):
        is_non_dev = env in {"staging", "production"}
        findings.append(
            RawFinding(
                title="Unencrypted HTTP Transport Configured for API Target",
                description=f"Target base URL ({ctx.target.base_url}) uses plaintext HTTP in '{env}' environment.",
                affected_endpoint="/",
                http_method="TRANSPORT",
                module_source="misconfig",
                severity="high" if is_non_dev else "informational",
                confidence="high",
                verification_status="confirmed",
                owasp_category="API8:2023",
                reproduction_steps=f"Inspect target base URL scheme: {ctx.target.base_url}.",
                business_impact="Tokens, credentials, and API payloads transmitted over HTTP can be intercepted in transit.",
                recommended_remediation="Enforce HTTPS/TLS 1.2+ and redirect or reject plaintext HTTP requests.",
                evidences=[
                    RawEvidence(
                        evidence_type="http_exchange",
                        request_url=ctx.target.base_url,
                        expected_behavior="https:// scheme for staging and production APIs",
                        actual_behavior=f"Configured base_url uses http:// ({env})",
                    )
                ],
            )
        )

    # 2. API Inventory & Documentation Exposure
    doc_paths = ["/docs", "/redoc", "/swagger-ui.html", "/openapi.json", "/swagger.json"]
    exposed_docs: List[str] = []
    for doc_path in doc_paths:
        resp = await ctx.safe_request("GET", doc_path)
        if resp is not None and resp.status_code == 200 and len(resp.text.strip()) > 20:
            exposed_docs.append(doc_path)

    if exposed_docs:
        is_non_dev = env in {"staging", "production"}
        findings.append(
            RawFinding(
                title="Public API Documentation / Schema Endpoints Exposed",
                description=(
                    f"Interactive API documentation or schema endpoints are publicly accessible: {', '.join(exposed_docs)}."
                ),
                affected_endpoint=exposed_docs[0],
                http_method="GET",
                module_source="misconfig",
                severity="medium" if is_non_dev else "informational",
                confidence="high",
                verification_status="confirmed",
                owasp_category="API9:2023",
                reproduction_steps=f"Send unauthenticated GET requests to {', '.join(exposed_docs)}.",
                business_impact="Public schema documentation exposes full endpoint inventory, parameters, and data models to external attackers.",
                recommended_remediation="Disable Swagger/ReDoc/OpenAPI routes in production or gate them behind internal VPN/authentication.",
                evidences=[
                    RawEvidence(
                        evidence_type="openapi_spec",
                        request_method="GET",
                        request_url=ctx.build_url(exposed_docs[0]),
                        response_status=200,
                        expected_behavior="HTTP 401/403/404 in staging & production environments",
                        actual_behavior=f"Exposed paths returned HTTP 200: {exposed_docs}",
                    )
                ],
            )
        )

    # 3. Insecure HTTP Methods (OPTIONS Allow header & TRACE probe)
    probe_path = "/"
    for ep in ctx.endpoints:
        if ep.method.upper() == "GET" and "{" not in ep.path:
            probe_path = ep.path
            break

    opt_resp = await ctx.safe_request("OPTIONS", probe_path)
    if opt_resp is not None:
        allow_hdr = opt_resp.headers.get("allow", "")
        if "TRACE" in allow_hdr.upper() or "TRACK" in allow_hdr.upper():
            findings.append(
                RawFinding(
                    title="Dangerous HTTP TRACE/TRACK Method Advertised",
                    description=f"OPTIONS {probe_path} advertises '{allow_hdr}'.",
                    affected_endpoint=probe_path,
                    http_method="OPTIONS",
                    module_source="misconfig",
                    severity="medium",
                    confidence="high",
                    verification_status="confirmed",
                    owasp_category="API8:2023",
                    reproduction_steps=f"Send OPTIONS {ctx.build_url(probe_path)} and inspect the Allow header.",
                    business_impact="HTTP TRACE can reflect sensitive headers and aid cross-site tracing attacks.",
                    recommended_remediation="Disable TRACE and TRACK methods at the web server or reverse proxy.",
                    evidences=[
                        make_http_evidence(
                            method="OPTIONS",
                            url=ctx.build_url(probe_path),
                            req_headers={},
                            resp=opt_resp,
                            expected="TRACE/TRACK disabled",
                            actual=f"Allow: {allow_hdr}",
                        )
                    ],
                )
            )

    trace_resp = await ctx.safe_request("TRACE", probe_path)
    if trace_resp is not None and trace_resp.status_code == 200:
        findings.append(
            RawFinding(
                title="HTTP TRACE Method Enabled on Endpoint",
                description=f"TRACE {probe_path} returned HTTP 200 instead of 405 Method Not Allowed.",
                affected_endpoint=probe_path,
                http_method="TRACE",
                module_source="misconfig",
                severity="medium",
                confidence="high",
                verification_status="confirmed",
                owasp_category="API8:2023",
                reproduction_steps=f"Send TRACE {ctx.build_url(probe_path)}.",
                business_impact="HTTP TRACE echoes request headers back to the caller.",
                recommended_remediation="Reject TRACE requests with HTTP 405 Method Not Allowed.",
                evidences=[
                    make_http_evidence(
                        method="TRACE",
                        url=ctx.build_url(probe_path),
                        req_headers={},
                        resp=trace_resp,
                        expected="HTTP 405 Method Not Allowed",
                        actual="HTTP 200 OK",
                    )
                ],
            )
        )

    # 4. Improper Error Handling / Stack Trace Leakage
    probe_error_paths = ["/api/__apisentinel_error_probe__", "/__apisentinel_nonexistent__"]
    prim_hdrs = ctx.identity_headers("primary_identity")
    for err_path in probe_error_paths:
        err_resp = await ctx.safe_request("GET", err_path, headers=prim_hdrs)
        if err_resp is not None and STACK_TRACE_RE.search(err_resp.text):
            findings.append(
                RawFinding(
                    title="Verbose Stack Trace / Internal Error Leakage",
                    description=f"GET {err_path} leaked internal stack trace or runtime framework details.",
                    affected_endpoint=err_path,
                    http_method="GET",
                    module_source="misconfig",
                    severity="high",
                    confidence="high",
                    verification_status="confirmed",
                    owasp_category="API8:2023",
                    reproduction_steps=f"Send GET {ctx.build_url(err_path)} and inspect the error response body.",
                    business_impact="Stack traces reveal file paths, ORM libraries, SQL structure, and internal code logic.",
                    recommended_remediation="Disable debug error pages in production and return sanitized generic JSON error responses.",
                    evidences=[
                        make_http_evidence(
                            method="GET",
                            url=ctx.build_url(err_path),
                            req_headers=prim_hdrs,
                            resp=err_resp,
                            expected="Sanitized generic JSON error without stack trace",
                            actual=f"HTTP {err_resp.status_code} matched stack trace signature",
                        )
                    ],
                )
            )
            break

    # 5. Excessive Data Exposure & Missing Rate-Limiting Header Indicators across GET endpoints
    inspected_paths: List[str] = []
    for ep in ctx.endpoints:
        if ep.method.upper() == "GET" and "{" not in ep.path:
            inspected_paths.append(ep.path)
    for extra in list(ctx.test_config.get("test_resource_paths") or []):
        if extra not in inspected_paths:
            inspected_paths.append(extra)

    rate_limit_missing_routes: List[str] = []
    seen_data_findings: Set[str] = set()

    for path in inspected_paths[:15]:
        resp = await ctx.safe_request("GET", path, headers=prim_hdrs)
        if resp is None:
            continue

        hdr_keys = {k.lower() for k in resp.headers.keys()}
        if not (hdr_keys & RATE_LIMIT_HEADERS) and len(rate_limit_missing_routes) < 5:
            rate_limit_missing_routes.append(path)

        if resp.status_code == 200 and "application/json" in resp.headers.get("content-type", "").lower():
            try:
                body_json = json.loads(resp.text)
            except Exception:
                body_json = None
            if body_json is not None:
                sensitive_hits = _collect_sensitive_keys(body_json)
                if sensitive_hits and path not in seen_data_findings:
                    seen_data_findings.add(path)
                    high_hits = [k for k, lvl in sensitive_hits if lvl == "high"]
                    all_hit_keys = sorted({k for k, _ in sensitive_hits})
                    is_high = len(high_hits) > 0
                    findings.append(
                        RawFinding(
                            title=(
                                "Excessive Data Exposure: Sensitive Credential/PII Fields Returned"
                                if is_high
                                else "Potential Excessive Data Exposure: Internal Fields Returned"
                            ),
                            description=(
                                f"GET {path} returned sensitive JSON field(s): {', '.join(all_hit_keys)}. "
                                "Sensitive values were redacted before storage."
                            ),
                            affected_endpoint=path,
                            http_method="GET",
                            module_source="misconfig",
                            severity="high" if is_high else "medium",
                            confidence="high" if is_high else "medium",
                            verification_status="confirmed" if is_high else "potential",
                            owasp_category="API3:2023",
                            reproduction_steps=f"Send GET {ctx.build_url(path)} and inspect returned JSON schema properties.",
                            business_impact="Returning password hashes, secrets, or internal fields enables account compromise or reconnaissance.",
                            recommended_remediation="Filter API output through explicit response DTO/Pydantic models omitting internal or secret fields.",
                            evidences=[
                                make_http_evidence(
                                    method="GET",
                                    url=ctx.build_url(path),
                                    req_headers=prim_hdrs,
                                    resp=resp,
                                    expected="Response contains only minimal client-required fields",
                                    actual=f"Sensitive keys detected: {all_hit_keys}",
                                )
                            ],
                        )
                    )

    if rate_limit_missing_routes:
        sample = rate_limit_missing_routes[0]
        findings.append(
            RawFinding(
                title="Potential Missing Rate-Limiting Controls (No Rate-Limit Headers Observed)",
                description=(
                    f"Standard rate-limiting headers (X-RateLimit-*, RateLimit-*, Retry-After) were absent on "
                    f"sampled endpoint(s): {', '.join(rate_limit_missing_routes)}. Because APISentinel avoids load/flood testing, "
                    "upstream WAF/gateway limits could still exist; therefore this is marked as a Potential finding."
                ),
                affected_endpoint=sample,
                http_method="GET",
                module_source="misconfig",
                severity="low",
                confidence="low",
                verification_status="potential",
                owasp_category="API4:2023",
                reproduction_steps=f"Send GET {ctx.build_url(sample)} and inspect response headers for rate-limit telemetry.",
                business_impact="Unthrottled endpoints are vulnerable to automated abuse, scraping, and resource exhaustion.",
                recommended_remediation="Enforce per-user/IP rate limits at the API gateway or application middleware and expose standard RateLimit headers.",
                evidences=[
                    RawEvidence(
                        evidence_type="header_audit",
                        request_method="GET",
                        request_url=ctx.build_url(sample),
                        expected_behavior="RateLimit-Limit / X-RateLimit-Limit or Retry-After header",
                        actual_behavior="No rate-limit headers returned (passive header inspection only)",
                    )
                ],
            )
        )

    return findings
