"""Module 6: Security Headers & CORS Policy Analyzer."""

from typing import List

from app.scanners.base import RawFinding, ScannerContext, make_http_evidence


UNTRUSTED_ORIGIN = "https://untrusted.apisentinel.invalid"


async def run_headers_scanner(ctx: ScannerContext) -> List[RawFinding]:
    """Inspect API security headers, browser-oriented headers, CORS policy, and header leakage."""
    findings: List[RawFinding] = []
    probe_path = "/"
    for ep in ctx.endpoints:
        if ep.method.upper() == "GET" and "{" not in ep.path:
            probe_path = ep.path
            break

    full_url = ctx.build_url(probe_path)
    prim_hdrs = ctx.identity_headers("primary_identity")
    resp = await ctx.safe_request("GET", probe_path, headers=prim_hdrs)
    if resp is None:
        return findings

    headers_lower = {k.lower(): v for k, v in resp.headers.items()}
    is_https = ctx.target.base_url.lower().startswith("https://")

    # 1. API-Relevant Security Headers
    if "x-content-type-options" not in headers_lower or headers_lower.get("x-content-type-options", "").lower() != "nosniff":
        findings.append(
            RawFinding(
                title="Missing X-Content-Type-Options: nosniff Header",
                description="API responses do not set 'X-Content-Type-Options: nosniff' [API-Relevant Header].",
                affected_endpoint=probe_path,
                http_method="GET",
                module_source="headers",
                severity="medium",
                confidence="high",
                verification_status="confirmed",
                owasp_category="API8:2023",
                reproduction_steps=f"Inspect HTTP response headers from GET {full_url}.",
                business_impact="Browsers or clients interpreting responses may perform MIME-type sniffing on untrusted payloads.",
                recommended_remediation="Add 'X-Content-Type-Options: nosniff' to all API gateway or middleware responses.",
                evidences=[
                    make_http_evidence(
                        method="GET",
                        url=full_url,
                        req_headers={},
                        resp=resp,
                        expected="X-Content-Type-Options: nosniff",
                        actual=f"X-Content-Type-Options: {headers_lower.get('x-content-type-options', '<missing>')}",
                        evidence_type="header_audit",
                    )
                ],
            )
        )

    if is_https and "strict-transport-security" not in headers_lower:
        findings.append(
            RawFinding(
                title="Missing Strict-Transport-Security (HSTS) Header",
                description="HTTPS API endpoint does not enforce HSTS ('Strict-Transport-Security') [API-Relevant Header].",
                affected_endpoint=probe_path,
                http_method="GET",
                module_source="headers",
                severity="medium",
                confidence="high",
                verification_status="confirmed",
                owasp_category="API8:2023",
                reproduction_steps=f"Inspect TLS response headers from GET {full_url}.",
                business_impact="Clients could be downgraded to unencrypted HTTP on subsequent connections.",
                recommended_remediation="Set 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
                evidences=[
                    make_http_evidence(
                        method="GET",
                        url=full_url,
                        req_headers={},
                        resp=resp,
                        expected="Strict-Transport-Security header present",
                        actual="Header missing",
                        evidence_type="header_audit",
                    )
                ],
            )
        )

    if ctx.target.auth_type != "none":
        cache_ctrl = headers_lower.get("cache-control", "").lower()
        if "no-store" not in cache_ctrl and "private" not in cache_ctrl:
            findings.append(
                RawFinding(
                    title="Missing Restrictive Cache-Control on Authenticated API",
                    description=(
                        f"Authenticated API response lacks 'no-store' or 'private' Cache-Control directives "
                        f"(observed: '{cache_ctrl or '<missing>'}') [API-Relevant Header]."
                    ),
                    affected_endpoint=probe_path,
                    http_method="GET",
                    module_source="headers",
                    severity="low",
                    confidence="high",
                    verification_status="confirmed",
                    owasp_category="API8:2023",
                    reproduction_steps=f"Send GET {full_url} and inspect Cache-Control.",
                    business_impact="Shared proxies or client caches may retain sensitive authenticated API payloads.",
                    recommended_remediation="Return 'Cache-Control: no-store' on endpoints serving user or sensitive data.",
                    evidences=[
                        make_http_evidence(
                            method="GET",
                            url=full_url,
                            req_headers={},
                            resp=resp,
                            expected="Cache-Control contains no-store or private",
                            actual=f"Cache-Control: {cache_ctrl or '<missing>'}",
                            evidence_type="header_audit",
                        )
                    ],
                )
            )

    # 2. Technology Fingerprinting / Leakage Headers
    leaked_headers = {
        h: headers_lower[h]
        for h in ("server", "x-powered-by", "x-aspnet-version", "x-generator")
        if h in headers_lower and headers_lower[h]
    }
    if leaked_headers:
        findings.append(
            RawFinding(
                title="Technology Stack Exposed via Response Headers",
                description=f"Response exposes server/framework metadata headers: {leaked_headers} [API-Relevant Header].",
                affected_endpoint=probe_path,
                http_method="GET",
                module_source="headers",
                severity="low",
                confidence="high",
                verification_status="confirmed",
                owasp_category="API8:2023",
                reproduction_steps=f"Inspect Server / X-Powered-By headers from GET {full_url}.",
                business_impact="Detailed runtime/server versions help adversaries narrow vulnerability reconnaissance.",
                recommended_remediation="Strip or genericize Server and X-Powered-By headers at the reverse proxy or API gateway.",
                evidences=[
                    make_http_evidence(
                        method="GET",
                        url=full_url,
                        req_headers={},
                        resp=resp,
                        expected="Server/X-Powered-By headers suppressed or genericized",
                        actual=str(leaked_headers),
                        evidence_type="header_audit",
                    )
                ],
            )
        )

    # 3. Browser-Oriented Headers (explicitly distinguished per specification)
    missing_browser_headers = []
    if "content-security-policy" not in headers_lower:
        missing_browser_headers.append("Content-Security-Policy")
    if "referrer-policy" not in headers_lower:
        missing_browser_headers.append("Referrer-Policy")
    if missing_browser_headers:
        findings.append(
            RawFinding(
                title="Browser-Oriented Security Headers Absent on API Endpoint",
                description=(
                    f"Missing browser-oriented header(s): {', '.join(missing_browser_headers)}. "
                    "Note: These headers primarily protect browser-rendered HTML/docs surfaces rather than pure JSON machine-to-machine APIs."
                ),
                affected_endpoint=probe_path,
                http_method="GET",
                module_source="headers",
                severity="informational",
                confidence="high",
                verification_status="confirmed",
                owasp_category="API8:2023",
                reproduction_steps=f"Inspect response headers on GET {full_url}.",
                business_impact="Only impacts endpoints consumed directly in a browser context (e.g., Swagger UI or web views).",
                recommended_remediation="Set Content-Security-Policy and Referrer-Policy if this origin also serves HTML or interactive API docs.",
                evidences=[
                    make_http_evidence(
                        method="GET",
                        url=full_url,
                        req_headers={},
                        resp=resp,
                        expected="CSP / Referrer-Policy if browser-facing",
                        actual=f"Missing: {', '.join(missing_browser_headers)}",
                        evidence_type="header_audit",
                    )
                ],
            )
        )

    # 4. Safe CORS Policy Verification
    cors_req_hdrs = {"Origin": UNTRUSTED_ORIGIN}
    cors_resp = await ctx.safe_request("GET", probe_path, headers={**prim_hdrs, **cors_req_hdrs})
    if cors_resp is not None:
        ch = {k.lower(): v for k, v in cors_resp.headers.items()}
        acao = ch.get("access-control-allow-origin", "").strip()
        acac = ch.get("access-control-allow-credentials", "").strip().lower() == "true"

        if acao == UNTRUSTED_ORIGIN and acac:
            findings.append(
                RawFinding(
                    title="Unsafe CORS Policy: Arbitrary Origin Reflection with Credentials",
                    description=(
                        f"API reflected untrusted Origin '{UNTRUSTED_ORIGIN}' in Access-Control-Allow-Origin "
                        "while enabling Access-Control-Allow-Credentials: true."
                    ),
                    affected_endpoint=probe_path,
                    http_method="GET",
                    module_source="headers",
                    severity="high",
                    confidence="high",
                    verification_status="confirmed",
                    owasp_category="API8:2023",
                    reproduction_steps=f"Send GET {full_url} with 'Origin: {UNTRUSTED_ORIGIN}'.",
                    business_impact="Any malicious website visited by an authenticated user can make cross-origin credentialed requests to this API.",
                    recommended_remediation="Replace dynamic origin reflection with an exact allowlist of trusted frontend origins.",
                    evidences=[
                        make_http_evidence(
                            method="GET",
                            url=full_url,
                            req_headers=cors_req_hdrs,
                            resp=cors_resp,
                            expected="Untrusted Origin is rejected (not echoed in Access-Control-Allow-Origin).",
                            actual=f"ACAO='{acao}', ACAC='{acac}'",
                            evidence_type="header_audit",
                        )
                    ],
                )
            )
        elif acao == "*":
            sev = "medium" if (ctx.target.auth_type != "none" or acac) else "low"
            findings.append(
                RawFinding(
                    title="Overly Permissive Wildcard CORS Policy (Access-Control-Allow-Origin: *)",
                    description="API responds with Access-Control-Allow-Origin: *, allowing any web origin to read responses.",
                    affected_endpoint=probe_path,
                    http_method="GET",
                    module_source="headers",
                    severity=sev,
                    confidence="high" if ctx.target.auth_type != "none" else "medium",
                    verification_status="confirmed" if ctx.target.auth_type != "none" else "potential",
                    owasp_category="API8:2023",
                    reproduction_steps=f"Send GET {full_url} with an arbitrary Origin header.",
                    business_impact="Any third-party web page can read responses returned by this endpoint.",
                    recommended_remediation="Restrict CORS allow_origins to explicitly trusted application domains unless the API is intentionally public.",
                    evidences=[
                        make_http_evidence(
                            method="GET",
                            url=full_url,
                            req_headers=cors_req_hdrs,
                            resp=cors_resp,
                            expected="Explicit origin allowlist for non-public APIs",
                            actual=f"Access-Control-Allow-Origin: *, Allow-Credentials: {acac}",
                            evidence_type="header_audit",
                        )
                    ],
                )
            )

    return findings
