"""Module 4: Controlled Authentication & JWT Configuration Security Scanner."""

import base64
import json
import re
from typing import Any, Dict, List, Optional, Tuple

from app.scanners.base import RawEvidence, RawFinding, ScannerContext, make_http_evidence


PUBLIC_ALLOW_PATH_RE = re.compile(r"/(health|ping|status|ready|live|docs|redoc|openapi\.json|login|register|signup|token)$", re.I)
SENSITIVE_AUTH_PATH_RE = re.compile(r"/(admin|user|users|profile|account|order|orders|payment|invoice|secret|config|audit)", re.I)
SENSITIVE_JWT_CLAIM_RE = re.compile(r"(password|passwd|secret|api_key|ssn|credit_card|pin|private_key)", re.I)


def _decode_jwt_unverified(token: str) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None

    def _b64json(segment: str) -> Dict[str, Any]:
        padded = segment + "=" * (-len(segment) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("utf-8")).decode("utf-8")
        obj = json.loads(decoded)
        return obj if isinstance(obj, dict) else {}

    try:
        return _b64json(parts[0]), _b64json(parts[1])
    except Exception:
        return None


def _inspect_jwt_configs(ctx: ScannerContext) -> List[RawFinding]:
    findings: List[RawFinding] = []
    for key in ("primary_identity", "secondary_identity"):
        ident = ctx.test_config.get(key) or {}
        token = str(ident.get("token_value") or "").strip()
        label = str(ident.get("label") or key)
        if not token or token.count(".") != 2:
            continue

        decoded = _decode_jwt_unverified(token)
        if decoded is None:
            continue
        header, payload = decoded
        alg = str(header.get("alg", "")).strip()

        if alg.lower() == "none" or not alg:
            findings.append(
                RawFinding(
                    title="Insecure JWT Algorithm ('none' or Missing)",
                    description=f"Supplied test token for '{label}' uses alg='{alg or 'missing'}', which weakens signature integrity.",
                    affected_endpoint="/auth (JWT Configuration)",
                    http_method="TOKEN",
                    module_source="auth",
                    severity="critical",
                    confidence="high",
                    verification_status="confirmed",
                    owasp_category="API2:2023",
                    reproduction_steps="Inspect JWT header decoded from configured test identity token.",
                    business_impact="Tokens lacking a strong cryptographic signature algorithm may allow identity forgery.",
                    recommended_remediation="Enforce explicit asymmetric (RS256/ES256) or vetted HS256 algorithms and reject alg='none' server-side.",
                    evidences=[
                        RawEvidence(
                            evidence_type="jwt_inspection",
                            test_identity_label=label,
                            expected_behavior="JWT header specifies a strong cryptographic signature algorithm (e.g., HS256, RS256, ES256).",
                            actual_behavior=f"Decoded JWT header alg='{alg}'.",
                            raw_notes=f"Header keys: {list(header.keys())}",
                        )
                    ],
                )
            )

        if "exp" not in payload:
            findings.append(
                RawFinding(
                    title="JWT Issued Without Expiration ('exp') Claim",
                    description=f"Supplied test token for '{label}' does not contain an 'exp' (expiration) claim.",
                    affected_endpoint="/auth (JWT Configuration)",
                    http_method="TOKEN",
                    module_source="auth",
                    severity="high",
                    confidence="high",
                    verification_status="confirmed",
                    owasp_category="API2:2023",
                    reproduction_steps="Decode the configured test JWT payload and inspect registered claims.",
                    business_impact="Non-expiring bearer tokens cannot naturally expire if leaked or compromised.",
                    recommended_remediation="Include short-lived 'exp' claims (e.g., 15–60 minutes) and validate expiration strictly.",
                    evidences=[
                        RawEvidence(
                            evidence_type="jwt_inspection",
                            test_identity_label=label,
                            expected_behavior="JWT payload contains an 'exp' timestamp claim.",
                            actual_behavior=f"JWT payload claims present: {sorted(payload.keys())}",
                        )
                    ],
                )
            )
        elif isinstance(payload.get("exp"), (int, float)) and isinstance(payload.get("iat"), (int, float)):
            lifetime_hours = (float(payload["exp"]) - float(payload["iat"])) / 3600.0
            if lifetime_hours > 24 * 7:
                findings.append(
                    RawFinding(
                        title="Excessively Long JWT Expiration Window",
                        description=f"JWT for '{label}' is valid for ~{round(lifetime_hours / 24, 1)} days.",
                        affected_endpoint="/auth (JWT Configuration)",
                        http_method="TOKEN",
                        module_source="auth",
                        severity="low",
                        confidence="high",
                        verification_status="confirmed",
                        owasp_category="API2:2023",
                        reproduction_steps="Compare 'iat' and 'exp' claims in the test JWT payload.",
                        business_impact="Long-lived access tokens widen the window of exposure if stolen.",
                        recommended_remediation="Shorten access token TTL and use revocable refresh tokens or session tracking.",
                        evidences=[
                            RawEvidence(
                                evidence_type="jwt_inspection",
                                test_identity_label=label,
                                expected_behavior="Access token lifetime <= 24 hours.",
                                actual_behavior=f"Token lifetime ~{round(lifetime_hours, 1)} hours.",
                            )
                        ],
                    )
                )

        sensitive_keys = [k for k in payload.keys() if SENSITIVE_JWT_CLAIM_RE.search(str(k))]
        if sensitive_keys:
            findings.append(
                RawFinding(
                    title="Sensitive Attributes Stored in Unencrypted JWT Payload",
                    description=f"Test JWT for '{label}' exposes sensitive claim key(s): {', '.join(sensitive_keys)}.",
                    affected_endpoint="/auth (JWT Configuration)",
                    http_method="TOKEN",
                    module_source="auth",
                    severity="high",
                    confidence="high",
                    verification_status="confirmed",
                    owasp_category="API2:2023",
                    reproduction_steps="Base64-decode the JWT payload segment (JWT payloads are signed, not encrypted).",
                    business_impact="Any client or intermediary holding the JWT can read sensitive fields in cleartext.",
                    recommended_remediation="Store only opaque subject identifiers and non-sensitive scopes in JWT claims.",
                    evidences=[
                        RawEvidence(
                            evidence_type="jwt_inspection",
                            test_identity_label=label,
                            expected_behavior="JWT claims contain only non-sensitive identity/scope metadata.",
                            actual_behavior=f"Sensitive claim keys found: {sensitive_keys}",
                        )
                    ],
                )
            )
    return findings


def _check_set_cookie_headers(resp, url: str, method: str, is_https: bool) -> List[RawFinding]:
    findings: List[RawFinding] = []
    cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []
    if not cookies and "set-cookie" in resp.headers:
        cookies = [resp.headers["set-cookie"]]

    for raw_cookie in cookies:
        lower = raw_cookie.lower()
        cookie_name = raw_cookie.split("=", 1)[0].strip()
        missing = []
        if "httponly" not in lower:
            missing.append("HttpOnly")
        if is_https and "secure" not in lower:
            missing.append("Secure")
        if "samesite" not in lower:
            missing.append("SameSite")
        if missing:
            findings.append(
                RawFinding(
                    title=f"Insecure Session/Response Cookie Flags ({cookie_name})",
                    description=f"Set-Cookie '{cookie_name}' is missing security attribute(s): {', '.join(missing)}.",
                    affected_endpoint=url,
                    http_method=method,
                    module_source="auth",
                    severity="medium" if "HttpOnly" in missing or "Secure" in missing else "low",
                    confidence="high",
                    verification_status="confirmed",
                    owasp_category="API2:2023",
                    reproduction_steps=f"Send {method} {url} and inspect Set-Cookie header attributes.",
                    business_impact="Cookies without HttpOnly/Secure/SameSite risk theft via XSS, cleartext transport, or CSRF.",
                    recommended_remediation="Set HttpOnly, Secure (over HTTPS), and SameSite=Lax or Strict on all session cookies.",
                    evidences=[
                        make_http_evidence(
                            method=method,
                            url=url,
                            req_headers={},
                            resp=resp,
                            expected="Set-Cookie includes HttpOnly, Secure, and SameSite attributes.",
                            actual=f"Missing attributes: {', '.join(missing)}",
                        )
                    ],
                )
            )
    return findings


async def run_auth_scanner(ctx: ScannerContext) -> List[RawFinding]:
    """Execute controlled authentication checks without brute force or credential stuffing."""
    findings: List[RawFinding] = []
    findings.extend(_inspect_jwt_configs(ctx))

    # Select safe GET endpoints for unauthenticated / invalid-token verification
    candidate_endpoints = [ep for ep in ctx.endpoints if ep.method.upper() == "GET"][: ctx.max_endpoints]
    # Also include configured test resource paths or admin paths not containing {param}
    concrete_paths: List[Tuple[str, Optional[int], bool, str]] = []
    seen_paths = set()

    for ep in candidate_endpoints:
        if "{" in ep.path:
            continue
        seen_paths.add(ep.path)
        concrete_paths.append((ep.path, ep.id, ep.auth_required, ep.sensitivity_level))

    for extra_path in list(ctx.test_config.get("test_resource_paths") or []) + list(
        ctx.test_config.get("admin_test_paths") or []
    ):
        if extra_path not in seen_paths:
            seen_paths.add(extra_path)
            concrete_paths.append((extra_path, None, True, "high"))

    protected_verified_url: Optional[str] = None
    is_https = ctx.target.base_url.lower().startswith("https://")

    for path, ep_id, auth_required, sensitivity in concrete_paths[:20]:
        if PUBLIC_ALLOW_PATH_RE.search(path):
            continue

        resp = await ctx.safe_request("GET", path)
        if resp is None:
            continue

        full_url = ctx.build_url(path)
        findings.extend(_check_set_cookie_headers(resp, full_url, "GET", is_https))

        if resp.status_code in {401, 403}:
            if protected_verified_url is None:
                protected_verified_url = path
            continue

        if resp.status_code == 200:
            if auth_required:
                sev = "critical" if sensitivity == "critical" else "high"
                findings.append(
                    RawFinding(
                        title="Missing Authentication Enforcement on Protected Endpoint",
                        description=(
                            f"GET {path} is marked as requiring authentication (or configured as protected), "
                            f"yet returned HTTP {resp.status_code} without credentials."
                        ),
                        affected_endpoint=path,
                        http_method="GET",
                        module_source="auth",
                        severity=sev,
                        confidence="high",
                        verification_status="confirmed",
                        owasp_category="API2:2023",
                        endpoint_id=ep_id,
                        sensitivity_level=sensitivity,
                        reproduction_steps=f"Send an unauthenticated GET request to {full_url}.",
                        business_impact="Unauthenticated callers can directly retrieve protected API resources.",
                        recommended_remediation="Enforce authentication dependency/middleware globally or explicitly on this route handler.",
                        evidences=[
                            make_http_evidence(
                                method="GET",
                                url=full_url,
                                req_headers={},
                                resp=resp,
                                identity_label="Unauthenticated",
                                expected="HTTP 401 Unauthorized or 403 Forbidden",
                                actual=f"HTTP {resp.status_code} OK returned response data",
                            )
                        ],
                    )
                )
            elif SENSITIVE_AUTH_PATH_RE.search(path):
                findings.append(
                    RawFinding(
                        title="Potential Unauthenticated Access to Sensitive Endpoint",
                        description=(
                            f"GET {path} matches sensitive route patterns and returned HTTP 200 without authentication. "
                            "Verify whether public access is intentional."
                        ),
                        affected_endpoint=path,
                        http_method="GET",
                        module_source="auth",
                        severity="medium",
                        confidence="medium",
                        verification_status="potential",
                        owasp_category="API2:2023",
                        endpoint_id=ep_id,
                        sensitivity_level=sensitivity,
                        reproduction_steps=f"Send an unauthenticated GET request to {full_url} and review intended access policy.",
                        business_impact="If this sensitive endpoint is meant to require authentication, internal or user data may be exposed.",
                        recommended_remediation="Require authentication on sensitive routes or explicitly mark intentionally public endpoints in OpenAPI.",
                        evidences=[
                            make_http_evidence(
                                method="GET",
                                url=full_url,
                                req_headers={},
                                resp=resp,
                                identity_label="Unauthenticated",
                                expected="HTTP 401/403 if route is non-public",
                                actual=f"HTTP {resp.status_code} OK",
                            )
                        ],
                    )
                )

    # Invalid & Expired token checks against an observed auth-enforcing endpoint
    if protected_verified_url:
        invalid_hdrs = {"Authorization": "Bearer apisentinel-invalid-token-verification"}
        inv_resp = await ctx.safe_request("GET", protected_verified_url, headers=invalid_hdrs)
        full_url = ctx.build_url(protected_verified_url)
        if inv_resp is not None:
            if inv_resp.status_code < 300:
                findings.append(
                    RawFinding(
                        title="API Accepts Invalid Authentication Token",
                        description=f"GET {protected_verified_url} accepted an explicitly invalid Bearer token and returned HTTP {inv_resp.status_code}.",
                        affected_endpoint=protected_verified_url,
                        http_method="GET",
                        module_source="auth",
                        severity="critical",
                        confidence="high",
                        verification_status="confirmed",
                        owasp_category="API2:2023",
                        reproduction_steps=f"Send GET {full_url} with an invalid Bearer token.",
                        business_impact="Authentication bypass allows attackers to access protected endpoints with forged tokens.",
                        recommended_remediation="Verify cryptographic token signatures and issuer claims strictly on every request.",
                        evidences=[
                            make_http_evidence(
                                method="GET",
                                url=full_url,
                                req_headers=invalid_hdrs,
                                resp=inv_resp,
                                identity_label="Invalid Test Token",
                                expected="HTTP 401 Unauthorized",
                                actual=f"HTTP {inv_resp.status_code}",
                            )
                        ],
                    )
                )
            elif inv_resp.status_code >= 500:
                findings.append(
                    RawFinding(
                        title="Server Error Triggered by Malformed Authentication Token",
                        description=f"GET {protected_verified_url} returned HTTP {inv_resp.status_code} instead of 401 when given an invalid Bearer token.",
                        affected_endpoint=protected_verified_url,
                        http_method="GET",
                        module_source="auth",
                        severity="medium",
                        confidence="high",
                        verification_status="confirmed",
                        owasp_category="API2:2023",
                        reproduction_steps=f"Send GET {full_url} with a malformed Bearer token.",
                        business_impact="Unhandled token-parsing exceptions can leak stack traces or cause availability faults.",
                        recommended_remediation="Catch JWT/token decode exceptions cleanly and return HTTP 401.",
                        evidences=[
                            make_http_evidence(
                                method="GET",
                                url=full_url,
                                req_headers=invalid_hdrs,
                                resp=inv_resp,
                                identity_label="Invalid Test Token",
                                expected="HTTP 401 Unauthorized",
                                actual=f"HTTP {inv_resp.status_code}",
                            )
                        ],
                    )
                )

        expired_token = str(ctx.test_config.get("expired_test_token") or "").strip()
        if expired_token:
            exp_hdrs = {"Authorization": f"Bearer {expired_token}"}
            exp_resp = await ctx.safe_request("GET", protected_verified_url, headers=exp_hdrs)
            if exp_resp is not None and exp_resp.status_code < 300:
                findings.append(
                    RawFinding(
                        title="API Accepts Expired Authentication Token",
                        description=f"GET {protected_verified_url} accepted the supplied expired test token (HTTP {exp_resp.status_code}).",
                        affected_endpoint=protected_verified_url,
                        http_method="GET",
                        module_source="auth",
                        severity="high",
                        confidence="high",
                        verification_status="confirmed",
                        owasp_category="API2:2023",
                        reproduction_steps=f"Send GET {full_url} using the supplied expired test token.",
                        business_impact="Expired tokens continue granting unauthorized access indefinitely.",
                        recommended_remediation="Enable and enforce token 'exp' validation in JWT verification options.",
                        evidences=[
                            make_http_evidence(
                                method="GET",
                                url=full_url,
                                req_headers=exp_hdrs,
                                resp=exp_resp,
                                identity_label="Expired Test Token",
                                expected="HTTP 401 Unauthorized",
                                actual=f"HTTP {exp_resp.status_code}",
                            )
                        ],
                    )
                )

    return findings
