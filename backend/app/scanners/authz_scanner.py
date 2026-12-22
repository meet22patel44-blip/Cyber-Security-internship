"""Module 5: Controlled Authorization & Access Control Scanner (BOLA / BFLA / RBAC)."""

import re
from typing import List

from app.scanners.base import RawFinding, ScannerContext, make_http_evidence


ADMIN_PATH_RE = re.compile(r"/(admin|superuser|internal|system|users|roles|audit|config)", re.I)


async def run_authz_scanner(ctx: ScannerContext) -> List[RawFinding]:
    """Safely evaluate BOLA and BFLA using explicitly configured test identities and test paths."""
    findings: List[RawFinding] = []

    prim_hdrs = ctx.identity_headers("primary_identity")
    sec_hdrs = ctx.identity_headers("secondary_identity")
    prim_info = ctx.test_config.get("primary_identity") or {}
    sec_info = ctx.test_config.get("secondary_identity") or {}
    prim_label = str(prim_info.get("label") or "Primary Identity")
    sec_label = str(sec_info.get("label") or "Secondary Identity")

    # 1. Broken Object Level Authorization (BOLA / IDOR) on explicit test resource paths
    test_resource_paths: List[str] = list(ctx.test_config.get("test_resource_paths") or [])
    if prim_hdrs and sec_hdrs and test_resource_paths:
        for path in test_resource_paths[:15]:
            full_url = ctx.build_url(path)
            owner_resp = await ctx.safe_request("GET", path, headers=prim_hdrs)
            if owner_resp is None or owner_resp.status_code != 200:
                continue

            other_resp = await ctx.safe_request("GET", path, headers=sec_hdrs)
            if other_resp is None:
                continue

            if other_resp.status_code == 200 and len(other_resp.text.strip()) > 0:
                findings.append(
                    RawFinding(
                        title="Broken Object Level Authorization (BOLA / Cross-User Resource Access)",
                        description=(
                            f"GET {path} owned by '{prim_label}' was successfully accessed by '{sec_label}' "
                            "with HTTP 200 OK instead of being denied."
                        ),
                        affected_endpoint=path,
                        http_method="GET",
                        module_source="authz",
                        severity="critical",
                        confidence="high",
                        verification_status="confirmed",
                        owasp_category="API1:2023",
                        sensitivity_level="critical",
                        reproduction_steps=(
                            f"1. Authenticate as '{prim_label}' and verify GET {full_url} returns HTTP 200.\n"
                            f"2. Replay GET {full_url} with '{sec_label}' credentials.\n"
                            "3. Observe HTTP 200 returning the first identity's test resource."
                        ),
                        business_impact="Authenticated users can read or enumerate other users' private records by changing resource IDs.",
                        recommended_remediation=(
                            "Enforce object-level ownership checks comparing record.owner_id == current_user.id "
                            "(or explicit role permissions) before returning data."
                        ),
                        evidences=[
                            make_http_evidence(
                                method="GET",
                                url=full_url,
                                req_headers=prim_hdrs,
                                resp=owner_resp,
                                identity_label=prim_label,
                                expected="HTTP 200 OK (Authorized owner baseline)",
                                actual=f"HTTP {owner_resp.status_code}",
                                evidence_type="authz_comparison",
                            ),
                            make_http_evidence(
                                method="GET",
                                url=full_url,
                                req_headers=sec_hdrs,
                                resp=other_resp,
                                identity_label=sec_label,
                                expected="HTTP 403 Forbidden or 404 Not Found",
                                actual=f"HTTP {other_resp.status_code} OK (Cross-user access succeeded)",
                                evidence_type="authz_comparison",
                            ),
                        ],
                    )
                )

    # 2. Broken Function Level Authorization (BFLA / RBAC) using a non-admin test identity
    low_priv_hdrs = {}
    low_priv_label = ""
    low_priv_role = ""
    for key, hdrs, info in [
        ("secondary_identity", sec_hdrs, sec_info),
        ("primary_identity", prim_hdrs, prim_info),
    ]:
        role = str(info.get("role") or "user").lower()
        if hdrs and role not in {"admin", "superadmin", "root"}:
            low_priv_hdrs = hdrs
            low_priv_label = str(info.get("label") or key)
            low_priv_role = role
            break

    if low_priv_hdrs:
        explicit_admin_paths = set(ctx.test_config.get("admin_test_paths") or [])
        candidate_admin_paths: List[tuple[str, bool]] = [(p, True) for p in explicit_admin_paths]

        for ep in ctx.endpoints:
            if (
                ep.method.upper() == "GET"
                and "{" not in ep.path
                and ADMIN_PATH_RE.search(ep.path)
                and ep.path not in explicit_admin_paths
            ):
                candidate_admin_paths.append((ep.path, False))

        for path, is_explicit in candidate_admin_paths[:15]:
            full_url = ctx.build_url(path)
            resp = await ctx.safe_request("GET", path, headers=low_priv_hdrs)
            if resp is not None and resp.status_code == 200:
                findings.append(
                    RawFinding(
                        title=(
                            "Broken Function Level Authorization (BFLA / Privilege Escalation)"
                            if is_explicit
                            else "Potential Broken Function Level Authorization on Admin Path"
                        ),
                        description=(
                            f"Low-privilege identity '{low_priv_label}' (role='{low_priv_role}') accessed "
                            f"privileged endpoint GET {path} with HTTP 200 OK."
                        ),
                        affected_endpoint=path,
                        http_method="GET",
                        module_source="authz",
                        severity="critical" if is_explicit else "high",
                        confidence="high" if is_explicit else "medium",
                        verification_status="confirmed" if is_explicit else "potential",
                        owasp_category="API5:2023",
                        sensitivity_level="critical",
                        reproduction_steps=(
                            f"Send GET {full_url} authenticated as non-admin identity '{low_priv_label}'."
                        ),
                        business_impact="Standard users can invoke administrative operations or inspect privileged system data.",
                        recommended_remediation="Apply strict role-based authorization dependencies (e.g., require_admin) to all privileged routes.",
                        evidences=[
                            make_http_evidence(
                                method="GET",
                                url=full_url,
                                req_headers=low_priv_hdrs,
                                resp=resp,
                                identity_label=f"{low_priv_label} ({low_priv_role})",
                                expected="HTTP 403 Forbidden",
                                actual=f"HTTP {resp.status_code} OK",
                                evidence_type="authz_comparison",
                            )
                        ],
                    )
                )

    return findings
