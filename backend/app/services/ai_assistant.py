"""Module 10: AI Security Assistant grounded strictly on real database findings."""

from typing import Any, Dict, List, Tuple

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.integrations.llm_client import call_configured_llm
from app.models.scan import Scan, Vulnerability
from app.models.user import AppSetting
from app.scanners.base import OWASP_API_NAMES
from app.security.crypto import decrypt_secret, redact_json_or_text


REMEDIATION_CODE_SNIPPETS: Dict[str, str] = {
    "API1:2023": (
        "# FastAPI / SQLAlchemy Object Ownership Check\n"
        "order = db.query(Order).filter(Order.id == order_id, Order.owner_id == current_user.id).first()\n"
        "if not order:\n"
        "    raise HTTPException(status_code=403, detail='Access forbidden')"
    ),
    "API2:2023": (
        "# Enforce Verified JWT & Expiration\n"
        "payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'], options={'require_exp': True, 'require_sub': True})"
    ),
    "API3:2023": (
        "# Explicit Response DTO omitting internal fields\n"
        "class UserPublicOut(BaseModel):\n"
        "    id: int\n"
        "    username: str\n"
        "    # Omit password_hash, secret, internal_notes"
    ),
    "API4:2023": (
        "# SlowAPI Rate Limiting Middleware\n"
        "@router.get('/api/v1/resource')\n"
        "@limiter.limit('60/minute')\n"
        "def get_resource(request: Request): ..."
    ),
    "API5:2023": (
        "# Explicit Role-Based Access Guard\n"
        "@router.get('/api/v1/admin/users')\n"
        "def list_users(admin: User = Depends(require_admin)): ..."
    ),
    "API8:2023": (
        "# Harden CORS & Security Headers\n"
        "app.add_middleware(CORSMiddleware, allow_origins=['https://app.yourdomain.com'], allow_credentials=True)\n"
        "response.headers['X-Content-Type-Options'] = 'nosniff'\n"
        "response.headers['Cache-Control'] = 'no-store'"
    ),
    "API9:2023": (
        "# Disable Swagger/OpenAPI docs in Production\n"
        "app = FastAPI(docs_url=None if ENV == 'production' else '/docs', openapi_url=None if ENV == 'production' else '/openapi.json')"
    ),
}


def _get_ai_runtime_config(db: Session) -> Dict[str, Any]:
    settings = get_settings()
    row = db.query(AppSetting).filter(AppSetting.key == "ai").first()
    if row:
        val = row.value_json or {}
        api_key = decrypt_secret(row.encrypted_secret) if row.encrypted_secret else settings.ai_api_key
        return {
            "enabled": bool(val.get("enabled", False)),
            "provider": str(val.get("provider") or settings.ai_provider),
            "api_url": str(val.get("api_url") or settings.ai_api_url),
            "model": str(val.get("model") or settings.ai_model),
            "api_key": api_key,
        }
    return {
        "enabled": settings.ai_provider != "none" and bool(settings.ai_api_key),
        "provider": settings.ai_provider,
        "api_url": settings.ai_api_url,
        "model": settings.ai_model,
        "api_key": settings.ai_api_key,
    }


def _build_deterministic_vuln_explanation(vuln: Vulnerability, audience: str = "developer") -> str:
    owasp_desc = OWASP_API_NAMES.get(vuln.owasp_category, vuln.owasp_category)
    snippet = REMEDIATION_CODE_SNIPPETS.get(vuln.owasp_category, "# Validate authorization, input schema, and headers explicitly.")
    status_note = (
        "Confirmed via deterministic verification."
        if vuln.verification_status == "confirmed"
        else f"Marked as '{vuln.verification_status}' — verify against intended API behavior before production remediation."
    )

    if audience == "executive":
        return (
            f"### Plain-Language Overview ({vuln.finding_uid})\n"
            f"**Finding:** {vuln.title} ({vuln.severity.upper()} | {vuln.verification_status.upper()})\n\n"
            f"**What it means:** {vuln.description}\n\n"
            f"**Business Impact:** {vuln.business_impact}\n\n"
            f"**Verification Note:** {status_note}\n\n"
            f"**Recommended Next Step:** {vuln.recommended_remediation}"
        )

    return (
        f"### Technical Security Analysis — {vuln.finding_uid}\n"
        f"- **Endpoint:** `{vuln.http_method} {vuln.affected_endpoint}`\n"
        f"- **OWASP Classification:** `{vuln.owasp_category}` — {owasp_desc}\n"
        f"- **Severity & Internal Risk Score:** {vuln.severity.upper()} ({vuln.risk_score}/10.0, confidence: {vuln.confidence})\n"
        f"- **Verification Status:** {status_note}\n\n"
        f"#### Root Cause\n{vuln.description}\n\n"
        f"#### Reproduction Context\n{vuln.reproduction_steps}\n\n"
        f"#### Developer Remediation Guidance\n{vuln.recommended_remediation}\n\n"
        f"```python\n{snippet}\n```"
    )


def _build_deterministic_scan_summary(scan: Scan, vulns: List[Vulnerability]) -> str:
    if not vulns:
        return (
            f"### Scan Summary ({scan.scan_uid})\n"
            f"Security Score: **{scan.overall_security_score}/100 (Grade {scan.risk_grade})**.\n"
            "No active vulnerabilities were detected across the assessed endpoints and selected modules."
        )

    top = sorted(vulns, key=lambda v: v.risk_score, reverse=True)[:5]
    lines = [
        f"### Executive & Technical Scan Summary ({scan.scan_uid})",
        f"- **Overall Security Score:** {scan.overall_security_score}/100 (Grade {scan.risk_grade}) — internal CVSS-inspired heuristic",
        f"- **Findings Breakdown:** Critical={scan.critical_count}, High={scan.high_count}, Medium={scan.medium_count}, Low={scan.low_count}, Info={scan.info_count}",
        "",
        "#### Top Priority Findings to Remediate",
    ]
    for v in top:
        lines.append(
            f"1. **[{v.severity.upper()} | {v.verification_status}] {v.title}** (`{v.http_method} {v.affected_endpoint}`, {v.owasp_category}) — {v.recommended_remediation}"
        )
    return "\n".join(lines)


async def explain_vulnerability(
    db: Session,
    vuln: Vulnerability,
    *,
    audience: str = "developer",
    question: str = "",
) -> Tuple[str, str]:
    """Generate a grounded explanation & remediation for a real finding (LLM if configured, offline fallback otherwise)."""
    cfg = _get_ai_runtime_config(db)
    if cfg["enabled"] and cfg["api_key"] and cfg["provider"] != "none":
        safe_context = {
            "finding_uid": vuln.finding_uid,
            "title": vuln.title,
            "severity": vuln.severity,
            "confidence": vuln.confidence,
            "verification_status": vuln.verification_status,
            "owasp_category": vuln.owasp_category,
            "owasp_name": vuln.owasp_name,
            "endpoint": vuln.affected_endpoint,
            "http_method": vuln.http_method,
            "description": redact_json_or_text(vuln.description, 800),
            "reproduction_steps": redact_json_or_text(vuln.reproduction_steps, 600),
            "recommended_remediation": vuln.recommended_remediation,
        }
        prompt = (
            f"Audience: {audience}\n"
            f"User Question: {question or 'Explain this finding in plain & technical terms and provide secure coding remediation.'}\n\n"
            f"Verified Scanner Finding JSON:\n{redact_json_or_text(safe_context, 3000)}"
        )
        ok, llm_text = await call_configured_llm(
            provider=cfg["provider"],
            api_url=cfg["api_url"],
            model=cfg["model"],
            api_key=cfg["api_key"],
            user_prompt=prompt,
        )
        if ok and llm_text:
            vuln.ai_explanation = llm_text
            db.commit()
            return llm_text, f"llm:{cfg['provider']}"

    text = _build_deterministic_vuln_explanation(vuln, audience=audience)
    if question.strip():
        text += f"\n\n#### Response to Your Question\nBased strictly on recorded scanner evidence for `{vuln.finding_uid}`, prioritize addressing the `{vuln.owasp_category}` control gap documented above."
    vuln.ai_explanation = text
    db.commit()
    return text, "offline_rule_engine"


async def summarize_scan_with_ai(
    db: Session,
    scan: Scan,
    vulns: List[Vulnerability],
    *,
    question: str = "",
) -> Tuple[str, str]:
    """Summarize actual scan findings without inventing or escalating unverified findings."""
    cfg = _get_ai_runtime_config(db)
    if cfg["enabled"] and cfg["api_key"] and cfg["provider"] != "none":
        compact_findings = [
            {
                "uid": v.finding_uid,
                "title": v.title,
                "severity": v.severity,
                "verification_status": v.verification_status,
                "owasp": v.owasp_category,
                "endpoint": f"{v.http_method} {v.affected_endpoint}",
                "risk_score": v.risk_score,
            }
            for v in vulns[:25]
        ]
        prompt = (
            f"Scan UID: {scan.scan_uid}, Security Score: {scan.overall_security_score}/100 (Grade {scan.risk_grade}).\n"
            f"Question: {question or 'Summarize scan findings, explain OWASP classifications, and prioritize remediation steps.'}\n"
            f"Findings:\n{redact_json_or_text(compact_findings, 4500)}"
        )
        ok, llm_text = await call_configured_llm(
            provider=cfg["provider"],
            api_url=cfg["api_url"],
            model=cfg["model"],
            api_key=cfg["api_key"],
            user_prompt=prompt,
        )
        if ok and llm_text:
            scan.ai_summary = llm_text
            db.commit()
            return llm_text, f"llm:{cfg['provider']}"

    text = _build_deterministic_scan_summary(scan, vulns)
    if question.strip():
        text += f"\n\n#### Note on Query\n\"{question.strip()}\" — Analyzed offline from {len(vulns)} recorded finding(s) in `{scan.scan_uid}`."
    scan.ai_summary = text
    db.commit()
    return text, "offline_rule_engine"
