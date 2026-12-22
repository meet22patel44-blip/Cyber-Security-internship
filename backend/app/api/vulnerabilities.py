"""Vulnerability management, triage, evidence inspection, and OWASP API Top 10 mapping endpoints."""

from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.scan import Scan, Vulnerability
from app.models.target import ApiTarget
from app.models.user import User
from app.scanners.base import OWASP_API_NAMES
from app.security.jwt_auth import get_current_user
from app.services.audit_service import record_audit_log
from app.services.scan_orchestrator import recompute_scan_metrics


router = APIRouter(tags=["Vulnerabilities & OWASP"])


class VulnerabilityStatusUpdate(BaseModel):
    verification_status: Literal[
        "confirmed", "potential", "false_positive", "remediated", "accepted_risk"
    ]


def _accessible_targets(db: Session, user: User) -> dict[int, str]:
    q = db.query(ApiTarget)
    role_name = user.role.name.lower() if user.role else ""
    if role_name != "admin":
        q = q.filter(ApiTarget.owner_id == user.id)
    return {t.id: t.name for t in q.all()}


def _serialize_vuln(v: Vulnerability, target_name: str = "") -> dict:
    return {
        "id": v.id,
        "finding_uid": v.finding_uid,
        "scan_id": v.scan_id,
        "target_id": v.target_id,
        "target_name": target_name,
        "endpoint_id": v.endpoint_id,
        "title": v.title,
        "description": v.description,
        "affected_endpoint": v.affected_endpoint,
        "http_method": v.http_method,
        "module_source": v.module_source,
        "severity": v.severity,
        "confidence": v.confidence,
        "verification_status": v.verification_status,
        "owasp_category": v.owasp_category,
        "owasp_name": v.owasp_name,
        "risk_score": v.risk_score,
        "risk_breakdown": v.risk_breakdown,
        "reproduction_steps": v.reproduction_steps,
        "business_impact": v.business_impact,
        "recommended_remediation": v.recommended_remediation,
        "ai_explanation": v.ai_explanation,
        "fingerprint": v.fingerprint,
        "created_at": v.created_at,
        "updated_at": v.updated_at,
        "evidences": [
            {
                "id": ev.id,
                "evidence_type": ev.evidence_type,
                "request_method": ev.request_method,
                "request_url": ev.request_url,
                "request_headers_redacted": ev.request_headers_redacted,
                "response_status": ev.response_status,
                "response_headers": ev.response_headers,
                "response_excerpt": ev.response_excerpt,
                "test_identity_label": ev.test_identity_label,
                "expected_behavior": ev.expected_behavior,
                "actual_behavior": ev.actual_behavior,
                "raw_notes": ev.raw_notes,
            }
            for ev in v.evidences
        ],
    }


@router.get("/vulnerabilities")
def list_vulnerabilities(
    target_id: Optional[int] = Query(default=None),
    scan_id: Optional[int] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    verification_status: Optional[str] = Query(default=None),
    owasp_category: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    target_map = _accessible_targets(db, current_user)
    if not target_map:
        return []

    q = db.query(Vulnerability).filter(Vulnerability.target_id.in_(list(target_map.keys())))
    if target_id is not None:
        if target_id not in target_map:
            raise HTTPException(status_code=403, detail="Target not accessible.")
        q = q.filter(Vulnerability.target_id == target_id)
    if scan_id is not None:
        q = q.filter(Vulnerability.scan_id == scan_id)
    if severity:
        q = q.filter(Vulnerability.severity == severity.lower())
    if verification_status:
        q = q.filter(Vulnerability.verification_status == verification_status.lower())
    if owasp_category:
        q = q.filter(Vulnerability.owasp_category == owasp_category)

    vulns = q.order_by(Vulnerability.risk_score.desc(), Vulnerability.created_at.desc()).all()
    if search:
        needle = search.lower().strip()
        vulns = [
            v
            for v in vulns
            if needle in v.title.lower()
            or needle in v.affected_endpoint.lower()
            or needle in v.finding_uid.lower()
            or needle in v.owasp_category.lower()
        ]

    return [_serialize_vuln(v, target_map.get(v.target_id, "")) for v in vulns]


@router.get("/vulnerabilities/{vuln_id}")
def get_vulnerability(
    vuln_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    target_map = _accessible_targets(db, current_user)
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if vuln is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found.")
    if vuln.target_id not in target_map:
        raise HTTPException(status_code=403, detail="Access denied.")
    return _serialize_vuln(vuln, target_map.get(vuln.target_id, ""))


@router.patch("/vulnerabilities/{vuln_id}")
def update_vulnerability_status(
    vuln_id: int,
    request: Request,
    payload: VulnerabilityStatusUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Triage finding verification status and dynamically recalculate parent scan security score."""
    target_map = _accessible_targets(db, current_user)
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if vuln is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found.")
    if vuln.target_id not in target_map:
        raise HTTPException(status_code=403, detail="Access denied.")

    old_status = vuln.verification_status
    vuln.verification_status = payload.verification_status
    db.commit()

    scan = db.query(Scan).filter(Scan.id == vuln.scan_id).first()
    if scan:
        recompute_scan_metrics(db, scan)

    db.refresh(vuln)
    record_audit_log(
        db,
        action="VULN_STATUS_UPDATED",
        user=current_user,
        resource_type="vulnerability",
        resource_id=vuln.finding_uid,
        details={"old_status": old_status, "new_status": vuln.verification_status},
        ip_address=request.client.host if request.client else "",
    )
    return _serialize_vuln(vuln, target_map.get(vuln.target_id, ""))


@router.get("/owasp/summary")
def get_owasp_mapping_summary(
    target_id: Optional[int] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return all OWASP API Security Top 10 (2023) categories with live finding counts."""
    target_map = _accessible_targets(db, current_user)
    target_ids = list(target_map.keys())
    if target_id is not None:
        if target_id not in target_map:
            raise HTTPException(status_code=403, detail="Target not accessible.")
        target_ids = [target_id]

    vulns = []
    if target_ids:
        vulns = (
            db.query(Vulnerability)
            .filter(
                Vulnerability.target_id.in_(target_ids),
                Vulnerability.verification_status.notin_(["false_positive", "remediated"]),
            )
            .all()
        )

    categories = []
    for cat_code, cat_name in OWASP_API_NAMES.items():
        matching = [v for v in vulns if v.owasp_category == cat_code]
        categories.append(
            {
                "category": cat_code,
                "name": cat_name,
                "total": len(matching),
                "critical": sum(1 for v in matching if v.severity == "critical"),
                "high": sum(1 for v in matching if v.severity == "high"),
                "medium": sum(1 for v in matching if v.severity == "medium"),
                "low": sum(1 for v in matching if v.severity == "low"),
                "informational": sum(1 for v in matching if v.severity == "informational"),
            }
        )
    return categories
