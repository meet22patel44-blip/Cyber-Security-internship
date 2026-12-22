"""AI Security Assistant endpoints."""

from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.scan import Scan, Vulnerability
from app.models.target import ApiTarget
from app.models.user import User
from app.security.jwt_auth import get_current_user
from app.services.ai_assistant import explain_vulnerability, summarize_scan_with_ai
from app.services.audit_service import record_audit_log


router = APIRouter(prefix="/ai", tags=["AI Security Assistant"])


class ExplainVulnerabilityRequest(BaseModel):
    vulnerability_id: int
    audience: Literal["developer", "executive"] = "developer"
    question: str = Field(default="", max_length=1000)


class SummarizeScanRequest(BaseModel):
    scan_id: int
    question: str = Field(default="", max_length=1000)


def _check_target_perm(db: Session, target_id: int, user: User) -> None:
    target = db.query(ApiTarget).filter(ApiTarget.id == target_id).first()
    if target is None:
        raise HTTPException(status_code=404, detail="Associated target not found.")
    role_name = user.role.name.lower() if user.role else ""
    if role_name != "admin" and target.owner_id != user.id:
        raise HTTPException(status_code=403, detail="Access denied.")


@router.post("/explain-vulnerability")
async def ai_explain_vulnerability(
    request: Request,
    payload: ExplainVulnerabilityRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == payload.vulnerability_id).first()
    if vuln is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found.")
    _check_target_perm(db, vuln.target_id, current_user)

    explanation, mode = await explain_vulnerability(
        db, vuln, audience=payload.audience, question=payload.question
    )
    record_audit_log(
        db,
        action="AI_EXPLAIN_VULNERABILITY",
        user=current_user,
        resource_type="vulnerability",
        resource_id=vuln.finding_uid,
        details={"mode": mode, "audience": payload.audience},
        ip_address=request.client.host if request.client else "",
    )
    return {
        "vulnerability_id": vuln.id,
        "finding_uid": vuln.finding_uid,
        "mode": mode,
        "explanation": explanation,
    }


@router.post("/summarize-scan")
async def ai_summarize_scan(
    request: Request,
    payload: SummarizeScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = db.query(Scan).filter(Scan.id == payload.scan_id).first()
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    _check_target_perm(db, scan.target_id, current_user)

    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()
    summary, mode = await summarize_scan_with_ai(db, scan, vulns, question=payload.question)
    record_audit_log(
        db,
        action="AI_SUMMARIZE_SCAN",
        user=current_user,
        resource_type="scan",
        resource_id=scan.scan_uid,
        details={"mode": mode},
        ip_address=request.client.host if request.client else "",
    )
    return {
        "scan_id": scan.id,
        "scan_uid": scan.scan_uid,
        "mode": mode,
        "summary": summary,
    }
