"""Security Scan execution, status tracking, and historical comparison endpoints."""

import uuid
from datetime import datetime, timezone
from typing import List, Literal, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session, sessionmaker

from app.core.database import get_db
from app.core.rate_limit import limiter
from app.models.scan import Scan, ScanModule, Vulnerability
from app.models.target import ApiTarget
from app.models.user import User
from app.security.jwt_auth import get_current_user
from app.services.audit_service import record_audit_log
from app.services.scan_orchestrator import execute_scan_job


router = APIRouter(prefix="/scans", tags=["Security Scans"])

ALLOWED_MODULES = {"discovery", "auth", "authz", "headers", "misconfig", "zap"}


class StartScanRequest(BaseModel):
    target_id: int
    scan_type: Literal["full", "passive", "targeted"] = "full"
    modules_selected: List[str] = Field(
        default_factory=lambda: ["discovery", "auth", "authz", "headers", "misconfig"]
    )
    zap_mode: Literal["disabled", "passive_only", "active_isolated"] = "disabled"
    timeout_seconds: float = Field(default=10.0, ge=2.0, le=30.0)
    max_endpoints: int = Field(default=50, ge=1, le=200)


def _accessible_target_ids(db: Session, user: User) -> dict[int, str]:
    q = db.query(ApiTarget)
    role_name = user.role.name.lower() if user.role else ""
    if role_name != "admin":
        q = q.filter(ApiTarget.owner_id == user.id)
    return {t.id: t.name for t in q.all()}


def _serialize_scan(scan: Scan, target_name: str = "") -> dict:
    return {
        "id": scan.id,
        "scan_uid": scan.scan_uid,
        "target_id": scan.target_id,
        "target_name": target_name,
        "status": scan.status,
        "scan_type": scan.scan_type,
        "modules_selected": scan.modules_selected,
        "zap_mode": scan.zap_mode,
        "started_at": scan.started_at,
        "completed_at": scan.completed_at,
        "duration_seconds": scan.duration_seconds,
        "overall_security_score": scan.overall_security_score,
        "risk_grade": scan.risk_grade,
        "total_findings": scan.total_findings,
        "critical_count": scan.critical_count,
        "high_count": scan.high_count,
        "medium_count": scan.medium_count,
        "low_count": scan.low_count,
        "info_count": scan.info_count,
        "endpoints_scanned": scan.endpoints_scanned,
        "error_message": scan.error_message,
        "ai_summary": scan.ai_summary,
        "created_at": scan.created_at,
        "modules": [
            {
                "id": m.id,
                "module_name": m.module_name,
                "status": m.status,
                "findings_count": m.findings_count,
                "summary_text": m.summary_text,
                "error_message": m.error_message,
                "started_at": m.started_at,
                "completed_at": m.completed_at,
            }
            for m in scan.modules
        ],
    }


@router.get("")
def list_scans(
    target_id: Optional[int] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    target_map = _accessible_target_ids(db, current_user)
    if not target_map:
        return []
    q = db.query(Scan).filter(Scan.target_id.in_(list(target_map.keys())))
    if target_id is not None:
        if target_id not in target_map:
            raise HTTPException(status_code=403, detail="Target not accessible.")
        q = q.filter(Scan.target_id == target_id)
    scans = q.order_by(Scan.created_at.desc()).limit(100).all()
    return [_serialize_scan(s, target_map.get(s.target_id, "")) for s in scans]


@router.post("", status_code=status.HTTP_201_CREATED)
@limiter.limit("20/minute")
def start_scan(
    request: Request,
    payload: StartScanRequest,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Validate authorization scope & launch an asynchronous API security scan."""
    target = db.query(ApiTarget).filter(ApiTarget.id == payload.target_id).first()
    if target is None:
        raise HTTPException(status_code=404, detail="API target not found.")
    role_name = current_user.role.name.lower() if current_user.role else ""
    if role_name != "admin" and target.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="Not authorized to scan this target.")
    if not target.is_enabled:
        raise HTTPException(status_code=400, detail="Target is currently disabled. Enable it before scanning.")
    if not target.ownership_attested or not target.is_verified:
        raise HTTPException(
            status_code=400,
            detail="Target must pass ownership verification before launching security scans.",
        )

    selected_modules = [m for m in payload.modules_selected if m in ALLOWED_MODULES]
    if not selected_modules:
        raise HTTPException(status_code=400, detail="Select at least one valid assessment module.")

    zap_mode = payload.zap_mode
    if target.environment.lower() == "production" and zap_mode == "active_isolated":
        zap_mode = "passive_only"

    scan_uid = f"SCAN-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    scan = Scan(
        scan_uid=scan_uid,
        target_id=target.id,
        triggered_by=current_user.id,
        status="queued",
        scan_type=payload.scan_type,
        modules_selected=selected_modules,
        zap_mode=zap_mode,
    )
    db.add(scan)
    db.flush()

    for mod_name in selected_modules:
        db.add(ScanModule(scan_id=scan.id, module_name=mod_name, status="pending"))

    db.commit()
    db.refresh(scan)

    record_audit_log(
        db,
        action="SCAN_STARTED",
        user=current_user,
        resource_type="scan",
        resource_id=scan.scan_uid,
        details={"target_id": target.id, "modules": selected_modules, "zap_mode": zap_mode},
        ip_address=request.client.host if request.client else "",
    )

    session_factory = sessionmaker(
        bind=db.get_bind(),
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    background_tasks.add_task(
        execute_scan_job,
        scan.id,
        session_factory,
        timeout_seconds=payload.timeout_seconds,
        max_endpoints=payload.max_endpoints,
    )

    return _serialize_scan(scan, target.name)


@router.get("/compare")
def compare_scans(
    baseline_scan_id: int = Query(...),
    current_scan_id: int = Query(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Compare vulnerabilities and security scores between two scans."""
    target_map = _accessible_target_ids(db, current_user)
    base_scan = db.query(Scan).filter(Scan.id == baseline_scan_id).first()
    curr_scan = db.query(Scan).filter(Scan.id == current_scan_id).first()
    if base_scan is None or curr_scan is None:
        raise HTTPException(status_code=404, detail="One or both scans not found.")
    if base_scan.target_id not in target_map or curr_scan.target_id not in target_map:
        raise HTTPException(status_code=403, detail="Access denied.")

    base_vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == base_scan.id).all()
    curr_vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == curr_scan.id).all()

    base_fps = {v.fingerprint: v for v in base_vulns}
    curr_fps = {v.fingerprint: v for v in curr_vulns}

    new_findings = [
        {"finding_uid": v.finding_uid, "title": v.title, "severity": v.severity, "endpoint": v.affected_endpoint}
        for fp, v in curr_fps.items()
        if fp not in base_fps
    ]
    resolved_findings = [
        {"finding_uid": v.finding_uid, "title": v.title, "severity": v.severity, "endpoint": v.affected_endpoint}
        for fp, v in base_fps.items()
        if fp not in curr_fps
    ]
    persisting_findings = [
        {"finding_uid": v.finding_uid, "title": v.title, "severity": v.severity, "endpoint": v.affected_endpoint}
        for fp, v in curr_fps.items()
        if fp in base_fps
    ]

    return {
        "baseline": _serialize_scan(base_scan, target_map.get(base_scan.target_id, "")),
        "current": _serialize_scan(curr_scan, target_map.get(curr_scan.target_id, "")),
        "score_delta": round(curr_scan.overall_security_score - base_scan.overall_security_score, 1),
        "findings_delta": curr_scan.total_findings - base_scan.total_findings,
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "persisting_findings": persisting_findings,
    }


@router.get("/{scan_id}")
def get_scan(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    target_map = _accessible_target_ids(db, current_user)
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if scan.target_id not in target_map:
        raise HTTPException(status_code=403, detail="Access denied.")
    return _serialize_scan(scan, target_map.get(scan.target_id, ""))
