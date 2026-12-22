"""API Target Management endpoints."""

from typing import List

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.models.scan import Scan
from app.models.target import ApiTarget
from app.models.user import User
from app.schemas.target import (
    ApiTargetCreate,
    ApiTargetOut,
    ApiTargetUpdate,
    TargetVerifyResponse,
)
from app.security.jwt_auth import get_current_user
from app.services.audit_service import record_audit_log
from app.services.target_service import (
    create_target,
    target_to_out,
    update_target,
    validate_openapi_text,
    verify_target_ownership,
)


router = APIRouter(prefix="/targets", tags=["API Targets"])


def _get_accessible_target(db: Session, target_id: int, user: User) -> ApiTarget:
    target = db.query(ApiTarget).filter(ApiTarget.id == target_id).first()
    if target is None:
        raise HTTPException(status_code=404, detail="API target not found.")
    role_name = user.role.name.lower() if user.role else ""
    if role_name != "admin" and target.owner_id != user.id:
        raise HTTPException(status_code=403, detail="Not authorized to access this API target.")
    return target


@router.get("", response_model=List[ApiTargetOut])
def list_targets(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List registered API targets visible to the authenticated user."""
    query = db.query(ApiTarget)
    role_name = current_user.role.name.lower() if current_user.role else ""
    if role_name != "admin":
        query = query.filter(ApiTarget.owner_id == current_user.id)
    targets = query.order_by(ApiTarget.created_at.desc()).all()
    return [target_to_out(db, t) for t in targets]


@router.post("", response_model=ApiTargetOut, status_code=status.HTTP_201_CREATED)
def register_target(
    request: Request,
    payload: ApiTargetCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Register a new authorized API target."""
    target = create_target(db, current_user, payload)
    record_audit_log(
        db,
        action="TARGET_CREATED",
        user=current_user,
        resource_type="api_target",
        resource_id=str(target.id),
        details={"name": target.name, "base_url": target.base_url, "environment": target.environment},
        ip_address=request.client.host if request.client else "",
    )
    return target_to_out(db, target)


@router.get("/{target_id}", response_model=ApiTargetOut)
def get_target(
    target_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    target = _get_accessible_target(db, target_id, current_user)
    return target_to_out(db, target)


@router.patch("/{target_id}", response_model=ApiTargetOut)
def edit_target(
    target_id: int,
    request: Request,
    payload: ApiTargetUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    target = _get_accessible_target(db, target_id, current_user)
    updated = update_target(db, target, payload)
    record_audit_log(
        db,
        action="TARGET_UPDATED",
        user=current_user,
        resource_type="api_target",
        resource_id=str(updated.id),
        details={"name": updated.name, "is_enabled": updated.is_enabled},
        ip_address=request.client.host if request.client else "",
    )
    return target_to_out(db, updated)


@router.post("/{target_id}/toggle", response_model=ApiTargetOut)
def toggle_target(
    target_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    target = _get_accessible_target(db, target_id, current_user)
    target.is_enabled = not target.is_enabled
    db.commit()
    db.refresh(target)
    record_audit_log(
        db,
        action="TARGET_TOGGLED",
        user=current_user,
        resource_type="api_target",
        resource_id=str(target.id),
        details={"is_enabled": target.is_enabled},
        ip_address=request.client.host if request.client else "",
    )
    return target_to_out(db, target)


@router.post("/{target_id}/verify", response_model=TargetVerifyResponse)
async def verify_target(
    target_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Verify domain ownership / explicit local-lab allowlist authorization."""
    target = _get_accessible_target(db, target_id, current_user)
    res = await verify_target_ownership(db, target)
    record_audit_log(
        db,
        action="TARGET_VERIFIED" if res.is_verified else "TARGET_VERIFY_FAILED",
        user=current_user,
        resource_type="api_target",
        resource_id=str(target.id),
        details={"method": res.method, "is_verified": res.is_verified},
        ip_address=request.client.host if request.client else "",
        status="success" if res.is_verified else "denied",
    )
    return res


@router.post("/{target_id}/openapi-upload", response_model=ApiTargetOut)
async def upload_openapi_spec(
    target_id: int,
    request: Request,
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Upload an OpenAPI JSON or YAML specification file (max 5 MB)."""
    target = _get_accessible_target(db, target_id, current_user)
    filename = (file.filename or "").lower()
    if not filename.endswith((".json", ".yaml", ".yml")):
        raise HTTPException(status_code=400, detail="Only .json, .yaml, or .yml OpenAPI files are accepted.")

    settings = get_settings()
    raw_bytes = await file.read(settings.max_openapi_upload_bytes + 1)
    if len(raw_bytes) > settings.max_openapi_upload_bytes:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds the 5 MB limit.")

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail="Uploaded OpenAPI file must be UTF-8 text.") from exc

    target.openapi_spec_raw = validate_openapi_text(raw_text)
    db.commit()
    db.refresh(target)

    record_audit_log(
        db,
        action="OPENAPI_SPEC_UPLOADED",
        user=current_user,
        resource_type="api_target",
        resource_id=str(target.id),
        details={"filename": file.filename},
        ip_address=request.client.host if request.client else "",
    )
    return target_to_out(db, target)


@router.get("/{target_id}/scans")
def get_target_scans(
    target_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return scan history for a specific target."""
    target = _get_accessible_target(db, target_id, current_user)
    scans = (
        db.query(Scan)
        .filter(Scan.target_id == target.id)
        .order_by(Scan.created_at.desc())
        .all()
    )
    return [
        {
            "id": s.id,
            "scan_uid": s.scan_uid,
            "status": s.status,
            "scan_type": s.scan_type,
            "overall_security_score": s.overall_security_score,
            "risk_grade": s.risk_grade,
            "total_findings": s.total_findings,
            "critical_count": s.critical_count,
            "high_count": s.high_count,
            "medium_count": s.medium_count,
            "low_count": s.low_count,
            "duration_seconds": s.duration_seconds,
            "created_at": s.created_at,
            "completed_at": s.completed_at,
        }
        for s in scans
    ]


@router.delete("/{target_id}")
def delete_target(
    target_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    target = _get_accessible_target(db, target_id, current_user)
    name = target.name
    db.delete(target)
    db.commit()
    record_audit_log(
        db,
        action="TARGET_DELETED",
        user=current_user,
        resource_type="api_target",
        resource_id=str(target_id),
        details={"name": name},
        ip_address=request.client.host if request.client else "",
    )
    return {"message": f"Target '{name}' deleted."}
