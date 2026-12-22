"""Security Audit Report generation, listing, and download endpoints."""

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.models.report import Report
from app.models.scan import Scan, ScanModule, Vulnerability
from app.models.target import ApiTarget
from app.models.user import User
from app.reports.report_generators import (
    generate_csv_report,
    generate_json_report,
    generate_pdf_report,
)
from app.security.jwt_auth import get_current_user
from app.services.audit_service import record_audit_log


router = APIRouter(prefix="/reports", tags=["Audit Reports"])


class GenerateReportRequest(BaseModel):
    scan_id: int
    format: Literal["pdf", "json", "csv"] = "pdf"


def _accessible_targets(db: Session, user: User) -> dict[int, ApiTarget]:
    q = db.query(ApiTarget)
    role_name = user.role.name.lower() if user.role else ""
    if role_name != "admin":
        q = q.filter(ApiTarget.owner_id == user.id)
    return {t.id: t for t in q.all()}


@router.get("")
def list_reports(
    target_id: Optional[int] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    target_map = _accessible_targets(db, current_user)
    if not target_map:
        return []
    q = db.query(Report).filter(Report.target_id.in_(list(target_map.keys())))
    if target_id is not None:
        if target_id not in target_map:
            raise HTTPException(status_code=403, detail="Target not accessible.")
        q = q.filter(Report.target_id == target_id)
    reports = q.order_by(Report.created_at.desc()).all()
    scan_ids = {r.scan_id for r in reports}
    scan_map = {
        s.id: s.scan_uid
        for s in db.query(Scan).filter(Scan.id.in_(list(scan_ids))).all()
    } if scan_ids else {}

    return [
        {
            "id": r.id,
            "report_uid": r.report_uid,
            "scan_id": r.scan_id,
            "scan_uid": scan_map.get(r.scan_id, ""),
            "target_id": r.target_id,
            "target_name": target_map[r.target_id].name if r.target_id in target_map else "",
            "format": r.format,
            "file_size_bytes": r.file_size_bytes,
            "download_count": r.download_count,
            "created_at": r.created_at,
        }
        for r in reports
    ]


@router.post("/generate", status_code=status.HTTP_201_CREATED)
def generate_report(
    request: Request,
    payload: GenerateReportRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Generate a PDF, JSON, or CSV audit report for a scan."""
    scan = db.query(Scan).filter(Scan.id == payload.scan_id).first()
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")

    target_map = _accessible_targets(db, current_user)
    target = target_map.get(scan.target_id)
    if target is None:
        raise HTTPException(status_code=403, detail="Access denied.")

    modules = db.query(ScanModule).filter(ScanModule.scan_id == scan.id).all()
    vulns = (
        db.query(Vulnerability)
        .filter(Vulnerability.scan_id == scan.id)
        .order_by(Vulnerability.risk_score.desc())
        .all()
    )

    report_uid = f"RPT-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    reports_dir = get_settings().resolved_reports_dir
    out_path = reports_dir / f"{report_uid}.{payload.format}"

    if payload.format == "pdf":
        generate_pdf_report(
            out_path, report_uid=report_uid, target=target, scan=scan, modules=modules, vulns=vulns
        )
    elif payload.format == "json":
        generate_json_report(
            out_path, report_uid=report_uid, target=target, scan=scan, modules=modules, vulns=vulns
        )
    else:
        generate_csv_report(out_path, report_uid=report_uid, target=target, scan=scan, vulns=vulns)

    size_bytes = out_path.stat().st_size if out_path.exists() else 0
    record = Report(
        report_uid=report_uid,
        scan_id=scan.id,
        target_id=target.id,
        generated_by=current_user.id,
        format=payload.format,
        file_path=str(out_path),
        file_size_bytes=size_bytes,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    record_audit_log(
        db,
        action="REPORT_GENERATED",
        user=current_user,
        resource_type="report",
        resource_id=record.report_uid,
        details={"scan_uid": scan.scan_uid, "format": payload.format, "size_bytes": size_bytes},
        ip_address=request.client.host if request.client else "",
    )

    return {
        "id": record.id,
        "report_uid": record.report_uid,
        "scan_id": record.scan_id,
        "scan_uid": scan.scan_uid,
        "target_id": record.target_id,
        "target_name": target.name,
        "format": record.format,
        "file_size_bytes": record.file_size_bytes,
        "download_count": record.download_count,
        "created_at": record.created_at,
    }


@router.get("/{report_id}/download")
def download_report(
    report_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    report = db.query(Report).filter(Report.id == report_id).first()
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found.")

    target_map = _accessible_targets(db, current_user)
    if report.target_id not in target_map:
        raise HTTPException(status_code=403, detail="Access denied.")

    file_path = Path(report.file_path)
    if not file_path.exists():
        raise HTTPException(status_code=404, detail="Report file missing from storage.")

    report.download_count += 1
    db.commit()

    record_audit_log(
        db,
        action="REPORT_DOWNLOADED",
        user=current_user,
        resource_type="report",
        resource_id=report.report_uid,
        details={"format": report.format, "download_count": report.download_count},
        ip_address=request.client.host if request.client else "",
    )

    media_types = {
        "pdf": "application/pdf",
        "json": "application/json",
        "csv": "text/csv",
    }
    return FileResponse(
        path=str(file_path),
        media_type=media_types.get(report.format, "application/octet-stream"),
        filename=f"{report.report_uid}.{report.format}",
    )
