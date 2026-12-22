"""Dashboard analytics and live database telemetry endpoints."""

from collections import defaultdict
from datetime import datetime
from typing import Dict, List

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.scan import Scan, Vulnerability
from app.models.target import ApiTarget
from app.models.user import User
from app.security.jwt_auth import get_current_user


router = APIRouter(prefix="/analytics", tags=["Dashboard Analytics"])


@router.get("/dashboard")
def get_dashboard_overview(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Aggregate real-time database metrics and chart series for the SOC dashboard."""
    role_name = current_user.role.name.lower() if current_user.role else ""
    is_admin = role_name == "admin"

    target_query = db.query(ApiTarget)
    if not is_admin:
        target_query = target_query.filter(ApiTarget.owner_id == current_user.id)
    targets: List[ApiTarget] = target_query.order_by(ApiTarget.created_at.asc()).all()
    target_ids = [t.id for t in targets]
    target_name_map = {t.id: t.name for t in targets}

    if not target_ids:
        return {
            "metrics": {
                "total_targets": 0,
                "total_scans": 0,
                "vulnerabilities_detected": 0,
                "critical_vulnerabilities": 0,
                "high_risk_vulnerabilities": 0,
                "apis_secured": 0,
                "average_security_score": 0.0,
                "active_scan_jobs": 0,
            },
            "severity_distribution": [],
            "score_trend": [],
            "owasp_distribution": [],
            "scan_activity_timeline": [],
            "api_security_comparison": [],
            "remediation_progress": [],
        }

    scans: List[Scan] = (
        db.query(Scan)
        .filter(Scan.target_id.in_(target_ids))
        .order_by(Scan.created_at.asc())
        .all()
    )

    # Latest completed scan per target for current posture metrics
    latest_scan_by_target: Dict[int, Scan] = {}
    for s in scans:
        if s.status == "completed":
            latest_scan_by_target[s.target_id] = s

    # Use vulnerabilities from each target's latest completed scan (or all non-superseded active vulns)
    latest_scan_ids = [s.id for s in latest_scan_by_target.values()]
    latest_vulns: List[Vulnerability] = []
    if latest_scan_ids:
        latest_vulns = (
            db.query(Vulnerability)
            .filter(Vulnerability.scan_id.in_(latest_scan_ids))
            .all()
        )

    active_vulns = [
        v for v in latest_vulns if v.verification_status not in {"false_positive", "remediated"}
    ]

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    owasp_counts: Dict[str, int] = defaultdict(int)
    status_counts: Dict[str, int] = defaultdict(int)

    for v in latest_vulns:
        status_counts[v.verification_status] += 1
        if v.verification_status not in {"false_positive", "remediated"}:
            sev_key = v.severity.lower()
            if sev_key in sev_counts:
                sev_counts[sev_key] += 1
            owasp_counts[v.owasp_category] += 1

    apis_secured = 0
    scores: List[float] = []
    api_security_comparison = []

    for t in targets:
        ls = latest_scan_by_target.get(t.id)
        if ls:
            scores.append(round(ls.overall_security_score, 1))
            t_active = [v for v in active_vulns if v.target_id == t.id]
            t_crit = sum(1 for v in t_active if v.severity == "critical")
            t_high = sum(1 for v in t_active if v.severity == "high")
            t_med = sum(1 for v in t_active if v.severity == "medium")
            t_low = sum(1 for v in t_active if v.severity == "low")
            if ls.overall_security_score >= 80.0 and t_crit == 0 and t_high == 0:
                apis_secured += 1
            api_security_comparison.append(
                {
                    "target_id": t.id,
                    "target_name": t.name,
                    "security_score": round(ls.overall_security_score, 1),
                    "critical": t_crit,
                    "high": t_high,
                    "medium": t_med,
                    "low": t_low,
                }
            )
        else:
            api_security_comparison.append(
                {
                    "target_id": t.id,
                    "target_name": t.name,
                    "security_score": 0.0,
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                }
            )

    avg_score = round(sum(scores) / len(scores), 1) if scores else 0.0
    active_jobs = sum(1 for s in scans if s.status in {"queued", "running"})

    completed_scans = [s for s in scans if s.status == "completed"]
    score_trend = [
        {
            "scan_uid": s.scan_uid,
            "target_name": target_name_map.get(s.target_id, f"Target #{s.target_id}"),
            "security_score": round(s.overall_security_score, 1),
            "findings": s.total_findings,
            "date": (s.completed_at or s.created_at).strftime("%m-%d %H:%M"),
        }
        for s in completed_scans[-15:]
    ]

    timeline_map: Dict[str, Dict[str, int]] = {}
    for s in scans:
        dt: datetime = s.created_at
        day_key = dt.strftime("%Y-%m-%d")
        bucket = timeline_map.setdefault(
            day_key, {"date": day_key, "completed": 0, "failed": 0, "findings": 0}
        )
        if s.status == "completed":
            bucket["completed"] += 1
            bucket["findings"] += s.total_findings
        elif s.status == "failed":
            bucket["failed"] += 1

    severity_distribution = [
        {"severity": k.capitalize(), "key": k, "count": v} for k, v in sev_counts.items()
    ]
    owasp_distribution = [
        {"category": k, "count": v}
        for k, v in sorted(owasp_counts.items(), key=lambda x: x[1], reverse=True)
    ]
    remediation_progress = [
        {"status": k.replace("_", " ").title(), "key": k, "count": v}
        for k, v in status_counts.items()
    ]

    return {
        "metrics": {
            "total_targets": len(targets),
            "total_scans": len(scans),
            "vulnerabilities_detected": len(active_vulns),
            "critical_vulnerabilities": sev_counts["critical"],
            "high_risk_vulnerabilities": sev_counts["high"],
            "apis_secured": apis_secured,
            "average_security_score": avg_score,
            "active_scan_jobs": active_jobs,
        },
        "severity_distribution": severity_distribution,
        "score_trend": score_trend,
        "owasp_distribution": owasp_distribution,
        "scan_activity_timeline": list(timeline_map.values())[-14:],
        "api_security_comparison": api_security_comparison,
        "remediation_progress": remediation_progress,
    }
