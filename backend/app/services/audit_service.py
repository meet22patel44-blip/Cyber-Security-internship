"""Audit logging service for chronological security trail."""

from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.models.report import AuditLog
from app.models.user import User


def record_audit_log(
    db: Session,
    *,
    action: str,
    user: Optional[User] = None,
    username_override: Optional[str] = None,
    resource_type: str = "",
    resource_id: str = "",
    details: Optional[Dict[str, Any]] = None,
    ip_address: str = "",
    status: str = "success",
    commit: bool = True,
) -> AuditLog:
    """Persist a structured audit log entry."""
    entry = AuditLog(
        user_id=user.id if user else None,
        username_snapshot=(
            username_override or (user.username if user else "system")
        ),
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else "",
        details_json=details or {},
        ip_address=ip_address,
        status=status,
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    return entry
