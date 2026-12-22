"""API Discovery endpoints for importing OpenAPI specs and querying endpoints."""

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.target import ApiEndpoint, ApiTarget
from app.models.user import User
from app.security.jwt_auth import get_current_user
from app.services.audit_service import record_audit_log
from app.services.discovery_service import discover_target_endpoints


router = APIRouter(prefix="/discovery", tags=["API Discovery"])


class RunDiscoveryRequest(BaseModel):
    openapi_spec_raw: Optional[str] = None


def _check_target_access(db: Session, target_id: int, user: User) -> ApiTarget:
    target = db.query(ApiTarget).filter(ApiTarget.id == target_id).first()
    if target is None:
        raise HTTPException(status_code=404, detail="API target not found.")
    role_name = user.role.name.lower() if user.role else ""
    if role_name != "admin" and target.owner_id != user.id:
        raise HTTPException(status_code=403, detail="Not authorized to access this API target.")
    return target


@router.get("/endpoints")
def list_discovered_endpoints(
    target_id: Optional[int] = Query(default=None),
    search: Optional[str] = Query(default=None),
    method: Optional[str] = Query(default=None),
    auth_required: Optional[bool] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Search and list discovered endpoints across authorized API targets."""
    role_name = current_user.role.name.lower() if current_user.role else ""
    target_query = db.query(ApiTarget)
    if role_name != "admin":
        target_query = target_query.filter(ApiTarget.owner_id == current_user.id)
    accessible_targets = target_query.all()
    target_map = {t.id: t.name for t in accessible_targets}
    accessible_ids = list(target_map.keys())

    if not accessible_ids:
        return []

    q = db.query(ApiEndpoint).filter(ApiEndpoint.target_id.in_(accessible_ids))
    if target_id is not None:
        if target_id not in target_map:
            raise HTTPException(status_code=403, detail="Target not accessible.")
        q = q.filter(ApiEndpoint.target_id == target_id)
    if method:
        q = q.filter(ApiEndpoint.method == method.upper())
    if auth_required is not None:
        q = q.filter(ApiEndpoint.auth_required == auth_required)

    endpoints = q.order_by(ApiEndpoint.target_id.asc(), ApiEndpoint.path.asc()).all()
    if search:
        needle = search.lower().strip()
        endpoints = [
            ep
            for ep in endpoints
            if needle in ep.path.lower()
            or needle in ep.summary.lower()
            or needle in ep.operation_id.lower()
            or needle in target_map.get(ep.target_id, "").lower()
        ]

    return [
        {
            "id": ep.id,
            "target_id": ep.target_id,
            "target_name": target_map.get(ep.target_id, ""),
            "path": ep.path,
            "method": ep.method,
            "summary": ep.summary,
            "operation_id": ep.operation_id,
            "auth_required": ep.auth_required,
            "security_schemes": ep.security_schemes,
            "parameters": ep.parameters,
            "response_schema": ep.response_schema,
            "sensitivity_level": ep.sensitivity_level,
            "sensitivity_reasons": ep.sensitivity_reasons,
            "discovery_status": ep.discovery_status,
            "assessment_status": ep.assessment_status,
            "last_assessed_at": ep.last_assessed_at,
            "created_at": ep.created_at,
        }
        for ep in endpoints
    ]


@router.post("/targets/{target_id}/run")
async def run_discovery_for_target(
    target_id: int,
    request: Request,
    payload: RunDiscoveryRequest | None = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Discover endpoints for a registered API target from OpenAPI JSON/YAML or spec URL."""
    target = _check_target_access(db, target_id, current_user)
    endpoints, source = await discover_target_endpoints(
        db,
        target,
        override_spec_raw=payload.openapi_spec_raw if payload else None,
    )
    record_audit_log(
        db,
        action="ENDPOINT_DISCOVERY_RUN",
        user=current_user,
        resource_type="api_target",
        resource_id=str(target.id),
        details={"source": source, "endpoints_discovered": len(endpoints)},
        ip_address=request.client.host if request.client else "",
    )
    return {
        "target_id": target.id,
        "source": source,
        "endpoints_discovered": len(endpoints),
    }
