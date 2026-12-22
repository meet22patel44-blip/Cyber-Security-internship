"""Audit log query and platform configuration (OWASP ZAP & AI Assistant) endpoints."""

from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.integrations.zap_client import ZapClient
from app.models.report import AuditLog
from app.models.user import AppSetting, User
from app.security.crypto import decrypt_secret, encrypt_secret
from app.security.jwt_auth import get_current_user, require_admin
from app.services.audit_service import record_audit_log


router = APIRouter(tags=["Audit Logs & Settings"])


class ZapSettingsUpdate(BaseModel):
    enabled: bool
    api_url: str = Field(..., min_length=8, max_length=300)
    default_mode: Literal["disabled", "passive_only", "active_isolated"] = "passive_only"
    api_key: Optional[str] = Field(default=None, max_length=512)


class AiSettingsUpdate(BaseModel):
    enabled: bool
    provider: Literal["none", "openai_compatible", "gemini"] = "none"
    api_url: str = Field(default="", max_length=500)
    model: str = Field(default="gpt-4o-mini", max_length=120)
    api_key: Optional[str] = Field(default=None, max_length=512)


@router.get("/audit-logs")
def list_audit_logs(
    action: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return chronological audit trail (all logs for admin, own actions for analyst)."""
    q = db.query(AuditLog)
    role_name = current_user.role.name.lower() if current_user.role else ""
    if role_name != "admin":
        q = q.filter(AuditLog.user_id == current_user.id)
    if action:
        q = q.filter(AuditLog.action.ilike(f"%{action.strip()}%"))
    if status_filter:
        q = q.filter(AuditLog.status == status_filter.lower())

    logs = q.order_by(AuditLog.created_at.desc()).limit(limit).all()
    return [
        {
            "id": entry.id,
            "user_id": entry.user_id,
            "username_snapshot": entry.username_snapshot,
            "action": entry.action,
            "resource_type": entry.resource_type,
            "resource_id": entry.resource_id,
            "details_json": entry.details_json,
            "ip_address": entry.ip_address,
            "status": entry.status,
            "created_at": entry.created_at,
        }
        for entry in logs
    ]


@router.get("/settings")
def get_platform_settings(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return masked platform integration settings (never returning raw API keys)."""
    settings = get_settings()
    zap_row = db.query(AppSetting).filter(AppSetting.key == "zap").first()
    ai_row = db.query(AppSetting).filter(AppSetting.key == "ai").first()

    zap_val = zap_row.value_json if zap_row else {}
    ai_val = ai_row.value_json if ai_row else {}

    return {
        "zap": {
            "enabled": bool(zap_val.get("enabled", settings.zap_enabled)),
            "api_url": str(zap_val.get("api_url", settings.zap_api_url)),
            "default_mode": str(zap_val.get("default_mode", "passive_only")),
            "has_api_key": bool((zap_row and zap_row.encrypted_secret) or settings.zap_api_key),
        },
        "ai": {
            "enabled": bool(ai_val.get("enabled", False)),
            "provider": str(ai_val.get("provider", settings.ai_provider)),
            "api_url": str(ai_val.get("api_url", settings.ai_api_url)),
            "model": str(ai_val.get("model", settings.ai_model)),
            "has_api_key": bool((ai_row and ai_row.encrypted_secret) or settings.ai_api_key),
        },
    }


@router.put("/settings/zap")
def update_zap_settings(
    request: Request,
    payload: ZapSettingsUpdate,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if not payload.api_url.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="ZAP API URL must use http:// or https://.")

    row = db.query(AppSetting).filter(AppSetting.key == "zap").first()
    if row is None:
        row = AppSetting(key="zap", value_json={}, encrypted_secret="")
        db.add(row)

    row.value_json = {
        "enabled": payload.enabled,
        "api_url": payload.api_url.strip().rstrip("/"),
        "default_mode": payload.default_mode,
    }
    if payload.api_key is not None and payload.api_key.strip():
        row.encrypted_secret = encrypt_secret(payload.api_key.strip())

    db.commit()
    record_audit_log(
        db,
        action="ZAP_SETTINGS_UPDATED",
        user=admin_user,
        resource_type="settings",
        resource_id="zap",
        details={"enabled": payload.enabled, "api_url": row.value_json["api_url"]},
        ip_address=request.client.host if request.client else "",
    )
    return {"message": "OWASP ZAP settings saved."}


@router.post("/settings/zap/test")
async def test_zap_connection(
    _admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    row = db.query(AppSetting).filter(AppSetting.key == "zap").first()
    url = str((row.value_json or {}).get("api_url") if row else settings.zap_api_url)
    key = decrypt_secret(row.encrypted_secret) if (row and row.encrypted_secret) else settings.zap_api_key

    client = ZapClient(url, api_key=key, timeout=5.0)
    ok, detail = await client.check_health()
    return {"connected": ok, "detail": detail, "api_url": url}


@router.put("/settings/ai")
def update_ai_settings(
    request: Request,
    payload: AiSettingsUpdate,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if payload.api_url and not payload.api_url.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="AI API URL must use http:// or https://.")

    row = db.query(AppSetting).filter(AppSetting.key == "ai").first()
    if row is None:
        row = AppSetting(key="ai", value_json={}, encrypted_secret="")
        db.add(row)

    row.value_json = {
        "enabled": payload.enabled and payload.provider != "none",
        "provider": payload.provider,
        "api_url": payload.api_url.strip(),
        "model": payload.model.strip(),
    }
    if payload.api_key is not None and payload.api_key.strip():
        row.encrypted_secret = encrypt_secret(payload.api_key.strip())

    db.commit()
    record_audit_log(
        db,
        action="AI_SETTINGS_UPDATED",
        user=admin_user,
        resource_type="settings",
        resource_id="ai",
        details={"enabled": row.value_json["enabled"], "provider": payload.provider},
        ip_address=request.client.host if request.client else "",
    )
    return {"message": "AI Assistant settings saved."}
