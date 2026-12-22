"""Bootstrap seed script for roles and initial local development accounts."""

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.user import AppSetting, Role, User
from app.security.crypto import encrypt_secret
from app.security.password import hash_password


DEFAULT_ROLES = [
    {
        "name": "admin",
        "description": "Platform Administrator with full user, settings, target, scan, and audit access.",
        "permissions_json": [
            "users:manage",
            "settings:manage",
            "targets:write",
            "targets:delete",
            "scans:run",
            "vulns:triage",
            "reports:generate",
            "audit:read",
        ],
    },
    {
        "name": "analyst",
        "description": "Security Analyst authorized to register targets, run assessments, triage findings, and export reports.",
        "permissions_json": [
            "targets:write",
            "scans:run",
            "vulns:triage",
            "reports:generate",
            "audit:read_own",
        ],
    },
]


def ensure_seed_data(db: Session) -> None:
    """Idempotently seed roles, default settings, and initial dev accounts if absent."""
    role_map: dict[str, Role] = {}
    for role_def in DEFAULT_ROLES:
        role = db.query(Role).filter(Role.name == role_def["name"]).first()
        if role is None:
            role = Role(**role_def)
            db.add(role)
            db.flush()
        role_map[role.name] = role

    settings = get_settings()

    # Ensure default app_settings entries exist
    if db.query(AppSetting).filter(AppSetting.key == "zap").first() is None:
        db.add(
            AppSetting(
                key="zap",
                value_json={
                    "enabled": settings.zap_enabled,
                    "api_url": settings.zap_api_url,
                    "default_mode": "passive_only",
                },
                encrypted_secret=encrypt_secret(settings.zap_api_key) if settings.zap_api_key else "",
            )
        )

    if db.query(AppSetting).filter(AppSetting.key == "ai").first() is None:
        db.add(
            AppSetting(
                key="ai",
                value_json={
                    "provider": settings.ai_provider,
                    "api_url": settings.ai_api_url,
                    "model": settings.ai_model,
                    "enabled": settings.ai_provider != "none" and bool(settings.ai_api_key),
                },
                encrypted_secret=encrypt_secret(settings.ai_api_key) if settings.ai_api_key else "",
            )
        )

    if settings.seed_default_users and db.query(User).count() == 0:
        db.add(
            User(
                email="admin@apisentinel.local",
                username="admin",
                full_name="Security Administrator",
                password_hash=hash_password("Admin@Sentinel123!"),
                role_id=role_map["admin"].id,
                is_active=True,
            )
        )
        db.add(
            User(
                email="analyst@apisentinel.local",
                username="analyst",
                full_name="Lead API Security Analyst",
                password_hash=hash_password("Analyst@Sentinel123!"),
                role_id=role_map["analyst"].id,
                is_active=True,
            )
        )

    db.commit()
