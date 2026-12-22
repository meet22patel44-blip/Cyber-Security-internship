"""Target validation, encrypted test credential storage, and ownership verification."""

import secrets
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import httpx
import yaml
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.scan import Scan
from app.models.target import ApiEndpoint, ApiTarget
from app.models.user import User
from app.schemas.target import (
    ApiTargetCreate,
    ApiTargetOut,
    ApiTargetUpdate,
    TargetTestConfigInput,
    TargetTestConfigSummary,
    TargetVerifyResponse,
)
from app.security.crypto import decrypt_json_payload, encrypt_json_payload
from app.security.ssrf_guard import SSRFValidationError, safe_http_request, validate_target_url


def normalize_base_url(raw_url: str) -> str:
    cleaned = raw_url.strip().rstrip("/")
    return cleaned


def derive_allowed_domains(base_url: str, requested_domains: List[str]) -> List[str]:
    parsed = urlparse(base_url)
    base_host = (parsed.hostname or "").lower()
    domains = {base_host} if base_host else set()
    for d in requested_domains:
        cleaned = d.strip().lower()
        if cleaned:
            domains.add(cleaned)
    return sorted(domains)


def validate_openapi_text(raw_spec: str) -> str:
    """Validate uploaded or pasted OpenAPI JSON/YAML text safely."""
    settings = get_settings()
    if len(raw_spec.encode("utf-8")) > settings.max_openapi_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="OpenAPI specification exceeds the 5 MB limit.",
        )
    try:
        parsed = yaml.safe_load(raw_spec)
    except yaml.YAMLError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid OpenAPI JSON/YAML syntax: {exc}") from exc

    if not isinstance(parsed, dict) or ("openapi" not in parsed and "swagger" not in parsed):
        raise HTTPException(
            status_code=400,
            detail="Document does not appear to be a valid OpenAPI 3.x or Swagger 2.0 specification.",
        )
    return raw_spec


def _serialize_test_config(
    cfg: Optional[TargetTestConfigInput],
    existing_encrypted: str = "",
) -> str:
    if cfg is None:
        return existing_encrypted

    existing = decrypt_json_payload(existing_encrypted)
    payload: Dict[str, Any] = dict(existing)

    if cfg.primary_identity is not None:
        prev_prim = existing.get("primary_identity") or {}
        token_val = cfg.primary_identity.token_value.strip() or prev_prim.get("token_value", "")
        payload["primary_identity"] = {
            "label": cfg.primary_identity.label.strip() or "Primary User",
            "header_name": cfg.primary_identity.header_name.strip() or "Authorization",
            "header_prefix": cfg.primary_identity.header_prefix.strip(),
            "token_value": token_val,
            "role": cfg.primary_identity.role.strip() or "user",
        }

    if cfg.secondary_identity is not None:
        prev_sec = existing.get("secondary_identity") or {}
        token_val = cfg.secondary_identity.token_value.strip() or prev_sec.get("token_value", "")
        payload["secondary_identity"] = {
            "label": cfg.secondary_identity.label.strip() or "Secondary User",
            "header_name": cfg.secondary_identity.header_name.strip() or "Authorization",
            "header_prefix": cfg.secondary_identity.header_prefix.strip(),
            "token_value": token_val,
            "role": cfg.secondary_identity.role.strip() or "user",
        }

    if cfg.expired_test_token is not None:
        if cfg.expired_test_token.strip():
            payload["expired_test_token"] = cfg.expired_test_token.strip()

    payload["test_resource_paths"] = [p.strip() for p in cfg.test_resource_paths if p.strip()]
    payload["admin_test_paths"] = [p.strip() for p in cfg.admin_test_paths if p.strip()]
    return encrypt_json_payload(payload)


def get_decrypted_test_config(target: ApiTarget) -> Dict[str, Any]:
    return decrypt_json_payload(target.encrypted_test_credentials)


def build_test_config_summary(target: ApiTarget) -> TargetTestConfigSummary:
    data = get_decrypted_test_config(target)
    prim = data.get("primary_identity") or {}
    sec = data.get("secondary_identity") or {}
    return TargetTestConfigSummary(
        has_primary_identity=bool(prim.get("token_value")),
        primary_identity_label=prim.get("label", ""),
        primary_identity_role=prim.get("role", ""),
        has_secondary_identity=bool(sec.get("token_value")),
        secondary_identity_label=sec.get("label", ""),
        secondary_identity_role=sec.get("role", ""),
        has_expired_token=bool(data.get("expired_test_token")),
        test_resource_paths=list(data.get("test_resource_paths") or []),
        admin_test_paths=list(data.get("admin_test_paths") or []),
    )


def target_to_out(db: Session, target: ApiTarget) -> ApiTargetOut:
    endpoint_count = db.query(ApiEndpoint).filter(ApiEndpoint.target_id == target.id).count()
    latest_scan = (
        db.query(Scan)
        .filter(Scan.target_id == target.id)
        .order_by(Scan.created_at.desc())
        .first()
    )
    return ApiTargetOut(
        id=target.id,
        owner_id=target.owner_id,
        name=target.name,
        base_url=target.base_url,
        description=target.description,
        environment=target.environment,
        auth_type=target.auth_type,
        openapi_url=target.openapi_url,
        has_openapi_spec=bool(target.openapi_spec_raw),
        authorized_scope=target.authorized_scope,
        allowed_domains=list(target.allowed_domains or []),
        verification_token=target.verification_token,
        is_verified=target.is_verified,
        ownership_attested=target.ownership_attested,
        allow_local_lab=target.allow_local_lab,
        is_enabled=target.is_enabled,
        test_config_summary=build_test_config_summary(target),
        endpoint_count=endpoint_count,
        latest_score=latest_scan.overall_security_score if latest_scan else None,
        latest_scan_status=latest_scan.status if latest_scan else None,
        created_at=target.created_at,
        updated_at=target.updated_at,
    )


def _validate_target_urls_or_400(
    base_url: str,
    openapi_url: Optional[str],
    allow_local_lab: bool,
    allowed_domains: List[str],
) -> None:
    try:
        validate_target_url(
            base_url,
            allow_local_lab=allow_local_lab,
            allowed_domains=allowed_domains,
            require_dns=False,
        )
        if openapi_url:
            validate_target_url(
                openapi_url,
                allow_local_lab=allow_local_lab,
                allowed_domains=allowed_domains,
                require_dns=False,
            )
    except SSRFValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


def create_target(db: Session, user: User, payload: ApiTargetCreate) -> ApiTarget:
    base_url = normalize_base_url(payload.base_url)
    allowed_domains = derive_allowed_domains(base_url, payload.allowed_domains)
    _validate_target_urls_or_400(
        base_url, payload.openapi_url, payload.allow_local_lab, allowed_domains
    )

    spec_raw = None
    if payload.openapi_spec_raw and payload.openapi_spec_raw.strip():
        spec_raw = validate_openapi_text(payload.openapi_spec_raw)

    verification_token = f"apisentinel-verify-{secrets.token_hex(12)}"
    target = ApiTarget(
        owner_id=user.id,
        name=payload.name.strip(),
        base_url=base_url,
        description=payload.description.strip(),
        environment=payload.environment,
        auth_type=payload.auth_type,
        openapi_url=payload.openapi_url.strip() if payload.openapi_url else None,
        openapi_spec_raw=spec_raw,
        authorized_scope=payload.authorized_scope.strip(),
        allowed_domains=allowed_domains,
        verification_token=verification_token,
        is_verified=False,
        ownership_attested=payload.ownership_attested,
        allow_local_lab=payload.allow_local_lab,
        is_enabled=True,
        encrypted_test_credentials=_serialize_test_config(payload.test_config),
    )
    db.add(target)
    db.commit()
    db.refresh(target)
    return target


def update_target(db: Session, target: ApiTarget, payload: ApiTargetUpdate) -> ApiTarget:
    new_base_url = normalize_base_url(payload.base_url) if payload.base_url else target.base_url
    new_allow_lab = payload.allow_local_lab if payload.allow_local_lab is not None else target.allow_local_lab
    new_openapi_url = payload.openapi_url if payload.openapi_url is not None else target.openapi_url
    new_domains = (
        derive_allowed_domains(new_base_url, payload.allowed_domains)
        if payload.allowed_domains is not None or payload.base_url is not None
        else list(target.allowed_domains or [])
    )

    _validate_target_urls_or_400(new_base_url, new_openapi_url, new_allow_lab, new_domains)

    if new_base_url != target.base_url:
        target.is_verified = False

    if payload.name is not None:
        target.name = payload.name.strip()
    target.base_url = new_base_url
    if payload.description is not None:
        target.description = payload.description.strip()
    if payload.environment is not None:
        target.environment = payload.environment
    if payload.auth_type is not None:
        target.auth_type = payload.auth_type
    if payload.openapi_url is not None:
        target.openapi_url = payload.openapi_url.strip() or None
    if payload.openapi_spec_raw is not None:
        target.openapi_spec_raw = (
            validate_openapi_text(payload.openapi_spec_raw)
            if payload.openapi_spec_raw.strip()
            else None
        )
    if payload.authorized_scope is not None:
        target.authorized_scope = payload.authorized_scope.strip()
    target.allowed_domains = new_domains
    target.allow_local_lab = new_allow_lab
    if payload.is_enabled is not None:
        target.is_enabled = payload.is_enabled
    if payload.test_config is not None:
        target.encrypted_test_credentials = _serialize_test_config(
            payload.test_config, target.encrypted_test_credentials
        )

    db.commit()
    db.refresh(target)
    return target


async def verify_target_ownership(db: Session, target: ApiTarget) -> TargetVerifyResponse:
    """Verify domain ownership via well-known verification token or local-lab attestation."""
    settings = get_settings()
    well_known_url = urljoin(f"{target.base_url}/", ".well-known/apisentinel-verification.txt")

    try:
        async with httpx.AsyncClient(timeout=settings.http_timeout_seconds, trust_env=False) as client:
            resp = await safe_http_request(
                client,
                "GET",
                well_known_url,
                allow_local_lab=target.allow_local_lab,
                allowed_domains=target.allowed_domains,
            )
            header_token = resp.headers.get("X-APISentinel-Verification", "")
            body_text = resp.text.strip()
            if resp.status_code == 200 and (
                target.verification_token in body_text or header_token == target.verification_token
            ):
                target.is_verified = True
                db.commit()
                return TargetVerifyResponse(
                    target_id=target.id,
                    is_verified=True,
                    method="http_well_known",
                    detail="Target verification token matched /.well-known/apisentinel-verification.txt.",
                )
    except SSRFValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except httpx.HTTPError:
        pass

    parsed = urlparse(target.base_url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    host_port = f"{(parsed.hostname or '').lower()}:{port}"
    if target.allow_local_lab and target.ownership_attested and host_port in settings.lab_allowed_host_set:
        target.is_verified = True
        db.commit()
        return TargetVerifyResponse(
            target_id=target.id,
            is_verified=True,
            method="local_lab_allowlist",
            detail=(
                f"Target '{host_port}' is explicitly allowlisted in LOCAL_LAB_ALLOWED_HOSTS "
                "with confirmed ownership attestation."
            ),
        )

    return TargetVerifyResponse(
        target_id=target.id,
        is_verified=False,
        method="http_well_known",
        detail=(
            f"Verification token '{target.verification_token}' was not found at {well_known_url} "
            "or in the X-APISentinel-Verification response header."
        ),
    )
