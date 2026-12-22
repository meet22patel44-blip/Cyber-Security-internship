"""API endpoint discovery service combining OpenAPI specs and safe spec probing."""

from typing import List, Optional, Tuple
from urllib.parse import urljoin

import httpx
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.target import ApiEndpoint, ApiTarget
from app.scanners.openapi_parser import DiscoveredEndpointSpec, parse_openapi_spec
from app.security.ssrf_guard import SSRFValidationError, safe_http_request


COMMON_OPENAPI_PATHS = [
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/api-docs",
]


async def fetch_target_openapi_spec(target: ApiTarget) -> Tuple[Optional[str], str]:
    """Retrieve OpenAPI text from uploaded raw spec, configured openapi_url, or safe common spec endpoints."""
    if target.openapi_spec_raw and target.openapi_spec_raw.strip():
        return target.openapi_spec_raw, "uploaded_spec"

    settings = get_settings()
    candidate_urls: List[str] = []
    if target.openapi_url:
        candidate_urls.append(target.openapi_url)
    else:
        for suffix in COMMON_OPENAPI_PATHS:
            candidate_urls.append(urljoin(f"{target.base_url}/", suffix.lstrip("/")))

    async with httpx.AsyncClient(timeout=settings.http_timeout_seconds, trust_env=False) as client:
        for url in candidate_urls:
            try:
                resp = await safe_http_request(
                    client,
                    "GET",
                    url,
                    allow_local_lab=target.allow_local_lab,
                    allowed_domains=target.allowed_domains,
                )
                if resp.status_code == 200 and len(resp.text.strip()) > 10:
                    try:
                        parsed = parse_openapi_spec(resp.text)
                        if parsed:
                            return resp.text, f"fetched:{url}"
                    except Exception:
                        continue
            except (SSRFValidationError, httpx.HTTPError):
                continue

    return None, "unavailable"


async def discover_target_endpoints(
    db: Session,
    target: ApiTarget,
    *,
    override_spec_raw: Optional[str] = None,
) -> Tuple[List[ApiEndpoint], str]:
    """Run intelligent endpoint discovery for a target and persist endpoints in DB."""
    if override_spec_raw and override_spec_raw.strip():
        raw_spec = override_spec_raw
        source = "inline_spec"
        target.openapi_spec_raw = raw_spec
    else:
        raw_spec, source = await fetch_target_openapi_spec(target)
        if raw_spec and not target.openapi_spec_raw:
            target.openapi_spec_raw = raw_spec

    discovered_specs: List[DiscoveredEndpointSpec] = []
    if raw_spec:
        try:
            discovered_specs = parse_openapi_spec(raw_spec)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"OpenAPI parse error: {exc}") from exc

    saved: List[ApiEndpoint] = []
    for spec in discovered_specs:
        existing = (
            db.query(ApiEndpoint)
            .filter(
                ApiEndpoint.target_id == target.id,
                ApiEndpoint.path == spec.path,
                ApiEndpoint.method == spec.method,
            )
            .first()
        )
        if existing is None:
            endpoint = ApiEndpoint(
                target_id=target.id,
                path=spec.path,
                method=spec.method,
                summary=spec.summary,
                operation_id=spec.operation_id,
                auth_required=spec.auth_required,
                security_schemes=spec.security_schemes,
                parameters=spec.parameters,
                response_schema=spec.response_schema,
                sensitivity_level=spec.sensitivity_level,
                sensitivity_reasons=spec.sensitivity_reasons,
                discovery_status="discovered",
                assessment_status="pending",
            )
            db.add(endpoint)
            saved.append(endpoint)
        else:
            existing.summary = spec.summary
            existing.operation_id = spec.operation_id
            existing.auth_required = spec.auth_required
            existing.security_schemes = spec.security_schemes
            existing.parameters = spec.parameters
            existing.response_schema = spec.response_schema
            existing.sensitivity_level = spec.sensitivity_level
            existing.sensitivity_reasons = spec.sensitivity_reasons
            existing.discovery_status = "discovered"
            saved.append(existing)

    db.commit()
    for ep in saved:
        db.refresh(ep)
    return saved, source
