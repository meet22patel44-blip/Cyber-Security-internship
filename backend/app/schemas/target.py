"""Pydantic schemas for API Target Management and Test Credential Configuration."""

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


EnvironmentType = Literal["development", "staging", "production"]
AuthSchemeType = Literal["none", "bearer_jwt", "api_key", "basic", "oauth2"]


class TestIdentityInput(BaseModel):
    label: str = Field(default="Test Identity", max_length=80)
    header_name: str = Field(default="Authorization", max_length=80)
    header_prefix: str = Field(default="Bearer", max_length=32)
    token_value: str = Field(default="", max_length=4096)
    role: str = Field(default="user", max_length=50)


class TargetTestConfigInput(BaseModel):
    primary_identity: Optional[TestIdentityInput] = None
    secondary_identity: Optional[TestIdentityInput] = None
    expired_test_token: Optional[str] = Field(default=None, max_length=4096)
    test_resource_paths: List[str] = Field(default_factory=list)
    admin_test_paths: List[str] = Field(default_factory=list)


class TargetTestConfigSummary(BaseModel):
    has_primary_identity: bool = False
    primary_identity_label: str = ""
    primary_identity_role: str = ""
    has_secondary_identity: bool = False
    secondary_identity_label: str = ""
    secondary_identity_role: str = ""
    has_expired_token: bool = False
    test_resource_paths: List[str] = Field(default_factory=list)
    admin_test_paths: List[str] = Field(default_factory=list)


class ApiTargetCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    base_url: str = Field(..., min_length=8, max_length=500)
    description: str = Field(default="", max_length=2000)
    environment: EnvironmentType = "development"
    auth_type: AuthSchemeType = "none"
    openapi_url: Optional[str] = Field(default=None, max_length=500)
    openapi_spec_raw: Optional[str] = None
    authorized_scope: str = Field(..., min_length=5, max_length=2000)
    allowed_domains: List[str] = Field(default_factory=list)
    ownership_attested: bool = Field(
        ...,
        description="Explicit attestation confirming ownership or written authorization to assess this API.",
    )
    allow_local_lab: bool = False
    test_config: Optional[TargetTestConfigInput] = None

    @field_validator("ownership_attested")
    @classmethod
    def must_attest_ownership(cls, v: bool) -> bool:
        if not v:
            raise ValueError("Explicit authorization and ownership attestation is required.")
        return v


class ApiTargetUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=150)
    base_url: Optional[str] = Field(default=None, min_length=8, max_length=500)
    description: Optional[str] = Field(default=None, max_length=2000)
    environment: Optional[EnvironmentType] = None
    auth_type: Optional[AuthSchemeType] = None
    openapi_url: Optional[str] = Field(default=None, max_length=500)
    openapi_spec_raw: Optional[str] = None
    authorized_scope: Optional[str] = Field(default=None, min_length=5, max_length=2000)
    allowed_domains: Optional[List[str]] = None
    allow_local_lab: Optional[bool] = None
    is_enabled: Optional[bool] = None
    test_config: Optional[TargetTestConfigInput] = None


class ApiTargetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    owner_id: int
    name: str
    base_url: str
    description: str
    environment: str
    auth_type: str
    openapi_url: Optional[str] = None
    has_openapi_spec: bool = False
    authorized_scope: str
    allowed_domains: List[str]
    verification_token: str
    is_verified: bool
    ownership_attested: bool
    allow_local_lab: bool
    is_enabled: bool
    test_config_summary: TargetTestConfigSummary = Field(default_factory=TargetTestConfigSummary)
    endpoint_count: int = 0
    latest_score: Optional[float] = None
    latest_scan_status: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class TargetVerifyResponse(BaseModel):
    target_id: int
    is_verified: bool
    method: str
    detail: str
    headers_checked: Dict[str, Any] = Field(default_factory=dict)
