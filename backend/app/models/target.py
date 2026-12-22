"""API Target and Discovered Endpoint ORM models."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ApiTarget(Base):
    """Authorized API target registered for security assessment."""

    __tablename__ = "api_targets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(150), nullable=False, index=True)
    base_url: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    environment: Mapped[str] = mapped_column(String(32), nullable=False, default="development", index=True)
    auth_type: Mapped[str] = mapped_column(String(50), nullable=False, default="none")
    openapi_url: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    openapi_spec_raw: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    authorized_scope: Mapped[str] = mapped_column(Text, nullable=False, default="")
    allowed_domains: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)

    verification_token: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    ownership_attested: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    allow_local_lab: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)

    # Fernet-encrypted JSON containing optional test tokens & test resource paths
    encrypted_test_credentials: Mapped[str] = mapped_column(Text, nullable=False, default="")

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    owner: Mapped["User"] = relationship("User", back_populates="targets")
    endpoints: Mapped[List["ApiEndpoint"]] = relationship(
        "ApiEndpoint", back_populates="target", cascade="all, delete-orphan"
    )
    scans: Mapped[List["Scan"]] = relationship(
        "Scan", back_populates="target", cascade="all, delete-orphan"
    )
    vulnerabilities: Mapped[List["Vulnerability"]] = relationship(
        "Vulnerability", back_populates="target", cascade="all, delete-orphan"
    )


class ApiEndpoint(Base):
    """Discovered API endpoints associated with a registered target."""

    __tablename__ = "api_endpoints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("api_targets.id", ondelete="CASCADE"), nullable=False, index=True)
    path: Mapped[str] = mapped_column(String(500), nullable=False, index=True)
    method: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    summary: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    operation_id: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    auth_required: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    security_schemes: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    parameters: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    response_schema: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    sensitivity_level: Mapped[str] = mapped_column(String(24), nullable=False, default="low", index=True)
    sensitivity_reasons: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    discovery_status: Mapped[str] = mapped_column(String(32), nullable=False, default="discovered")
    assessment_status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    last_assessed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    target: Mapped["ApiTarget"] = relationship("ApiTarget", back_populates="endpoints")
