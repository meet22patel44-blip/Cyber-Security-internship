"""Scan, ScanConfiguration, ScanModule, Vulnerability, and Evidence ORM models."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ScanConfiguration(Base):
    """Reusable scan module presets and OWASP ZAP execution options."""

    __tablename__ = "scan_configurations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    target_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("api_targets.id", ondelete="CASCADE"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    enabled_modules: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    zap_mode: Mapped[str] = mapped_column(String(32), nullable=False, default="passive_only")
    timeout_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=10.0)
    max_endpoints: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    created_by: Mapped[Optional[int]] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Scan(Base):
    """Security assessment scan execution and summary metrics."""

    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    scan_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("api_targets.id", ondelete="CASCADE"), nullable=False, index=True)
    configuration_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("scan_configurations.id", ondelete="SET NULL"), nullable=True
    )
    triggered_by: Mapped[Optional[int]] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued", index=True)
    scan_type: Mapped[str] = mapped_column(String(32), nullable=False, default="full")
    modules_selected: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    zap_mode: Mapped[str] = mapped_column(String(32), nullable=False, default="disabled")

    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)

    overall_security_score: Mapped[float] = mapped_column(Float, nullable=False, default=100.0)
    risk_grade: Mapped[str] = mapped_column(String(4), nullable=False, default="A")
    total_findings: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    critical_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    high_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    medium_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    low_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    info_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    endpoints_scanned: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    ai_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    target: Mapped["ApiTarget"] = relationship("ApiTarget", back_populates="scans")
    modules: Mapped[List["ScanModule"]] = relationship(
        "ScanModule", back_populates="scan", cascade="all, delete-orphan"
    )
    vulnerabilities: Mapped[List["Vulnerability"]] = relationship(
        "Vulnerability", back_populates="scan", cascade="all, delete-orphan"
    )
    reports: Mapped[List["Report"]] = relationship(
        "Report", back_populates="scan", cascade="all, delete-orphan"
    )


class ScanModule(Base):
    """Per-module status and summary inside a scan."""

    __tablename__ = "scan_modules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    module_name: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    summary_text: Mapped[str] = mapped_column(Text, nullable=False, default="")
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    scan: Mapped["Scan"] = relationship("Scan", back_populates="modules")


class Vulnerability(Base):
    """Normalized vulnerability finding detected during an assessment scan."""

    __tablename__ = "vulnerabilities"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    finding_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("api_targets.id", ondelete="CASCADE"), nullable=False, index=True)
    endpoint_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("api_endpoints.id", ondelete="SET NULL"), nullable=True
    )

    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    affected_endpoint: Mapped[str] = mapped_column(String(500), nullable=False)
    http_method: Mapped[str] = mapped_column(String(16), nullable=False, default="GET")
    module_source: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    severity: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    confidence: Mapped[str] = mapped_column(String(24), nullable=False, default="medium")
    verification_status: Mapped[str] = mapped_column(String(32), nullable=False, default="potential", index=True)

    owasp_category: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    owasp_name: Mapped[str] = mapped_column(String(150), nullable=False, default="")

    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_breakdown: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    reproduction_steps: Mapped[str] = mapped_column(Text, nullable=False, default="")
    business_impact: Mapped[str] = mapped_column(Text, nullable=False, default="")
    recommended_remediation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    ai_explanation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    fingerprint: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    scan: Mapped["Scan"] = relationship("Scan", back_populates="vulnerabilities")
    target: Mapped["ApiTarget"] = relationship("ApiTarget", back_populates="vulnerabilities")
    evidences: Mapped[List["VulnerabilityEvidence"]] = relationship(
        "VulnerabilityEvidence", back_populates="vulnerability", cascade="all, delete-orphan"
    )


class VulnerabilityEvidence(Base):
    """Redacted technical evidence supporting a security finding."""

    __tablename__ = "vulnerability_evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    vulnerability_id: Mapped[int] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False, default="http_exchange")
    request_method: Mapped[str] = mapped_column(String(16), nullable=False, default="GET")
    request_url: Mapped[str] = mapped_column(String(600), nullable=False, default="")
    request_headers_redacted: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    response_status: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    response_headers: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    response_excerpt: Mapped[str] = mapped_column(Text, nullable=False, default="")
    test_identity_label: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    expected_behavior: Mapped[str] = mapped_column(Text, nullable=False, default="")
    actual_behavior: Mapped[str] = mapped_column(Text, nullable=False, default="")
    raw_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    vulnerability: Mapped["Vulnerability"] = relationship("Vulnerability", back_populates="evidences")
