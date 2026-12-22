"""Scan execution orchestrator coordinating discovery, custom scanners, ZAP, normalization, and risk scoring."""

import logging
import time
from datetime import datetime, timezone
from typing import Callable, List

import httpx
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.integrations.zap_client import ZapClient
from app.models.scan import Scan, ScanModule, Vulnerability
from app.models.target import ApiEndpoint, ApiTarget
from app.models.user import AppSetting
from app.scanners.auth_scanner import run_auth_scanner
from app.scanners.authz_scanner import run_authz_scanner
from app.scanners.base import RawFinding, ScannerContext
from app.scanners.headers_scanner import run_headers_scanner
from app.scanners.misconfig_scanner import run_misconfig_scanner
from app.security.crypto import decrypt_secret
from app.security.ssrf_guard import SSRFValidationError, validate_target_url
from app.services.audit_service import record_audit_log
from app.services.discovery_service import discover_target_endpoints
from app.services.normalization_service import persist_normalized_findings
from app.services.risk_scoring import calculate_scan_security_score, calculate_finding_risk
from app.services.target_service import get_decrypted_test_config


logger = logging.getLogger(__name__)


def recompute_scan_metrics(db: Session, scan: Scan) -> None:
    """Recalculate scan severity totals, security score, and risk grade from active vulnerabilities."""
    vulns: List[Vulnerability] = (
        db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()
    )
    active = [
        v for v in vulns if v.verification_status not in {"false_positive", "remediated"}
    ]
    score, grade, counts = calculate_scan_security_score([v.severity for v in active])
    scan.overall_security_score = score
    scan.risk_grade = grade
    scan.total_findings = len(active)
    scan.critical_count = counts["critical"]
    scan.high_count = counts["high"]
    scan.medium_count = counts["medium"]
    scan.low_count = counts["low"]
    scan.info_count = counts["informational"]
    db.commit()


async def execute_scan_job(
    scan_id: int,
    session_factory: Callable[[], Session],
    *,
    timeout_seconds: float = 10.0,
    max_endpoints: int = 50,
) -> None:
    """Run all selected assessment modules for a queued scan inside an isolated DB session."""
    db = session_factory()
    start_ts = time.perf_counter()

    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan is None:
            return
        target = db.query(ApiTarget).filter(ApiTarget.id == scan.target_id).first()
        if target is None:
            scan.status = "failed"
            scan.error_message = "Associated API target no longer exists."
            db.commit()
            return

        scan.status = "running"
        scan.started_at = datetime.now(timezone.utc)
        db.commit()

        # Pre-flight SSRF validation
        try:
            validate_target_url(
                target.base_url,
                allow_local_lab=target.allow_local_lab,
                allowed_domains=target.allowed_domains,
                require_dns=False,
            )
        except SSRFValidationError as exc:
            scan.status = "failed"
            scan.error_message = f"SSRF Guard blocked scan execution: {exc}"
            scan.completed_at = datetime.now(timezone.utc)
            db.commit()
            return

        modules_by_name = {
            m.module_name: m
            for m in db.query(ScanModule).filter(ScanModule.scan_id == scan.id).all()
        }
        all_findings: List[RawFinding] = []
        selected = set(scan.modules_selected or [])

        # Step 1: Discovery
        if "discovery" in selected:
            mod = modules_by_name.get("discovery")
            if mod:
                mod.status = "running"
                mod.started_at = datetime.now(timezone.utc)
                db.commit()
            try:
                eps, src = await discover_target_endpoints(db, target)
                if mod:
                    mod.status = "completed"
                    mod.summary_text = f"Inventory synced {len(eps)} endpoint(s) via {src}."
                    mod.completed_at = datetime.now(timezone.utc)
                    db.commit()
            except Exception as exc:
                logger.exception("Discovery module error on scan %s", scan.scan_uid)
                if mod:
                    mod.status = "failed"
                    mod.error_message = str(exc)
                    mod.completed_at = datetime.now(timezone.utc)
                    db.commit()

        endpoints = db.query(ApiEndpoint).filter(ApiEndpoint.target_id == target.id).all()
        scan.endpoints_scanned = len(endpoints)
        db.commit()

        test_config = get_decrypted_test_config(target)

        async with httpx.AsyncClient(timeout=timeout_seconds, trust_env=False) as http_client:
            ctx = ScannerContext(
                target=target,
                endpoints=endpoints,
                test_config=test_config,
                client=http_client,
                max_endpoints=max_endpoints,
            )

            module_runners = [
                ("auth", run_auth_scanner),
                ("authz", run_authz_scanner),
                ("headers", run_headers_scanner),
                ("misconfig", run_misconfig_scanner),
            ]

            for mod_name, runner in module_runners:
                if mod_name not in selected:
                    continue
                mod = modules_by_name.get(mod_name)
                if mod:
                    mod.status = "running"
                    mod.started_at = datetime.now(timezone.utc)
                    db.commit()
                try:
                    mod_findings = await runner(ctx)
                    all_findings.extend(mod_findings)
                    if mod:
                        mod.status = "completed"
                        mod.findings_count = len(mod_findings)
                        mod.summary_text = f"Detected {len(mod_findings)} finding(s)."
                        mod.completed_at = datetime.now(timezone.utc)
                        db.commit()
                except Exception as exc:
                    logger.exception("Module %s error on scan %s", mod_name, scan.scan_uid)
                    if mod:
                        mod.status = "failed"
                        mod.error_message = str(exc)
                        mod.completed_at = datetime.now(timezone.utc)
                        db.commit()

        # Step 2: Optional OWASP ZAP module
        if "zap" in selected:
            mod = modules_by_name.get("zap")
            if mod:
                mod.status = "running"
                mod.started_at = datetime.now(timezone.utc)
                db.commit()

            zap_setting = db.query(AppSetting).filter(AppSetting.key == "zap").first()
            settings = get_settings()
            zap_url = settings.zap_api_url
            zap_key = settings.zap_api_key
            zap_enabled = settings.zap_enabled
            if zap_setting:
                zap_enabled = bool(zap_setting.value_json.get("enabled", zap_enabled))
                zap_url = str(zap_setting.value_json.get("api_url") or zap_url)
                if zap_setting.encrypted_secret:
                    zap_key = decrypt_secret(zap_setting.encrypted_secret) or zap_key

            if not zap_enabled or scan.zap_mode == "disabled":
                if mod:
                    mod.status = "skipped"
                    mod.summary_text = "OWASP ZAP integration is disabled in settings or scan options."
                    mod.completed_at = datetime.now(timezone.utc)
                    db.commit()
            else:
                zap_client = ZapClient(zap_url, api_key=zap_key, timeout=timeout_seconds)
                seed_urls = [
                    f"{target.base_url.rstrip('/')}/{ep.path.lstrip('/')}"
                    for ep in endpoints[:10]
                    if "{" not in ep.path
                ]
                z_status, z_summary, z_findings = await zap_client.run_assessment(
                    target_name=target.name,
                    base_url=target.base_url,
                    environment=target.environment,
                    zap_mode=scan.zap_mode,
                    is_verified_or_lab=(target.is_verified or target.allow_local_lab),
                    seed_urls=seed_urls,
                )
                all_findings.extend(z_findings)
                if mod:
                    mod.status = z_status
                    mod.findings_count = len(z_findings)
                    mod.summary_text = z_summary
                    mod.completed_at = datetime.now(timezone.utc)
                    db.commit()

        # Step 3: Normalize, Deduplicate, Risk Score, Persist
        persisted = persist_normalized_findings(
            db, scan=scan, target=target, raw_findings=all_findings
        )

        # Mark scanned endpoints as assessed
        now = datetime.now(timezone.utc)
        for ep in endpoints:
            ep.assessment_status = "assessed"
            ep.last_assessed_at = now

        scan.status = "completed"
        scan.completed_at = now
        scan.duration_seconds = round(time.perf_counter() - start_ts, 2)
        db.commit()

        recompute_scan_metrics(db, scan)

        record_audit_log(
            db,
            action="SCAN_COMPLETED",
            username_override="scanner-engine",
            resource_type="scan",
            resource_id=scan.scan_uid,
            details={
                "target": target.name,
                "score": scan.overall_security_score,
                "findings": len(persisted),
                "duration_seconds": scan.duration_seconds,
            },
        )
    except Exception as exc:
        logger.exception("Fatal error executing scan %s", scan_id)
        try:
            scan = db.query(Scan).filter(Scan.id == scan_id).first()
            if scan:
                scan.status = "failed"
                scan.error_message = str(exc)
                scan.completed_at = datetime.now(timezone.utc)
                scan.duration_seconds = round(time.perf_counter() - start_ts, 2)
                db.commit()
        except Exception:
            pass
    finally:
        db.close()
