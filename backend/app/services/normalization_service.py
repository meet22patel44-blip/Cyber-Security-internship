"""Finding deduplication, normalization, and database persistence service."""

from datetime import datetime, timezone
from typing import List

from sqlalchemy.orm import Session

from app.models.scan import Scan, Vulnerability, VulnerabilityEvidence
from app.models.target import ApiTarget
from app.scanners.base import RawFinding
from app.services.risk_scoring import calculate_finding_risk


def persist_normalized_findings(
    db: Session,
    *,
    scan: Scan,
    target: ApiTarget,
    raw_findings: List[RawFinding],
) -> List[Vulnerability]:
    """Deduplicate raw scanner findings, score each with risk breakdown, and store with evidence."""
    deduped: dict[str, RawFinding] = {}
    for f in raw_findings:
        fp = f.fingerprint(target.id)
        if fp not in deduped:
            deduped[fp] = f
        else:
            # Merge additional evidence onto existing finding
            deduped[fp].evidences.extend(f.evidences)

    persisted: List[Vulnerability] = []
    year = datetime.now(timezone.utc).year

    for idx, (fp, f) in enumerate(deduped.items(), start=1):
        risk_score, risk_breakdown = calculate_finding_risk(f, target)
        finding_uid = f"APISENT-{year}-{scan.id:03d}-{idx:03d}"

        vuln = Vulnerability(
            finding_uid=finding_uid,
            scan_id=scan.id,
            target_id=target.id,
            endpoint_id=f.endpoint_id,
            title=f.title[:250],
            description=f.description,
            affected_endpoint=f.affected_endpoint[:490],
            http_method=f.http_method[:16],
            module_source=f.module_source,
            severity=f.severity.lower(),
            confidence=f.confidence.lower(),
            verification_status=f.verification_status.lower(),
            owasp_category=f.owasp_category,
            owasp_name=f.owasp_name,
            risk_score=risk_score,
            risk_breakdown=risk_breakdown,
            reproduction_steps=f.reproduction_steps,
            business_impact=f.business_impact,
            recommended_remediation=f.recommended_remediation,
            fingerprint=fp,
        )
        db.add(vuln)
        db.flush()

        for ev in f.evidences[:10]:
            db.add(
                VulnerabilityEvidence(
                    vulnerability_id=vuln.id,
                    evidence_type=ev.evidence_type,
                    request_method=ev.request_method,
                    request_url=ev.request_url[:590],
                    request_headers_redacted=ev.request_headers_redacted,
                    response_status=ev.response_status,
                    response_headers=ev.response_headers,
                    response_excerpt=ev.response_excerpt,
                    test_identity_label=ev.test_identity_label[:95],
                    expected_behavior=ev.expected_behavior,
                    actual_behavior=ev.actual_behavior,
                    raw_notes=ev.raw_notes,
                )
            )

        persisted.append(vuln)

    db.commit()
    for v in persisted:
        db.refresh(v)
    return persisted
