"""Module 11: Professional PDF (ReportLab), JSON, and CSV security audit report generators."""

import csv
import io
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import List
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.models.scan import Scan, ScanModule, Vulnerability
from app.models.target import ApiTarget
from app.scanners.base import OWASP_API_NAMES


def _esc(val: object) -> str:
    return escape(str(val or ""))


def generate_json_report(
    output_path: Path,
    *,
    report_uid: str,
    target: ApiTarget,
    scan: Scan,
    modules: List[ScanModule],
    vulns: List[Vulnerability],
) -> None:
    """Write structured JSON audit report."""
    generated_at = datetime.now(timezone.utc).isoformat()
    payload = {
        "report_metadata": {
            "report_uid": report_uid,
            "platform": "APISentinel",
            "tagline": "Discover Vulnerabilities. Analyze Risks. Secure Your APIs.",
            "generated_at": generated_at,
            "risk_methodology_disclaimer": (
                "APISentinel risk scores are internal CVSS-inspired heuristics and do not represent official FIRST CVSS scores."
            ),
        },
        "target": {
            "id": target.id,
            "name": target.name,
            "base_url": target.base_url,
            "environment": target.environment,
            "auth_type": target.auth_type,
            "authorized_scope": target.authorized_scope,
            "is_verified": target.is_verified,
        },
        "scan": {
            "scan_uid": scan.scan_uid,
            "status": scan.status,
            "scan_type": scan.scan_type,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
            "duration_seconds": scan.duration_seconds,
            "endpoints_scanned": scan.endpoints_scanned,
            "overall_security_score": scan.overall_security_score,
            "risk_grade": scan.risk_grade,
            "counts": {
                "total": scan.total_findings,
                "critical": scan.critical_count,
                "high": scan.high_count,
                "medium": scan.medium_count,
                "low": scan.low_count,
                "informational": scan.info_count,
            },
            "modules": [
                {
                    "module_name": m.module_name,
                    "status": m.status,
                    "findings_count": m.findings_count,
                    "summary": m.summary_text,
                }
                for m in modules
            ],
        },
        "vulnerabilities": [
            {
                "finding_uid": v.finding_uid,
                "title": v.title,
                "severity": v.severity,
                "confidence": v.confidence,
                "verification_status": v.verification_status,
                "owasp_category": v.owasp_category,
                "owasp_name": v.owasp_name,
                "endpoint": v.affected_endpoint,
                "http_method": v.http_method,
                "module_source": v.module_source,
                "risk_score": v.risk_score,
                "risk_breakdown": v.risk_breakdown,
                "description": v.description,
                "reproduction_steps": v.reproduction_steps,
                "business_impact": v.business_impact,
                "recommended_remediation": v.recommended_remediation,
                "evidences": [
                    {
                        "evidence_type": ev.evidence_type,
                        "request_method": ev.request_method,
                        "request_url": ev.request_url,
                        "request_headers_redacted": ev.request_headers_redacted,
                        "response_status": ev.response_status,
                        "response_excerpt": ev.response_excerpt,
                        "test_identity_label": ev.test_identity_label,
                        "expected_behavior": ev.expected_behavior,
                        "actual_behavior": ev.actual_behavior,
                    }
                    for ev in v.evidences
                ],
            }
            for v in vulns
        ],
    }
    output_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def generate_csv_report(
    output_path: Path,
    *,
    report_uid: str,
    target: ApiTarget,
    scan: Scan,
    vulns: List[Vulnerability],
) -> None:
    """Write tabular CSV vulnerability audit export."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Report UID",
            "Project Name",
            "Scan ID",
            "Scan Status",
            "Finding UID",
            "Title",
            "Severity",
            "Confidence",
            "Verification Status",
            "OWASP Category",
            "OWASP Name",
            "HTTP Method",
            "Affected Endpoint",
            "Module",
            "Internal Risk Score (0-10)",
            "Business Impact",
            "Recommended Remediation",
        ]
    )
    for v in vulns:
        writer.writerow(
            [
                report_uid,
                target.name,
                scan.scan_uid,
                scan.status,
                v.finding_uid,
                v.title,
                v.severity,
                v.confidence,
                v.verification_status,
                v.owasp_category,
                v.owasp_name,
                v.http_method,
                v.affected_endpoint,
                v.module_source,
                v.risk_score,
                v.business_impact,
                v.recommended_remediation,
            ]
        )
    output_path.write_text(buf.getvalue(), encoding="utf-8")


def generate_pdf_report(
    output_path: Path,
    *,
    report_uid: str,
    target: ApiTarget,
    scan: Scan,
    modules: List[ScanModule],
    vulns: List[Vulnerability],
) -> None:
    """Generate a comprehensive 12-section PDF security audit report using ReportLab."""
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=LETTER,
        rightMargin=0.65 * inch,
        leftMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=f"APISentinel Security Audit - {target.name}",
        author="APISentinel Security Platform",
    )

    styles = getSampleStyleSheet()
    navy = colors.HexColor("#0f172a")
    royal = colors.HexColor("#2563eb")
    purple = colors.HexColor("#6d28d9")
    slate_bg = colors.HexColor("#f1f5f9")
    border_clr = colors.HexColor("#cbd5e1")

    cover_title = ParagraphStyle(
        "CoverTitle",
        parent=styles["Title"],
        fontSize=24,
        leading=30,
        textColor=navy,
        spaceAfter=10,
    )
    h1 = ParagraphStyle(
        "SectionH1",
        parent=styles["Heading1"],
        fontSize=14,
        leading=18,
        textColor=royal,
        spaceBefore=14,
        spaceAfter=6,
    )
    h2 = ParagraphStyle(
        "SubH2",
        parent=styles["Heading2"],
        fontSize=11,
        leading=15,
        textColor=navy,
        spaceBefore=8,
        spaceAfter=4,
    )
    body = ParagraphStyle(
        "Body",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1e293b"),
        spaceAfter=5,
    )
    mono = ParagraphStyle(
        "Mono",
        parent=styles["Code"],
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#0f172a"),
        backColor=slate_bg,
        borderPadding=4,
    )

    generated_dt = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    scan_dt = (scan.completed_at or scan.created_at).strftime("%Y-%m-%d %H:%M UTC")

    story = []

    # 1. COVER PAGE
    story.append(Spacer(1, 0.8 * inch))
    story.append(Paragraph("APISentinel", ParagraphStyle("Brand", fontSize=13, textColor=purple, spaceAfter=6)))
    story.append(Paragraph("API Security &amp; Vulnerability Audit Report", cover_title))
    story.append(Paragraph("<i>Discover Vulnerabilities. Analyze Risks. Secure Your APIs.</i>", body))
    story.append(Spacer(1, 0.35 * inch))

    cover_meta = [
        ["Project / API Name", _esc(target.name)],
        ["Target Base URL", _esc(target.base_url)],
        ["Environment", _esc(target.environment.upper())],
        ["Scan ID", _esc(scan.scan_uid)],
        ["Scan Date", _esc(scan_dt)],
        ["Assessment Status", _esc(scan.status.upper())],
        ["Report ID", _esc(report_uid)],
        ["Report Generation Date", _esc(generated_dt)],
        ["Overall Security Score", f"{scan.overall_security_score}/100 (Grade {scan.risk_grade})*"],
    ]
    cover_table = Table(cover_meta, colWidths=[2.2 * inch, 4.6 * inch])
    cover_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), slate_bg),
                ("TEXTCOLOR", (0, 0), (-1, -1), navy),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9.5),
                ("GRID", (0, 0), (-1, -1), 0.5, border_clr),
                ("PADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    story.append(cover_table)
    story.append(Spacer(1, 0.35 * inch))
    story.append(
        Paragraph(
            "*Note: APISentinel Security Scores and Risk Scores (0-10) use an internal CVSS-inspired heuristic "
            "and do not constitute official FIRST CVSS scores.",
            ParagraphStyle("Footnote", parent=body, fontSize=8, textColor=colors.grey),
        )
    )
    story.append(PageBreak())

    # 2. EXECUTIVE SUMMARY
    story.append(Paragraph("2. Executive Summary", h1))
    story.append(
        Paragraph(
            f"APISentinel conducted an authorized security assessment of <b>{_esc(target.name)}</b> "
            f"({_esc(target.base_url)}, environment: <b>{_esc(target.environment)}</b>) under Scan ID "
            f"<b>{_esc(scan.scan_uid)}</b>. Across {scan.endpoints_scanned} discovered endpoint(s), the platform "
            f"recorded <b>{scan.total_findings}</b> active finding(s): "
            f"{scan.critical_count} Critical, {scan.high_count} High, {scan.medium_count} Medium, "
            f"{scan.low_count} Low, and {scan.info_count} Informational.",
            body,
        )
    )
    story.append(
        Paragraph(
            f"The target achieved an overall APISentinel Security Score of <b>{scan.overall_security_score}/100 "
            f"(Grade {scan.risk_grade})</b>. Findings labeled <i>confirmed</i> represent reproducible observations "
            "under safe testing conditions, whereas findings labeled <i>potential</i> indicate defensive gaps or "
            "heuristics requiring operator verification.",
            body,
        )
    )

    # 3. TARGET API INFORMATION
    story.append(Paragraph("3. Target API Information", h1))
    target_rows = [
        ["Project Name", _esc(target.name)],
        ["Base URL", _esc(target.base_url)],
        ["Environment", _esc(target.environment)],
        ["Authentication Type", _esc(target.auth_type)],
        ["Ownership Verified", "Yes" if target.is_verified else "No"],
        ["Authorized Scope", _esc(target.authorized_scope)],
        ["Allowlisted Domains", _esc(", ".join(target.allowed_domains or []))],
    ]
    t_tbl = Table(target_rows, colWidths=[2.0 * inch, 4.8 * inch])
    t_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), slate_bg),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, border_clr),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(t_tbl)

    # 4. ASSESSMENT METHODOLOGY
    story.append(Paragraph("4. Assessment Methodology", h1))
    story.append(
        Paragraph(
            "Testing followed a non-destructive, scope-enforced assessment workflow aligned with the OWASP API Security "
            "Top 10 (2023). SSRF protections restricted requests strictly to the verified target allowlist. "
            "No brute-force, credential stuffing, denial-of-service flooding, or destructive mutations were executed. "
            "Risk scores (0.0–10.0) are derived from APISentinel's internal CVSS-inspired heuristic combining severity "
            "weight, confidence multiplier, exploitability indicators, and environment sensitivity (not official CVSS).",
            body,
        )
    )

    # 5. SCAN STATISTICS
    story.append(Paragraph("5. Scan Statistics", h1))
    mod_rows = [["Module", "Status", "Findings", "Summary"]]
    for m in modules:
        mod_rows.append(
            [_esc(m.module_name.upper()), _esc(m.status), str(m.findings_count), _esc(m.summary_text[:90])]
        )
    mod_tbl = Table(mod_rows, colWidths=[1.3 * inch, 1.0 * inch, 0.8 * inch, 3.7 * inch])
    mod_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, border_clr),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(mod_tbl)

    # 6. VULNERABILITY SUMMARY
    story.append(Paragraph("6. Vulnerability Summary", h1))
    if not vulns:
        story.append(Paragraph("No vulnerability findings recorded during this scan.", body))
    else:
        sum_rows = [["Finding ID", "Title", "Severity", "Status", "OWASP", "Score"]]
        for v in vulns:
            sum_rows.append(
                [
                    _esc(v.finding_uid),
                    _esc(v.title[:48]),
                    _esc(v.severity.upper()),
                    _esc(v.verification_status),
                    _esc(v.owasp_category),
                    str(v.risk_score),
                ]
            )
        sum_tbl = Table(sum_rows, colWidths=[1.35 * inch, 2.35 * inch, 0.75 * inch, 0.85 * inch, 0.9 * inch, 0.6 * inch])
        sum_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), royal),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.4, border_clr),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(sum_tbl)

    # 7. DETAILED VULNERABILITY FINDINGS & 8. EVIDENCE
    story.append(Paragraph("7. Detailed Vulnerability Findings", h1))
    for v in vulns:
        story.append(
            Paragraph(
                f"{_esc(v.finding_uid)} — {_esc(v.title)} [{_esc(v.severity.upper())} | {_esc(v.verification_status)}]",
                h2,
            )
        )
        story.append(
            Paragraph(
                f"<b>Endpoint:</b> {_esc(v.http_method)} {_esc(v.affected_endpoint)} &nbsp;|&nbsp; "
                f"<b>OWASP:</b> {_esc(v.owasp_category)} ({_esc(v.owasp_name)}) &nbsp;|&nbsp; "
                f"<b>Internal Risk Score:</b> {v.risk_score}/10.0 (Confidence: {_esc(v.confidence)})",
                body,
            )
        )
        story.append(Paragraph(f"<b>Description:</b> {_esc(v.description)}", body))
        story.append(Paragraph(f"<b>Business Impact:</b> {_esc(v.business_impact)}", body))
        story.append(Paragraph(f"<b>Reproduction:</b> {_esc(v.reproduction_steps)}", body))

    story.append(Paragraph("8. Technical Evidence (Redacted)", h1))
    if not any(v.evidences for v in vulns):
        story.append(Paragraph("No supplemental HTTP evidence payloads recorded.", body))
    else:
        for v in vulns:
            for ev in v.evidences[:2]:
                story.append(
                    Paragraph(
                        f"<b>{_esc(v.finding_uid)} ({_esc(ev.evidence_type)}):</b> "
                        f"{_esc(ev.request_method)} {_esc(ev.request_url)} "
                        f"[Status: {_esc(ev.response_status or 'N/A')}] "
                        f"{'Identity: ' + _esc(ev.test_identity_label) if ev.test_identity_label else ''}",
                        body,
                    )
                )
                if ev.expected_behavior or ev.actual_behavior:
                    story.append(
                        Paragraph(
                            f"Expected: {_esc(ev.expected_behavior)} | Actual: {_esc(ev.actual_behavior)}",
                            mono,
                        )
                    )
                if ev.response_excerpt:
                    story.append(Paragraph(_esc(ev.response_excerpt[:350]), mono))

    # 9. OWASP MAPPING
    story.append(Paragraph("9. OWASP API Security Top 10 (2023) Mapping", h1))
    owasp_counts = Counter(
        v.owasp_category
        for v in vulns
        if v.verification_status not in {"false_positive", "remediated"}
    )
    owasp_rows = [["Category", "Name", "Active Findings"]]
    for cat, name in OWASP_API_NAMES.items():
        owasp_rows.append([cat, name, str(owasp_counts.get(cat, 0))])
    owasp_tbl = Table(owasp_rows, colWidths=[1.2 * inch, 4.3 * inch, 1.3 * inch])
    owasp_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.4, border_clr),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(owasp_tbl)

    # 10. RISK ANALYSIS
    story.append(Paragraph("10. Risk Analysis", h1))
    story.append(
        Paragraph(
            f"The overall Security Score of <b>{scan.overall_security_score}/100 (Grade {scan.risk_grade})</b> "
            "reflects weighted deductions across active Critical, High, Medium, Low, and Informational findings. "
            "Confirmed authentication (API2) and object/function authorization (API1/API5) defects carry the highest "
            "exploitability weighting because they expose data or administrative functions directly over the network.",
            body,
        )
    )

    # 11. REMEDIATION RECOMMENDATIONS
    story.append(Paragraph("11. Remediation Recommendations", h1))
    if not vulns:
        story.append(Paragraph("Continue periodic regression scans during CI/CD releases.", body))
    else:
        seen_recs = set()
        for v in sorted(vulns, key=lambda x: x.risk_score, reverse=True):
            if v.recommended_remediation not in seen_recs:
                seen_recs.add(v.recommended_remediation)
                story.append(
                    Paragraph(
                        f"• <b>[{_esc(v.severity.upper())}] {_esc(v.owasp_category)}:</b> {_esc(v.recommended_remediation)}",
                        body,
                    )
                )

    # 12. CONCLUSION
    story.append(Paragraph("12. Conclusion", h1))
    story.append(
        Paragraph(
            f"Assessment {scan.scan_uid} for {target.name} completed in {scan.duration_seconds}s. "
            "Prioritize remediating confirmed Critical and High vulnerabilities first, verify fixes by running "
            "a follow-up scan in APISentinel, and use the Scan History comparison view to validate risk reduction.",
            body,
        )
    )

    doc.build(story)
