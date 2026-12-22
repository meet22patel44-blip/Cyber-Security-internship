"""Module 9: CVSS-Inspired Internal Risk Scoring Engine (Non-Official Heuristic)."""

from typing import Any, Dict, List, Tuple

from app.models.target import ApiTarget
from app.scanners.base import RawFinding


SEVERITY_BASE_WEIGHTS = {
    "critical": 9.2,
    "high": 7.5,
    "medium": 5.0,
    "low": 2.6,
    "informational": 0.8,
}

CONFIDENCE_MULTIPLIERS = {
    "high": 1.0,
    "medium": 0.88,
    "low": 0.72,
}


def calculate_finding_risk(
    finding: RawFinding,
    target: ApiTarget,
) -> Tuple[float, Dict[str, Any]]:
    """Compute a documented 0.0-10.0 CVSS-inspired internal risk score and breakdown."""
    sev = finding.severity.lower()
    conf = finding.confidence.lower()
    env = (target.environment or "development").lower()

    base = SEVERITY_BASE_WEIGHTS.get(sev, 2.6)
    conf_mult = CONFIDENCE_MULTIPLIERS.get(conf, 0.85)
    potential_penalty = -0.5 if finding.verification_status == "potential" else 0.0

    # Exploitability indicator
    if finding.owasp_category in {"API2:2023", "API1:2023", "API5:2023"} and finding.verification_status == "confirmed":
        exploitability_adj = 0.5
        exploitability_label = "High (directly reachable auth/access control weakness)"
    elif finding.module_source == "headers" and sev in {"low", "informational"}:
        exploitability_adj = -0.3
        exploitability_label = "Low (defense-in-depth hardening)"
    else:
        exploitability_adj = 0.1
        exploitability_label = "Moderate (conditional or configuration-dependent)"

    # Business impact indicator by environment and endpoint sensitivity
    impact_adj = 0.0
    if env == "production":
        impact_adj += 0.5
    elif env == "staging":
        impact_adj += 0.2
    else:
        impact_adj -= 0.2

    if finding.sensitivity_level == "critical":
        impact_adj += 0.3
    elif finding.sensitivity_level == "high":
        impact_adj += 0.15

    raw_score = (base * conf_mult) + potential_penalty + exploitability_adj + impact_adj
    final_score = round(max(0.0, min(10.0, raw_score)), 1)

    breakdown = {
        "methodology": "APISentinel Internal CVSS-Inspired Heuristic (Not an official FIRST CVSS score)",
        "base_severity_weight": base,
        "confidence_multiplier": conf_mult,
        "potential_finding_adjustment": potential_penalty,
        "exploitability_indicator": exploitability_label,
        "exploitability_adjustment": exploitability_adj,
        "environment": env,
        "sensitivity_level": finding.sensitivity_level,
        "business_impact_adjustment": round(impact_adj, 2),
        "calculated_risk_score": final_score,
    }
    return final_score, breakdown


def calculate_scan_security_score(severities: List[str]) -> Tuple[float, str, Dict[str, int]]:
    """Calculate overall scan Security Score (0-100) and letter grade from active findings."""
    counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "informational": 0,
    }
    for s in severities:
        key = s.lower()
        if key in counts:
            counts[key] += 1

    def _bucket_penalty(n: int, first_pen: float, extra_pen: float, cap: float) -> float:
        if n <= 0:
            return 0.0
        total = first_pen + (n - 1) * extra_pen
        return min(cap, total)

    deduction = (
        _bucket_penalty(counts["critical"], 18.0, 10.0, 45.0)
        + _bucket_penalty(counts["high"], 10.0, 5.5, 30.0)
        + _bucket_penalty(counts["medium"], 4.5, 2.5, 15.0)
        + _bucket_penalty(counts["low"], 1.5, 0.8, 7.0)
        + _bucket_penalty(counts["informational"], 0.3, 0.3, 3.0)
    )
    score = round(max(0.0, min(100.0, 100.0 - deduction)), 1)

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return score, grade, counts
