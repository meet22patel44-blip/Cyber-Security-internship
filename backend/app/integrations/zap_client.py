"""Module 7: OWASP ZAP REST API integration for passive and gated active scanning."""

import asyncio
import logging
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

from app.scanners.base import RawEvidence, RawFinding


logger = logging.getLogger(__name__)


def map_zap_alert_to_owasp_api(alert: Dict[str, Any]) -> str:
    """Map OWASP ZAP alert metadata (name, CWE, WASC) to OWASP API Security Top 10 (2023)."""
    name = str(alert.get("alert") or alert.get("name") or "").lower()
    cwe = str(alert.get("cweid") or "")

    if any(k in name for k in ("cors", "header", "csp", "hsts", "x-content-type", "x-frame", "cookie", "server leaks", "trace", "stack trace")):
        return "API8:2023"
    if any(k in name for k in ("auth", "jwt", "session", "token", "credential")) or cwe in {"287", "384", "613"}:
        return "API2:2023"
    if any(k in name for k in ("idor", "object level", "insecure direct")) or cwe in {"639"}:
        return "API1:2023"
    if any(k in name for k in ("privilege", "access control", "authorization")) or cwe in {"284", "285", "862", "863"}:
        return "API5:2023"
    if any(k in name for k in ("ssrf", "server side request")) or cwe in {"918"}:
        return "API7:2023"
    if any(k in name for k in ("information disclosure", "sensitive", "pii", "exposure")) or cwe in {"200", "209"}:
        return "API3:2023"
    if any(k in name for k in ("rate limit", "dos", "resource")) or cwe in {"770", "400"}:
        return "API4:2023"
    if any(k in name for k in ("swagger", "openapi", "backup", "directory", "inventory")):
        return "API9:2023"
    return "API8:2023"


def normalize_zap_risk(risk_str: str) -> str:
    r = risk_str.strip().lower()
    if r == "high":
        return "high"
    if r == "medium":
        return "medium"
    if r == "low":
        return "low"
    return "informational"


def normalize_zap_confidence(conf_str: str) -> str:
    c = conf_str.strip().lower()
    if c in {"high", "confirmed"}:
        return "high"
    if c == "medium":
        return "medium"
    return "low"


class ZapClient:
    """Async client for communicating with an OWASP ZAP daemon via its REST API."""

    def __init__(self, api_url: str, api_key: str = "", timeout: float = 15.0):
        self.api_url = api_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def _params(self, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        params = dict(extra or {})
        if self.api_key:
            params["apikey"] = self.api_key
        return params

    async def check_health(self, client: Optional[httpx.AsyncClient] = None) -> Tuple[bool, str]:
        """Verify ZAP daemon connectivity and retrieve ZAP version."""
        owns_client = client is None
        if owns_client:
            client = httpx.AsyncClient(timeout=self.timeout)
        try:
            resp = await client.get(f"{self.api_url}/JSON/core/view/version/", params=self._params())
            if resp.status_code == 200:
                data = resp.json()
                return True, str(data.get("version", "connected"))
            return False, f"ZAP returned HTTP {resp.status_code}"
        except httpx.HTTPError as exc:
            return False, f"Unable to connect to OWASP ZAP at {self.api_url}: {exc}"
        finally:
            if owns_client:
                await client.aclose()

    async def run_assessment(
        self,
        *,
        target_name: str,
        base_url: str,
        environment: str,
        zap_mode: str,
        is_verified_or_lab: bool,
        seed_urls: Optional[List[str]] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> Tuple[str, str, List[RawFinding]]:
        """Execute configured ZAP scan (`passive_only` or `active_isolated`) and return normalized findings."""
        if zap_mode == "disabled":
            return "skipped", "OWASP ZAP disabled for this scan.", []

        # Safety policy: never run active scans against production or unverified targets
        effective_active = zap_mode == "active_isolated"
        if effective_active and (environment.lower() == "production" or not is_verified_or_lab):
            effective_active = False

        async with httpx.AsyncClient(timeout=self.timeout, transport=transport, trust_env=False) as client:
            ok, info = await self.check_health(client)
            if not ok:
                return "skipped", info, []

            ctx_name = f"APISentinel_{target_name[:30].replace(' ', '_')}"
            await client.get(
                f"{self.api_url}/JSON/context/action/newContext/",
                params=self._params({"contextName": ctx_name}),
            )
            parsed = urlparse(base_url)
            regex = f"{parsed.scheme}://{parsed.netloc}.*"
            await client.get(
                f"{self.api_url}/JSON/context/action/includeInContext/",
                params=self._params({"contextName": ctx_name, "regex": regex}),
            )

            # Seed target URLs into ZAP's passive scan tree
            for u in ([base_url] + list(seed_urls or []))[:15]:
                await client.get(
                    f"{self.api_url}/JSON/core/action/accessUrl/",
                    params=self._params({"url": u, "followRedirects": "false"}),
                )

            # Run Spider (bounded wait)
            spider_resp = await client.get(
                f"{self.api_url}/JSON/spider/action/scan/",
                params=self._params({"url": base_url, "maxChildren": "15", "contextName": ctx_name}),
            )
            spider_id = str(spider_resp.json().get("scan", "0")) if spider_resp.status_code == 200 else "0"
            for _ in range(10):
                st = await client.get(
                    f"{self.api_url}/JSON/spider/view/status/",
                    params=self._params({"scanId": spider_id}),
                )
                if st.status_code == 200 and int(st.json().get("status", "100")) >= 100:
                    break
                await asyncio.sleep(0.5)

            # Wait briefly for passive scan queue
            for _ in range(10):
                ps = await client.get(
                    f"{self.api_url}/JSON/pscan/view/recordsToScan/",
                    params=self._params(),
                )
                if ps.status_code == 200 and int(ps.json().get("recordsToScan", "0")) == 0:
                    break
                await asyncio.sleep(0.4)

            mode_label = "passive_only"
            if effective_active:
                mode_label = "active_isolated"
                ascan_resp = await client.get(
                    f"{self.api_url}/JSON/ascan/action/scan/",
                    params=self._params({"url": base_url, "recurse": "true"}),
                )
                ascan_id = str(ascan_resp.json().get("scan", "0")) if ascan_resp.status_code == 200 else "0"
                for _ in range(15):
                    st = await client.get(
                        f"{self.api_url}/JSON/ascan/view/status/",
                        params=self._params({"scanId": ascan_id}),
                    )
                    if st.status_code == 200 and int(st.json().get("status", "100")) >= 100:
                        break
                    await asyncio.sleep(0.5)

            alerts_resp = await client.get(
                f"{self.api_url}/JSON/core/view/alerts/",
                params=self._params({"baseurl": base_url, "start": "0", "count": "100"}),
            )
            raw_alerts = alerts_resp.json().get("alerts", []) if alerts_resp.status_code == 200 else []
            findings = [self._alert_to_finding(a, base_url) for a in raw_alerts if isinstance(a, dict)]

            summary = f"ZAP v{info} completed ({mode_label}); retrieved {len(findings)} alert(s)."
            return "completed", summary, findings

    @staticmethod
    def _alert_to_finding(alert: Dict[str, Any], base_url: str) -> RawFinding:
        title = str(alert.get("alert") or alert.get("name") or "OWASP ZAP Alert")
        url = str(alert.get("url") or base_url)
        parsed = urlparse(url)
        endpoint_path = parsed.path or "/"
        method = str(alert.get("method") or "GET").upper()
        severity = normalize_zap_risk(str(alert.get("risk") or "Informational"))
        confidence = normalize_zap_confidence(str(alert.get("confidence") or "Medium"))
        ver_status = "confirmed" if confidence == "high" else "potential"
        owasp_cat = map_zap_alert_to_owasp_api(alert)

        return RawFinding(
            title=f"[OWASP ZAP] {title}",
            description=str(alert.get("description") or title),
            affected_endpoint=endpoint_path,
            http_method=method,
            module_source="zap",
            severity=severity,
            confidence=confidence,
            verification_status=ver_status,
            owasp_category=owasp_cat,
            reproduction_steps=f"Observed by OWASP ZAP on {method} {url}.",
            business_impact="Identified via OWASP ZAP API security analysis; review alert context and affected endpoint.",
            recommended_remediation=str(
                alert.get("solution") or "Apply OWASP API security hardening guidance for this category."
            ),
            evidences=[
                RawEvidence(
                    evidence_type="zap_alert",
                    request_method=method,
                    request_url=url,
                    expected_behavior="No OWASP ZAP security alert triggered.",
                    actual_behavior=str(alert.get("evidence") or alert.get("other") or title)[:900],
                    raw_notes=f"PluginId={alert.get('pluginId', '')}, CWE={alert.get('cweid', '')}, WASC={alert.get('wascid', '')}",
                )
            ],
        )
