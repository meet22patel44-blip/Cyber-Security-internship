"""Shared scanner data structures, context helpers, and safe request wrappers."""

import hashlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import httpx

from app.models.target import ApiEndpoint, ApiTarget
from app.security.crypto import redact_headers, redact_json_or_text
from app.security.ssrf_guard import SSRFValidationError, safe_http_request


OWASP_API_NAMES = {
    "API1:2023": "Broken Object Level Authorization",
    "API2:2023": "Broken Authentication",
    "API3:2023": "Broken Object Property Level Authorization",
    "API4:2023": "Unrestricted Resource Consumption",
    "API5:2023": "Broken Function Level Authorization",
    "API6:2023": "Unrestricted Access to Sensitive Business Flows",
    "API7:2023": "Server Side Request Forgery",
    "API8:2023": "Security Misconfiguration",
    "API9:2023": "Improper Inventory Management",
    "API10:2023": "Unsafe Consumption of APIs",
}


@dataclass
class RawEvidence:
    evidence_type: str = "http_exchange"
    request_method: str = "GET"
    request_url: str = ""
    request_headers_redacted: Dict[str, Any] = field(default_factory=dict)
    response_status: Optional[int] = None
    response_headers: Dict[str, Any] = field(default_factory=dict)
    response_excerpt: str = ""
    test_identity_label: str = ""
    expected_behavior: str = ""
    actual_behavior: str = ""
    raw_notes: str = ""


@dataclass
class RawFinding:
    title: str
    description: str
    affected_endpoint: str
    http_method: str
    module_source: str
    severity: str
    confidence: str
    verification_status: str
    owasp_category: str
    reproduction_steps: str
    business_impact: str
    recommended_remediation: str
    endpoint_id: Optional[int] = None
    sensitivity_level: str = "medium"
    evidences: List[RawEvidence] = field(default_factory=list)

    @property
    def owasp_name(self) -> str:
        return OWASP_API_NAMES.get(self.owasp_category, self.owasp_category)

    def fingerprint(self, target_id: int) -> str:
        raw = f"{target_id}|{self.module_source}|{self.owasp_category}|{self.http_method.upper()}|{self.affected_endpoint}|{self.title}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]


@dataclass
class ScannerContext:
    target: ApiTarget
    endpoints: List[ApiEndpoint]
    test_config: Dict[str, Any]
    client: httpx.AsyncClient
    max_endpoints: int = 50

    def build_url(self, path: str) -> str:
        cleaned = path.strip()
        if cleaned.startswith("http://") or cleaned.startswith("https://"):
            return cleaned
        return urljoin(f"{self.target.base_url}/", cleaned.lstrip("/"))

    def identity_headers(self, identity_key: str) -> Dict[str, str]:
        ident = self.test_config.get(identity_key) or {}
        token = str(ident.get("token_value") or "").strip()
        if not token:
            return {}
        header_name = str(ident.get("header_name") or "Authorization").strip()
        prefix = str(ident.get("header_prefix") or "").strip()
        value = f"{prefix} {token}".strip() if prefix else token
        return {header_name: value}

    async def safe_request(
        self,
        method: str,
        path_or_url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, str]] = None,
    ) -> Optional[httpx.Response]:
        url = self.build_url(path_or_url)
        try:
            return await safe_http_request(
                self.client,
                method,
                url,
                allow_local_lab=self.target.allow_local_lab,
                allowed_domains=self.target.allowed_domains,
                headers=headers,
                params=params,
            )
        except (SSRFValidationError, httpx.HTTPError):
            return None


def make_http_evidence(
    *,
    method: str,
    url: str,
    req_headers: Optional[Dict[str, str]],
    resp: Optional[httpx.Response],
    identity_label: str = "",
    expected: str = "",
    actual: str = "",
    evidence_type: str = "http_exchange",
    notes: str = "",
) -> RawEvidence:
    resp_headers: Dict[str, str] = {}
    excerpt = ""
    status = None
    if resp is not None:
        status = resp.status_code
        resp_headers = redact_headers(dict(resp.headers))
        excerpt = redact_json_or_text(resp.text, max_len=900)
    return RawEvidence(
        evidence_type=evidence_type,
        request_method=method.upper(),
        request_url=url,
        request_headers_redacted=redact_headers(req_headers or {}),
        response_status=status,
        response_headers=resp_headers,
        response_excerpt=excerpt,
        test_identity_label=identity_label,
        expected_behavior=expected,
        actual_behavior=actual,
        raw_notes=notes,
    )
