"""OpenAPI 3.x and Swagger 2.0 specification parser and sensitivity classifier."""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

import yaml


HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}

SENSITIVE_PATTERNS: List[Tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"/(admin|internal|superuser|system|config|debug|metrics|actuator)", re.I), "critical", "Administrative or internal operations path"),
    (re.compile(r"/(role|permission|privilege|user|account|staff|member)", re.I), "high", "Identity, role, or account management path"),
    (re.compile(r"/(payment|billing|invoice|order|transaction|wallet|card|bank)", re.I), "high", "Financial or transactional data resource"),
    (re.compile(r"/(token|auth|login|oauth|session|secret|key|credential|password)", re.I), "high", "Authentication or credential lifecycle path"),
    (re.compile(r"/(export|dump|backup|download|report|audit|log)", re.I), "medium", "Bulk data export or audit log path"),
    (re.compile(r"(webhook|callback|redirect|fetch|url|proxy)", re.I), "medium", "Outbound URL or webhook parameter indicator"),
]


@dataclass
class DiscoveredEndpointSpec:
    path: str
    method: str
    summary: str = ""
    operation_id: str = ""
    auth_required: bool = False
    security_schemes: List[str] = field(default_factory=list)
    parameters: List[Dict[str, Any]] = field(default_factory=list)
    response_schema: Dict[str, Any] = field(default_factory=dict)
    sensitivity_level: str = "low"
    sensitivity_reasons: List[str] = field(default_factory=list)


def _resolve_ref(doc: Dict[str, Any], ref: str) -> Dict[str, Any]:
    """Resolve local JSON Pointer references (#/components/schemas/...)."""
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return {}
    node: Any = doc
    for part in ref[2:].split("/"):
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return {}
    return node if isinstance(node, dict) else {}


def _extract_schema_summary(doc: Dict[str, Any], schema: Any, depth: int = 0) -> Dict[str, Any]:
    if not isinstance(schema, dict) or depth > 3:
        return {}
    if "$ref" in schema:
        schema = _resolve_ref(doc, schema["$ref"])
    schema_type = schema.get("type", "object" if "properties" in schema else "unknown")
    props = schema.get("properties")
    if isinstance(props, dict):
        return {
            "type": schema_type,
            "fields": {
                k: (v.get("type", "ref" if "$ref" in v else "any") if isinstance(v, dict) else "any")
                for k, v in list(props.items())[:25]
            },
        }
    if schema_type == "array" and isinstance(schema.get("items"), dict):
        return {
            "type": "array",
            "items": _extract_schema_summary(doc, schema["items"], depth + 1),
        }
    return {"type": schema_type}


def _classify_sensitivity(path: str, method: str, params: List[Dict[str, Any]]) -> Tuple[str, List[str]]:
    rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    highest = "low"
    reasons: List[str] = []

    target_text = f"{path} " + " ".join(p.get("name", "") for p in params)
    for pattern, level, reason in SENSITIVE_PATTERNS:
        if pattern.search(target_text):
            reasons.append(reason)
            if rank[level] > rank[highest]:
                highest = level

    if method.upper() in {"DELETE", "PUT", "PATCH"} and highest == "low":
        highest = "medium"
        reasons.append(f"State-mutating HTTP method ({method.upper()})")

    if re.search(r"\{[^}]+\}", path) and highest == "low":
        highest = "medium"
        reasons.append("Parameterized object identifier path (BOLA review candidate)")

    return highest, reasons


def parse_openapi_spec(raw_text: str) -> List[DiscoveredEndpointSpec]:
    """Parse OpenAPI 3.x or Swagger 2.0 text into normalized DiscoveredEndpointSpec items."""
    doc = yaml.safe_load(raw_text)
    if not isinstance(doc, dict):
        raise ValueError("OpenAPI document must parse to a mapping object.")
    if "openapi" not in doc and "swagger" not in doc:
        raise ValueError("Missing 'openapi' or 'swagger' root version field.")

    global_security = doc.get("security")
    global_auth_required = bool(isinstance(global_security, list) and len(global_security) > 0)
    global_schemes: List[str] = []
    if isinstance(global_security, list):
        for item in global_security:
            if isinstance(item, dict):
                global_schemes.extend(list(item.keys()))

    paths = doc.get("paths") or {}
    if not isinstance(paths, dict):
        return []

    results: List[DiscoveredEndpointSpec] = []

    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        path_params = path_item.get("parameters") or []

        for method_key, op in path_item.items():
            if method_key.lower() not in HTTP_METHODS or not isinstance(op, dict):
                continue

            combined_params = []
            for p in list(path_params) + list(op.get("parameters") or []):
                if isinstance(p, dict) and "$ref" in p:
                    p = _resolve_ref(doc, p["$ref"])
                if not isinstance(p, dict):
                    continue
                schema = p.get("schema") or {}
                if "$ref" in schema:
                    schema = _resolve_ref(doc, schema["$ref"])
                combined_params.append(
                    {
                        "name": str(p.get("name", "")),
                        "in": str(p.get("in", "query")),
                        "required": bool(p.get("required", False)),
                        "schema_type": str(schema.get("type", p.get("type", "string"))),
                    }
                )

            # Extract requestBody schema fields (OpenAPI 3.x)
            req_body = op.get("requestBody")
            if isinstance(req_body, dict):
                if "$ref" in req_body:
                    req_body = _resolve_ref(doc, req_body["$ref"])
                content = req_body.get("content") or {}
                json_media = content.get("application/json") or next(iter(content.values()), None)
                if isinstance(json_media, dict) and isinstance(json_media.get("schema"), dict):
                    summary = _extract_schema_summary(doc, json_media["schema"])
                    for field_name, field_type in (summary.get("fields") or {}).items():
                        combined_params.append(
                            {
                                "name": field_name,
                                "in": "body",
                                "required": False,
                                "schema_type": str(field_type),
                            }
                        )

            # Determine operation auth requirement
            if "security" in op:
                op_sec = op.get("security")
                if isinstance(op_sec, list) and len(op_sec) == 0:
                    auth_required = False
                    schemes: List[str] = []
                elif isinstance(op_sec, list):
                    auth_required = True
                    schemes = []
                    for item in op_sec:
                        if isinstance(item, dict):
                            schemes.extend(list(item.keys()))
                else:
                    auth_required = global_auth_required
                    schemes = list(global_schemes)
            else:
                auth_required = global_auth_required
                schemes = list(global_schemes)

            # Extract primary success response schema
            response_schema: Dict[str, Any] = {}
            responses = op.get("responses") or {}
            if isinstance(responses, dict):
                for code in ("200", "201", "default"):
                    resp_obj = responses.get(code)
                    if not isinstance(resp_obj, dict):
                        continue
                    if "$ref" in resp_obj:
                        resp_obj = _resolve_ref(doc, resp_obj["$ref"])
                    # OpenAPI 3
                    content = resp_obj.get("content") or {}
                    json_resp = content.get("application/json") or next(iter(content.values()), None)
                    if isinstance(json_resp, dict) and isinstance(json_resp.get("schema"), dict):
                        response_schema = _extract_schema_summary(doc, json_resp["schema"])
                        break
                    # Swagger 2
                    if isinstance(resp_obj.get("schema"), dict):
                        response_schema = _extract_schema_summary(doc, resp_obj["schema"])
                        break

            sens_level, sens_reasons = _classify_sensitivity(path, method_key, combined_params)

            results.append(
                DiscoveredEndpointSpec(
                    path=str(path),
                    method=method_key.upper(),
                    summary=str(op.get("summary") or op.get("description") or "")[:490],
                    operation_id=str(op.get("operationId") or "")[:190],
                    auth_required=auth_required,
                    security_schemes=sorted(set(schemes)),
                    parameters=combined_params,
                    response_schema=response_schema,
                    sensitivity_level=sens_level,
                    sensitivity_reasons=sens_reasons,
                )
            )

    return results
