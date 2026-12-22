"""Phase 3 automated tests: OpenAPI 3.x / Swagger 2.0 parsing and endpoint discovery."""

import json
from fastapi.testclient import TestClient

from app.scanners.openapi_parser import parse_openapi_spec
from tests.conftest import auth_headers


SAMPLE_OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "Sample Commerce API", "version": "1.0.0"},
    "security": [{"BearerAuth": []}],
    "components": {
        "securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}},
        "schemas": {
            "Order": {
                "type": "object",
                "properties": {
                    "id": {"type": "integer"},
                    "total": {"type": "number"},
                },
            }
        },
    },
    "paths": {
        "/api/v1/health": {
            "get": {
                "summary": "Public health check",
                "security": [],
                "responses": {"200": {"description": "OK"}},
            }
        },
        "/api/v1/orders/{order_id}": {
            "get": {
                "summary": "Retrieve customer order",
                "parameters": [
                    {
                        "name": "order_id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "integer"},
                    }
                ],
                "responses": {
                    "200": {
                        "description": "Order",
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/Order"}
                            }
                        },
                    }
                },
            }
        },
        "/api/v1/admin/users": {
            "get": {
                "summary": "List all users",
                "responses": {"200": {"description": "Users"}},
            }
        },
    },
}


def test_openapi_parser_extracts_methods_auth_schemas_and_sensitivity():
    parsed = parse_openapi_spec(json.dumps(SAMPLE_OPENAPI))
    assert len(parsed) == 3

    by_path = {ep.path: ep for ep in parsed}
    assert by_path["/api/v1/health"].auth_required is False
    assert by_path["/api/v1/orders/{order_id}"].auth_required is True
    assert by_path["/api/v1/orders/{order_id}"].sensitivity_level == "high"
    assert by_path["/api/v1/orders/{order_id}"].response_schema["fields"]["id"] == "integer"
    assert by_path["/api/v1/admin/users"].sensitivity_level == "critical"


def test_discovery_api_persists_and_filters_endpoints(client: TestClient):
    hdrs = auth_headers(client, "analyst", "Analyst@Sentinel123!")
    t_resp = client.post(
        "/api/v1/targets",
        headers=hdrs,
        json={
            "name": "Commerce Staging",
            "base_url": "https://api.example.com",
            "environment": "staging",
            "auth_type": "bearer_jwt",
            "authorized_scope": "OpenAPI discovery test",
            "ownership_attested": True,
            "openapi_spec_raw": json.dumps(SAMPLE_OPENAPI),
        },
    )
    assert t_resp.status_code == 201, t_resp.text
    target_id = t_resp.json()["id"]

    disc_resp = client.post(f"/api/v1/discovery/targets/{target_id}/run", headers=hdrs)
    assert disc_resp.status_code == 200, disc_resp.text
    assert disc_resp.json()["endpoints_discovered"] == 3

    list_resp = client.get(
        "/api/v1/discovery/endpoints",
        headers=hdrs,
        params={"target_id": target_id, "search": "admin"},
    )
    assert list_resp.status_code == 200
    items = list_resp.json()
    assert len(items) == 1
    assert items[0]["path"] == "/api/v1/admin/users"
    assert items[0]["sensitivity_level"] == "critical"
