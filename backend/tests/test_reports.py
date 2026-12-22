"""Phase 8 automated tests: PDF, JSON, and CSV Security Audit Report Generation."""

import csv
import io
import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import get_settings
from tests.conftest import auth_headers


def test_generate_and_download_pdf_json_csv_reports(client: TestClient, tmp_path: Path, monkeypatch):
    monkeypatch.setenv("REPORTS_DIR", str(tmp_path))
    get_settings.cache_clear()

    hdrs = auth_headers(client, "analyst", "Analyst@Sentinel123!")
    t_resp = client.post(
        "/api/v1/targets",
        headers=hdrs,
        json={
            "name": "Report Target",
            "base_url": "http://127.0.0.1:8001",
            "environment": "staging",
            "auth_type": "bearer_jwt",
            "authorized_scope": "Report test",
            "ownership_attested": True,
            "allow_local_lab": True,
        },
    )
    assert t_resp.status_code == 201
    target_id = t_resp.json()["id"]
    client.post(f"/api/v1/targets/{target_id}/verify", headers=hdrs)

    scan = client.post(
        "/api/v1/scans",
        headers=hdrs,
        json={"target_id": target_id, "modules_selected": ["misconfig"]},
    ).json()
    scan_id = scan["id"]

    # Generate PDF, JSON, CSV
    for fmt in ("pdf", "json", "csv"):
        gen = client.post(
            "/api/v1/reports/generate",
            headers=hdrs,
            json={"scan_id": scan_id, "format": fmt},
        )
        assert gen.status_code == 201, gen.text
        report_id = gen.json()["id"]

        dl = client.get(f"/api/v1/reports/{report_id}/download", headers=hdrs)
        assert dl.status_code == 200
        if fmt == "pdf":
            assert dl.content.startswith(b"%PDF")
        elif fmt == "json":
            parsed = json.loads(dl.text)
            assert parsed["scan"]["scan_uid"] == scan["scan_uid"]
            assert "Not an official FIRST CVSS" in parsed["report_metadata"]["risk_methodology_disclaimer"] or "do not represent official FIRST CVSS" in parsed["report_metadata"]["risk_methodology_disclaimer"]
        else:
            rows = list(csv.reader(io.StringIO(dl.text)))
            assert len(rows) >= 2

    # Download count incremented
    listed = client.get("/api/v1/reports", headers=hdrs).json()
    assert len(listed) == 3
    assert all(item["download_count"] == 1 for item in listed)
    get_settings.cache_clear()
