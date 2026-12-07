from __future__ import annotations

from fastapi.testclient import TestClient

from hermes_redteam.report import write_report
from hermes_redteam.server.app import create_app


def test_index_and_health(full_report, tmp_path):
    write_report(full_report, tmp_path)
    client = TestClient(create_app(tmp_path))
    index = client.get("/")
    assert index.status_code == 200
    assert "HERMES" in index.text
    health = client.get("/api/health").json()
    assert health["status"] == "ok"
    assert health["reports"] == 1
    assert health["latest"] == full_report.run_id


def test_reports_endpoints(full_report, tmp_path):
    write_report(full_report, tmp_path)
    client = TestClient(create_app(tmp_path))
    listing = client.get("/api/reports").json()
    assert listing["count"] == 1
    latest = client.get("/api/reports/latest").json()
    assert latest["run_id"] == full_report.run_id
    by_id = client.get(f"/api/reports/{full_report.run_id}").json()
    assert by_id["suite"] == "core"
    attacks = client.get("/api/attacks").json()
    assert attacks["count"] == 18


def test_missing_and_invalid_reports(tmp_path):
    client = TestClient(create_app(tmp_path))
    assert client.get("/api/reports/latest").status_code == 404
    assert client.get("/api/reports/not-a-run").status_code == 400
    assert client.get("/api/reports/run-20260101-000000-abcd").status_code == 404


def test_static_assets_are_served(full_report, tmp_path):
    write_report(full_report, tmp_path)
    client = TestClient(create_app(tmp_path))
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/styles.css").status_code == 200
    assert client.get("/favicon.svg").status_code == 200
