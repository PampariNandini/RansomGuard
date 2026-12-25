import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.main import app
from app.core.config import CONFIG
from app.database.connection import get_db
from app.database.models import Base


@pytest.fixture
def api_client(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'api_test.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    TestingSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        expire_on_commit=False,
    )

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as client:
        yield client

    app.dependency_overrides.clear()
    engine.dispose()


def test_health_endpoint(api_client):
    response = api_client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
    assert response.json()["service"] == "RansomGuard"


def test_status_endpoint(api_client):
    response = api_client.get("/status")

    assert response.status_code == 200
    data = response.json()
    assert data["project"] == "RansomGuard"
    assert data["database"] == "connected"
    assert data["file_events"] == 0
    assert data["open_alerts"] == 0


def test_alerts_endpoint_and_filter(api_client):
    response = api_client.get("/alerts")

    assert response.status_code == 200
    assert isinstance(response.json(), list)

    response = api_client.get("/alerts?status=open&limit=10")
    assert response.status_code == 200


def test_events_endpoint_and_filter(api_client):
    response = api_client.get("/events")

    assert response.status_code == 200
    assert isinstance(response.json(), list)

    response = api_client.get("/events?event_type=modified&limit=10")
    assert response.status_code == 200


def test_reports_endpoint(api_client):
    response = api_client.get("/reports")

    assert response.status_code == 200
    data = response.json()
    assert data["summary"]["total_file_events"] == 0
    assert data["summary"]["total_alerts"] == 0
    assert data["summary"]["total_incidents"] == 0
    assert data["summary"]["total_quarantine_evidence"] == 0


def test_manual_scan_endpoint(api_client, monkeypatch):
    expected = {
        "threat_score": 25,
        "severity": "low",
        "signals": {},
    }

    monkeypatch.setattr(
        "app.api.main.DetectionEngine.analyze",
        lambda self: expected,
    )

    response = api_client.post("/scan")

    assert response.status_code == 200
    assert response.json()["result"] == expected


def test_settings_endpoint_updates_supported_value(api_client):
    original = CONFIG["detection"]["rapid_modification_threshold"]

    try:
        response = api_client.post(
            "/settings",
            json={"rapid_modification_threshold": 25},
        )

        assert response.status_code == 200
        assert response.json()["persistent"] is False
        assert CONFIG["detection"]["rapid_modification_threshold"] == 25
    finally:
        CONFIG["detection"]["rapid_modification_threshold"] = original


def test_settings_endpoint_rejects_invalid_value(api_client):
    response = api_client.post(
        "/settings",
        json={"rapid_modification_threshold": 0},
    )

    assert response.status_code == 422


def test_settings_endpoint_rejects_empty_update(api_client):
    response = api_client.post("/settings", json={})

    assert response.status_code == 400


def test_events_endpoint_rejects_invalid_limit(api_client):
    response = api_client.get("/events?limit=0")

    assert response.status_code == 422


def test_alerts_endpoint_rejects_invalid_status(api_client):
    response = api_client.get("/alerts?status=pending")

    assert response.status_code == 422



def test_manual_critical_scan_preserves_evidence(api_client, monkeypatch):
    expected = {
        "threat_score": 100,
        "severity": "critical",
        "incident_id": 7,
        "evidence_candidates": ["/sandbox/sample.txt"],
    }
    preserved = []

    class FakeQuarantineManager:
        def preserve_evidence(self, file_path, incident_id=None):
            preserved.append((file_path, incident_id))
            return {"status": "preserved", "quarantine_path": "/quarantine/sample.txt"}

    monkeypatch.setattr(
        "app.api.main.DetectionEngine.analyze",
        lambda self: expected.copy(),
    )
    monkeypatch.setattr(
        "app.api.main.QuarantineManager",
        FakeQuarantineManager,
    )

    response = api_client.post("/scan")

    assert response.status_code == 200
    assert preserved == [("/sandbox/sample.txt", 7)]
    assert response.json()["result"]["evidence_results"][0]["status"] == "preserved"


def test_manual_critical_scan_continues_when_evidence_copy_fails(
    api_client, monkeypatch
):
    expected = {
        "threat_score": 100,
        "severity": "critical",
        "incident_id": 8,
        "evidence_candidates": ["/sandbox/unavailable.txt"],
    }

    class FailingQuarantineManager:
        def preserve_evidence(self, file_path, incident_id=None):
            raise OSError("Simulated evidence-copy failure")

    monkeypatch.setattr(
        "app.api.main.DetectionEngine.analyze",
        lambda self: expected.copy(),
    )
    monkeypatch.setattr(
        "app.api.main.QuarantineManager",
        FailingQuarantineManager,
    )

    response = api_client.post("/scan")

    assert response.status_code == 200
    assert response.json()["result"]["evidence_results"] == []


def test_manual_scan_returns_server_error_when_detection_fails(
    api_client, monkeypatch
):
    def fail_analysis(self):
        raise RuntimeError("Simulated detection failure")

    monkeypatch.setattr(
        "app.api.main.DetectionEngine.analyze",
        fail_analysis,
    )

    response = api_client.post("/scan")

    assert response.status_code == 500
    assert response.json()["detail"] == "Manual scan failed."



def test_json_report_export_endpoint(api_client):
    response = api_client.get("/reports/export?format=json")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert 'filename="ransomguard_security_report.json"' in response.headers["content-disposition"]

    report = response.json()
    assert report["report_name"] == "RansomGuard Security Report"
    assert report["summary"]["total_file_events"] == 0


def test_csv_report_export_endpoint(api_client):
    response = api_client.get("/reports/export?format=csv")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert 'filename="ransomguard_security_report.csv"' in response.headers["content-disposition"]
    assert "record_type" in response.text


def test_report_export_rejects_invalid_format(api_client):
    response = api_client.get("/reports/export?format=xml")

    assert response.status_code == 422


def test_report_export_returns_server_error_on_failure(api_client, monkeypatch):
    def fail_report(db):
        raise RuntimeError("Simulated report failure")

    monkeypatch.setattr("app.api.main.build_full_report", fail_report)

    response = api_client.get("/reports/export?format=json")

    assert response.status_code == 500
    assert response.json()["detail"] == "Report export failed."


def test_settings_reject_alert_threshold_above_critical(api_client):
    original_alert = CONFIG["detection"]["alert_score_threshold"]
    original_critical = CONFIG["detection"]["critical_score_threshold"]

    try:
        response = api_client.post(
            "/settings",
            json={
                "alert_score_threshold": 90,
                "critical_score_threshold": 80,
            },
        )

        assert response.status_code == 422
        assert CONFIG["detection"]["alert_score_threshold"] == original_alert
        assert CONFIG["detection"]["critical_score_threshold"] == original_critical
    finally:
        CONFIG["detection"]["alert_score_threshold"] = original_alert
        CONFIG["detection"]["critical_score_threshold"] = original_critical
