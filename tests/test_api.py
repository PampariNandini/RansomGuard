import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from datetime import datetime, timezone, timedelta

from app.api.main import app
from app.core.config import CONFIG
from app.database.connection import get_db
from app.security.auth import get_current_user
from app.database.models import (
    Base, Incident, SecurityAlert, DetectionScan,
    DetectionSignal, FileEvent, QuarantineEvidence, AuditLog,
)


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
    app.dependency_overrides[get_current_user] = lambda: {
        "username": "test-admin", "role": "admin"
    }

    with TestClient(app) as client:
        client.testing_session_factory = TestingSessionLocal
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



def test_scan_history_persists_signals(api_client, monkeypatch):
    expected = {
        "threat_score": 75,
        "severity": "high",
        "event_count": 12,
        "modified_count": 8,
        "rename_count": 2,
        "process_count": 3,
        "signals": {
            "burst_modification": {
                "weight": 15,
                "observed": 8,
                "threshold": 8,
                "evidence": "8 modifications in 10 seconds",
            },
            "high_entropy": {
                "weight": 25,
                "observed": 7.8,
                "threshold": 7.2,
                "evidence": "High entropy file detected",
            },
        },
    }

    monkeypatch.setattr(
        "app.api.main.DetectionEngine.analyze",
        lambda self: expected.copy(),
    )

    scan_response = api_client.post("/scan")
    assert scan_response.status_code == 200

    history_response = api_client.get("/scans")
    assert history_response.status_code == 200

    history = history_response.json()
    assert len(history) == 1
    assert history[0]["threat_score"] == 75
    assert history[0]["severity"] == "high"
    assert history[0]["event_count"] == 12
    assert len(history[0]["signals"]) == 2

    signals = {item["name"]: item for item in history[0]["signals"]}
    assert signals["burst_modification"]["weight"] == 15
    assert signals["burst_modification"]["evidence"] == (
        "8 modifications in 10 seconds"
    )
    assert signals["high_entropy"]["weight"] == 25


def test_scan_history_persists_scan_without_signals(api_client, monkeypatch):
    monkeypatch.setattr(
        "app.api.main.DetectionEngine.analyze",
        lambda self: {
            "threat_score": 0,
            "severity": "low",
            "signals": {},
        },
    )

    response = api_client.post("/scan")
    assert response.status_code == 200

    history = api_client.get("/scans").json()
    assert len(history) == 1
    assert history[0]["threat_score"] == 0
    assert history[0]["signals"] == []


def test_scan_history_limit_validation(api_client):
    assert api_client.get("/scans?limit=0").status_code == 422
    assert api_client.get("/scans?limit=1001").status_code == 422


def seed_incident_investigation(client):
    db = client.testing_session_factory()
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    try:
        incident = Incident(
            title="Ransomware-like activity",
            description="Test incident for investigation.",
            severity="critical",
            status="open",
            threat_score=95,
            created_at=now - timedelta(minutes=10),
        )
        db.add(incident)
        db.flush()

        alert = SecurityAlert(
            title="High file modification activity",
            description="Behavioral detection alert.",
            threat_score=95,
            severity="critical",
            status="open",
            timestamp=now - timedelta(minutes=9),
            incident_id=incident.id,
        )
        db.add(alert)

        scan = DetectionScan(
            timestamp=now - timedelta(minutes=8),
            threat_score=95,
            severity="critical",
            event_count=20,
            modified_count=15,
            rename_count=5,
            process_count=2,
            alert_created=True,
            incident_created=True,
            incident_id=incident.id,
        )
        db.add(scan)
        db.flush()

        db.add(DetectionSignal(
            scan_id=scan.id,
            signal_name="rapid_modification",
            weight=40,
            observed_value="15",
            threshold_value="8",
            evidence="15 modifications observed.",
        ))

        db.add(FileEvent(
            event_type="modified",
            source_path="/sandbox/test.txt",
            timestamp=now - timedelta(minutes=7),
        ))

        db.add(FileEvent(
            event_type="modified",
            source_path="/sandbox/before_incident.txt",
            timestamp=now - timedelta(minutes=20),
        ))

        db.add(QuarantineEvidence(
            incident_id=incident.id,
            original_path="/sandbox/test.txt",
            quarantine_path="/evidence/test.txt",
            sha256="a" * 64,
            file_size=128,
            simulation_mode=True,
            action="evidence_copy",
            created_at=now - timedelta(minutes=6),
        ))

        db.commit()
        return incident.id
    finally:
        db.close()


def test_incidents_endpoint_lists_and_filters(api_client):
    incident_id = seed_incident_investigation(api_client)

    response = api_client.get("/incidents")
    assert response.status_code == 200
    assert any(item["id"] == incident_id for item in response.json())

    response = api_client.get("/incidents?status=open")
    assert response.status_code == 200
    assert all(item["status"] == "open" for item in response.json())

    response = api_client.get("/incidents?status=closed")
    assert response.status_code == 200
    assert response.json() == []


def test_incident_detail_returns_investigation(api_client):
    incident_id = seed_incident_investigation(api_client)

    response = api_client.get(f"/incidents/{incident_id}")
    assert response.status_code == 200

    data = response.json()
    assert data["incident"]["id"] == incident_id
    assert data["incident"]["severity"] == "critical"
    assert data["investigation"]["counts"]["alerts"] == 1
    assert data["investigation"]["counts"]["detection_scans"] == 1
    assert data["investigation"]["counts"]["filesystem_events"] == 1
    assert data["investigation"]["counts"]["evidence_copies"] == 1


def test_incident_timeline_includes_linked_and_correlated_records(api_client):
    incident_id = seed_incident_investigation(api_client)

    response = api_client.get(f"/incidents/{incident_id}/timeline")
    assert response.status_code == 200

    data = response.json()
    timeline = data["timeline"]

    assert data["incident_id"] == incident_id
    assert data["counts"]["timeline_entries"] == 4

    sources = {item["source"] for item in timeline}
    assert sources == {
        "SecurityAlert",
        "DetectionScan",
        "FileEvent",
        "QuarantineEvidence",
    }

    correlations = {
        item["source"]: item["correlation"]
        for item in timeline
    }
    assert correlations["SecurityAlert"] == "directly_linked"
    assert correlations["DetectionScan"] == "directly_linked"
    assert correlations["QuarantineEvidence"] == "directly_linked"
    assert correlations["FileEvent"] == "time_correlated"

    scan_entry = next(
        item for item in timeline
        if item["source"] == "DetectionScan"
    )
    assert scan_entry["signals"][0]["name"] == "rapid_modification"

    event_paths = [
        item.get("source_path")
        for item in timeline
        if item["source"] == "FileEvent"
    ]
    assert "/sandbox/test.txt" in event_paths
    assert "/sandbox/before_incident.txt" not in event_paths

    assert data["correlation_notes"]["time_correlated"]


def test_incident_routes_return_404_for_missing_incident(api_client):
    assert api_client.get("/incidents/99999").status_code == 404
    assert api_client.get("/incidents/99999/timeline").status_code == 404


def test_incidents_endpoint_rejects_invalid_parameters(api_client):
    assert api_client.get("/incidents?status=pending").status_code == 422
    assert api_client.get("/incidents?limit=0").status_code == 422


def test_close_alert_endpoint(api_client):
    db = api_client.testing_session_factory()
    try:
        alert = SecurityAlert(
            title="Test alert",
            description="Test description",
            threat_score=70,
            severity="high",
            status="open",
        )
        db.add(alert)
        db.commit()
        alert_id = alert.id
    finally:
        db.close()

    response = api_client.post(f"/alerts/{alert_id}/close")
    assert response.status_code == 200
    assert response.json()["status"] == "closed"

    db = api_client.testing_session_factory()
    try:
        assert db.get(SecurityAlert, alert_id).status == "closed"
    finally:
        db.close()


def test_close_alert_returns_404_for_missing_alert(api_client):
    response = api_client.post("/alerts/99999/close")
    assert response.status_code == 404


def test_resolve_incident_closes_linked_alerts(api_client):
    db = api_client.testing_session_factory()
    try:
        incident = Incident(
            title="Test incident",
            description="Test investigation",
            severity="critical",
            status="open",
            threat_score=95,
        )
        db.add(incident)
        db.flush()

        alert = SecurityAlert(
            title="Linked alert",
            description="Linked to test incident",
            threat_score=95,
            severity="critical",
            status="open",
            incident_id=incident.id,
        )
        db.add(alert)
        db.commit()
        incident_id = incident.id
        alert_id = alert.id
    finally:
        db.close()

    response = api_client.post(
        f"/incidents/{incident_id}/resolve"
    )
    assert response.status_code == 200
    assert response.json()["status"] == "closed"
    assert response.json()["resolved_at"] is not None

    db = api_client.testing_session_factory()
    try:
        assert db.get(Incident, incident_id).status == "closed"
        assert db.get(Incident, incident_id).resolved_at is not None
        assert db.get(SecurityAlert, alert_id).status == "closed"
    finally:
        db.close()


def test_resolve_incident_returns_404_for_missing_incident(api_client):
    response = api_client.post("/incidents/99999/resolve")
    assert response.status_code == 404


def test_protected_endpoint_rejects_unauthenticated_request(api_client):
    app.dependency_overrides.pop(get_current_user, None)
    try:
        response = api_client.get("/status")
        assert response.status_code == 401
    finally:
        app.dependency_overrides[get_current_user] = lambda: {
            "username": "test-admin", "role": "admin"
        }


def test_analyst_cannot_change_detection_settings(api_client):
    app.dependency_overrides[get_current_user] = lambda: {
        "username": "test-analyst", "role": "analyst"
    }
    try:
        response = api_client.post(
            "/settings",
            json={"rapid_modification_threshold": 25},
        )
        assert response.status_code == 403
    finally:
        app.dependency_overrides[get_current_user] = lambda: {
            "username": "test-admin", "role": "admin"
        }


def test_alert_closure_creates_audit_record(api_client):
    db = api_client.testing_session_factory()
    try:
        alert = SecurityAlert(
            title="Audit test alert",
            description="Test audit trail",
            threat_score=70,
            severity="high",
            status="open",
        )
        db.add(alert)
        db.commit()
        alert_id = alert.id
    finally:
        db.close()

    response = api_client.post(f"/alerts/{alert_id}/close")
    assert response.status_code == 200

    db = api_client.testing_session_factory()
    try:
        audit = db.query(AuditLog).filter_by(
            action="alert.closed",
            resource_id=str(alert_id),
        ).one()
        assert audit.actor == "test-admin"
        assert audit.role == "admin"
        assert audit.resource_type == "SecurityAlert"
    finally:
        db.close()



def test_audit_logs_endpoint_returns_records_and_filters(api_client):
    db = api_client.testing_session_factory()
    try:
        db.add_all([
            AuditLog(
                actor="test-admin",
                role="admin",
                action="incident.resolved",
                resource_type="Incident",
                resource_id="101",
                details='{"source": "test"}',
                source_ip="127.0.0.1",
            ),
            AuditLog(
                actor="test-analyst",
                role="analyst",
                action="detection.scan",
                resource_type="DetectionScan",
                resource_id="202",
            ),
        ])
        db.commit()
    finally:
        db.close()

    response = api_client.get("/audit-logs")
    assert response.status_code == 200
    records = response.json()
    assert len(records) == 2
    assert all("password" not in item for item in records)

    response = api_client.get(
        "/audit-logs",
        params={"actor": "test-admin", "action": "incident.resolved"},
    )
    assert response.status_code == 200
    filtered = response.json()
    assert len(filtered) == 1
    assert filtered[0]["actor"] == "test-admin"
    assert filtered[0]["resource_id"] == "101"
    assert filtered[0]["resource_type"] == "Incident"


def test_analyst_cannot_access_audit_logs(api_client):
    app.dependency_overrides[get_current_user] = lambda: {
        "username": "test-analyst",
        "role": "analyst",
    }
    try:
        response = api_client.get("/audit-logs")
        assert response.status_code == 403
    finally:
        app.dependency_overrides[get_current_user] = lambda: {
            "username": "test-admin",
            "role": "admin",
        }


def test_audit_logs_reject_invalid_pagination(api_client):
    response = api_client.get("/audit-logs?limit=0")
    assert response.status_code == 422

    response = api_client.get("/audit-logs?offset=-1")
    assert response.status_code == 422



def test_all_security_operations_create_audit_records(api_client, monkeypatch):
    from app.core.config import CONFIG

    # 1. Detection scan
    monkeypatch.setattr(
        "app.api.main.DetectionEngine.analyze",
        lambda self: {
            "threat_score": 25,
            "severity": "low",
            "event_count": 3,
            "modified_count": 2,
            "rename_count": 0,
            "process_count": 1,
            "signals": {},
        },
    )

    scan_response = api_client.post("/scan")
    assert scan_response.status_code == 200

    # 2. Alert closure
    db = api_client.testing_session_factory()
    try:
        alert = SecurityAlert(
            title="Audit verification alert",
            description="Temporary test alert",
            threat_score=70,
            severity="high",
            status="open",
        )
        db.add(alert)
        db.commit()
        alert_id = alert.id
    finally:
        db.close()

    assert api_client.post(
        f"/alerts/{alert_id}/close"
    ).status_code == 200

    # 3. Incident resolution
    db = api_client.testing_session_factory()
    try:
        incident = Incident(
            title="Audit verification incident",
            description="Temporary test incident",
            severity="high",
            status="open",
            threat_score=70,
        )
        db.add(incident)
        db.commit()
        incident_id = incident.id
    finally:
        db.close()

    assert api_client.post(
        f"/incidents/{incident_id}/resolve"
    ).status_code == 200

    # 4. Settings update
    original = CONFIG["detection"]["rapid_modification_threshold"]
    try:
        settings_response = api_client.post(
            "/settings",
            json={"rapid_modification_threshold": original + 1},
        )
        assert settings_response.status_code == 200
    finally:
        CONFIG["detection"]["rapid_modification_threshold"] = original

    # Verify records persisted in the same test database.
    db = api_client.testing_session_factory()
    try:
        records = db.query(AuditLog).order_by(AuditLog.id).all()
        actions = {record.action for record in records}

        expected = {
            "detection.scan",
            "alert.closed",
            "incident.resolved",
            "settings.updated",
        }

        assert expected.issubset(actions)

        for action in expected:
            matching = [record for record in records if record.action == action]
            assert matching, f"Missing audit record: {action}"
            assert matching[-1].actor == "test-admin"
            assert matching[-1].role == "admin"

        print("Verified audit actions:", sorted(expected))
        print("Persisted audit records:", len(records))
    finally:
        db.close()
