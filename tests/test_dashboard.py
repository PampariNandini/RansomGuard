from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool
from streamlit.testing.v1 import AppTest

from app.database import connection
from app.database.models import (
    Base,
    FileEvent,
    ProcessRecord,
    SecurityAlert,
    Incident,
    QuarantineEvidence,
    DetectionScan,
    DetectionSignal,
)


DASHBOARD_PATH = str(
    Path(__file__).resolve().parents[1]
    / "app" / "dashboard" / "main.py"
)


@pytest.fixture
def dashboard_db(tmp_path, monkeypatch):
    database_file = tmp_path / "dashboard_test.db"
    engine = create_engine(
        f"sqlite:///{database_file}",
        connect_args={"check_same_thread": False},
        poolclass=NullPool,
    )

    Base.metadata.create_all(engine)

    TestSession = sessionmaker(
        bind=engine,
        autoflush=False,
        expire_on_commit=False,
    )

    monkeypatch.setattr(connection, "SessionLocal", TestSession)
    monkeypatch.setattr(
        connection,
        "initialize_database",
        lambda: Base.metadata.create_all(bind=engine),
    )

    yield TestSession

    engine.dispose()


def test_dashboard_loads_without_exceptions(dashboard_db):
    app = AppTest.from_file(DASHBOARD_PATH).run(timeout=30)
    assert len(app.exception) == 0


def test_dashboard_displays_security_sections(dashboard_db):
    app = AppTest.from_file(DASHBOARD_PATH).run(timeout=30)

    assert len(app.exception) == 0

    rendered_text = "\n".join(
        str(element.value)
        for collection in (
            app.markdown,
            app.subheader,
            app.title,
            app.caption,
        )
        for element in collection
        if hasattr(element, "value")
    )

    expected_sections = [
        "RansomGuard",
        "Security Overview",
        "Alert Severity Distribution",
        "Filesystem Activity",
        "Recent Security Alerts",
        "Recent Filesystem Events",
        "Process Activity",
        "Incident Investigation",
        "Quarantine Evidence and Integrity",
        "Detection Scan History and Signal Evidence",
    ]

    for section in expected_sections:
        assert section in rendered_text, f"Missing section: {section}"


def test_dashboard_empty_database_metrics(dashboard_db):
    app = AppTest.from_file(DASHBOARD_PATH).run(timeout=30)

    assert len(app.exception) == 0

    metric_labels = {metric.label for metric in app.metric}

    assert {
        "File Events",
        "Total Alerts",
        "Open Alerts",
        "Open Incidents",
        "Evidence Copies",
    }.issubset(metric_labels)


def test_dashboard_renders_sidebar_configuration(dashboard_db):
    app = AppTest.from_file(DASHBOARD_PATH).run(timeout=30)

    assert len(app.exception) == 0

    rendered_text = "\n".join(
        str(element.value)
        for element in app.markdown
        if hasattr(element, "value")
    )

    assert "Monitoring Configuration" in rendered_text
    assert "Simulation mode" in rendered_text
    assert "Refresh interval" in rendered_text


def test_dashboard_renders_populated_security_data(dashboard_db):
    now = datetime.now(timezone.utc)

    with dashboard_db() as db:
        incident = Incident(
            title="Test ransomware investigation",
            description="Safe simulated investigation record",
            severity="high",
            status="open",
            threat_score=85,
            created_at=now,
        )
        db.add(incident)
        db.flush()

        db.add_all([
            FileEvent(
                event_type="modified",
                source_path="/sandbox/test_document.txt",
                timestamp=now,
                entropy=7.8,
            ),
            ProcessRecord(
                pid=4321,
                process_name="test-process",
                executable_path="/usr/bin/test-process",
                cpu_percent=25.5,
                memory_percent=10.2,
                timestamp=now,
            ),
            SecurityAlert(
                title="Simulated suspicious file activity",
                description="Test alert for dashboard coverage",
                threat_score=85,
                severity="high",
                status="open",
                timestamp=now,
                incident_id=incident.id,
            ),
            QuarantineEvidence(
                incident_id=incident.id,
                original_path="/sandbox/test_document.txt",
                quarantine_path="/sandbox/evidence/test_document.txt",
                sha256="a" * 64,
                file_size=1024,
                simulation_mode=True,
                created_at=now,
            ),
        ])

        scan = DetectionScan(
            timestamp=now,
            threat_score=85,
            severity="high",
            event_count=8,
            modified_count=8,
            rename_count=0,
            process_count=1,
            alert_created=True,
            incident_created=True,
            incident_id=incident.id,
        )
        db.add(scan)
        db.flush()

        db.add(
            DetectionSignal(
                scan_id=scan.id,
                signal_name="high_entropy",
                weight=25,
                observed_value="7.8",
                threshold_value="7.2",
                evidence="Simulated high-entropy file activity",
            )
        )

        db.commit()

    app = AppTest.from_file(DASHBOARD_PATH).run(timeout=30)

    assert len(app.exception) == 0

    metric_values = {
        metric.label: str(metric.value)
        for metric in app.metric
    }

    assert metric_values["File Events"] == "1"
    assert metric_values["Total Alerts"] == "1"
    assert metric_values["Open Alerts"] == "1"
    assert metric_values["Open Incidents"] == "1"
    assert metric_values["Evidence Copies"] == "1"

    assert len(app.dataframe) >= 5
