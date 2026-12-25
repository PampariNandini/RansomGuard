import csv
import io

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database.models import (
    Base,
    FileEvent,
    SecurityAlert,
    Incident,
    QuarantineEvidence,
    DetectionScan,
    DetectionSignal,
)
from app.reports.report_generator import build_full_report, report_to_csv


@pytest.fixture
def db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    session = Session()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def test_empty_database_report(db):
    report = build_full_report(db)

    assert report["summary"] == {
        "total_file_events": 0,
        "total_alerts": 0,
        "total_incidents": 0,
        "total_quarantine_evidence": 0,
        "total_detection_scans": 0,
        "total_detection_signals": 0,
    }
    assert report["file_events"] == []
    assert report["security_alerts"] == []
    assert report["incidents"] == []
    assert report["quarantine_evidence"] == []


def test_report_contains_all_database_datasets(db):
    incident = Incident(
        title="Suspicious activity",
        description="Test incident",
        severity="critical",
        status="open",
        threat_score=95,
    )
    db.add(incident)
    db.flush()

    db.add_all([
        FileEvent(
            event_type="modified",
            source_path="data/sandbox/test.txt",
            is_directory=False,
            entropy=7.5,
        ),
        SecurityAlert(
            title="High entropy detected",
            description="Test alert",
            threat_score=95,
            severity="critical",
            status="open",
            incident_id=incident.id,
        ),
        QuarantineEvidence(
            incident_id=incident.id,
            original_path="data/sandbox/test.txt",
            quarantine_path="data/quarantine/test.txt",
            sha256="a" * 64,
            file_size=128,
            simulation_mode=True,
            action="evidence_copy",
        ),
    ])
    db.commit()

    report = build_full_report(db)

    assert report["summary"]["total_file_events"] == 1
    assert report["summary"]["total_alerts"] == 1
    assert report["summary"]["total_incidents"] == 1
    assert report["summary"]["total_quarantine_evidence"] == 1

    assert report["file_events"][0]["event_type"] == "modified"
    assert report["security_alerts"][0]["severity"] == "critical"
    assert report["incidents"][0]["threat_score"] == 95
    assert report["quarantine_evidence"][0]["sha256"] == "a" * 64


def test_csv_contains_all_record_types(db):
    incident = Incident(
        title="Test incident",
        description="Test",
        severity="high",
        status="open",
        threat_score=75,
    )
    db.add(incident)
    db.flush()

    db.add_all([
        FileEvent(
            event_type="created",
            source_path="data/sandbox/sample.txt",
            is_directory=False,
        ),
        SecurityAlert(
            title="Test alert",
            description="Test",
            threat_score=75,
            severity="high",
            status="open",
            incident_id=incident.id,
        ),
    ])
    db.commit()

    report = build_full_report(db)
    rows = list(csv.DictReader(io.StringIO(report_to_csv(report))))

    assert len(rows) == 3
    assert {row["record_type"] for row in rows} == {
        "file_event",
        "security_alert",
        "incident",
    }


def test_csv_header_and_empty_export(db):
    report = build_full_report(db)
    output = report_to_csv(report)
    rows = list(csv.DictReader(io.StringIO(output)))

    assert "record_type" in rows[0] if rows else "record_type" in output
    assert rows == []
    assert output.endswith("\r\n")



def test_report_includes_detection_scans_and_signals(db):
    scan = DetectionScan(
        threat_score=75,
        severity="high",
        event_count=12,
        modified_count=8,
        rename_count=2,
        process_count=3,
    )
    db.add(scan)
    db.flush()

    db.add(
        DetectionSignal(
            scan_id=scan.id,
            signal_name="burst_modification",
            weight=15,
            observed_value="8",
            threshold_value="8",
            evidence="8 modifications in 10 seconds",
        )
    )
    db.commit()

    report = build_full_report(db)

    assert report["summary"]["total_detection_scans"] == 1
    assert report["summary"]["total_detection_signals"] == 1
    assert report["detection_scans"][0]["threat_score"] == 75
    assert report["detection_signals"][0]["signal_name"] == (
        "burst_modification"
    )


def test_csv_includes_detection_scan_and_signal_records(db):
    scan = DetectionScan(threat_score=65, severity="high")
    db.add(scan)
    db.flush()

    db.add(
        DetectionSignal(
            scan_id=scan.id,
            signal_name="entropy_cluster",
            weight=15,
            observed_value="3",
            threshold_value="3",
            evidence="Three high-entropy files",
        )
    )
    db.commit()

    report = build_full_report(db)
    rows = list(csv.DictReader(io.StringIO(report_to_csv(report))))

    record_types = {row["record_type"] for row in rows}
    assert "detection_scan" in record_types
    assert "detection_signal" in record_types


def test_report_includes_mitre_coverage(db):
    scan = DetectionScan(threat_score=85, severity="critical")
    db.add(scan)
    db.flush()
    db.add_all([
        DetectionSignal(
            scan_id=scan.id,
            signal_name="high_entropy",
            weight=25,
            observed_value="7.8",
            threshold_value="7.2",
            evidence="High entropy detected",
        ),
        DetectionSignal(
            scan_id=scan.id,
            signal_name="mass_rename",
            weight=30,
            observed_value="10",
            threshold_value="10",
            evidence="Mass rename activity",
        ),
    ])
    db.commit()

    report = build_full_report(db)
    assert len(report["mitre_coverage"]) == 1
    mapping = report["mitre_coverage"][0]
    assert mapping["technique_id"] == "T1486"
    assert mapping["scan_id"] == scan.id
    assert mapping["match_count"] == 2


def test_csv_includes_mitre_mapping_records(db):
    scan = DetectionScan(threat_score=85, severity="critical")
    db.add(scan)
    db.flush()
    db.add(DetectionSignal(
        scan_id=scan.id,
        signal_name="high_entropy",
        weight=25,
        observed_value="7.8",
        threshold_value="7.2",
        evidence="High entropy detected",
    ))
    db.commit()

    report = build_full_report(db)
    rows = list(csv.DictReader(io.StringIO(report_to_csv(report))))
    mappings = [
        row for row in rows
        if row["record_type"] == "mitre_technique_mapping"
    ]
    assert len(mappings) == 1
    assert mappings[0]["technique_id"] == "T1486"
