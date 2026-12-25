from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from app.database.models import (
    Base, FileEvent, ProcessRecord, SecurityAlert, Incident
)
from app.database.repository import (
    save_file_event, save_process_record,
    save_alert, save_incident, get_recent_events, get_open_alerts
)


def create_test_session(tmp_path):
    database_file = tmp_path / "test_ransomguard.db"
    engine = create_engine(f"sqlite:///{database_file}", poolclass=NullPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)()


def test_database_tables_are_created(tmp_path):
    db = create_test_session(tmp_path)
    try:
        assert set(Base.metadata.tables) == {
            "file_events",
            "process_records",
            "security_alerts",
            "incidents",
            "quarantine_evidence",
            "detection_scans",
            "detection_signals",
            "audit_logs",
        }
    finally:
        db.close()
        db.bind.dispose()


def test_save_and_retrieve_file_event(tmp_path):
    db = create_test_session(tmp_path)
    try:
        event = save_file_event(
            db,
            FileEvent(event_type="created", source_path="/sandbox/test.txt")
        )
        assert event.id is not None
        assert get_recent_events(db)[0].source_path == "/sandbox/test.txt"
    finally:
        db.close()
        db.bind.dispose()


def test_save_process_record(tmp_path):
    db = create_test_session(tmp_path)
    try:
        process = save_process_record(
            db,
            ProcessRecord(pid=1234, process_name="test-process")
        )
        assert process.id is not None
        assert process.pid == 1234
    finally:
        db.close()
        db.bind.dispose()


def test_save_and_retrieve_alert(tmp_path):
    db = create_test_session(tmp_path)
    try:
        save_alert(
            db,
            SecurityAlert(
                title="Test alert",
                description="Safe database test",
                threat_score=45,
                severity="medium",
            )
        )
        assert len(get_open_alerts(db)) == 1
    finally:
        db.close()
        db.bind.dispose()


def test_save_incident_and_link_alert(tmp_path):
    db = create_test_session(tmp_path)
    try:
        incident = save_incident(
            db,
            Incident(
                title="Test incident",
                description="Safe test incident",
                severity="high",
                threat_score=85,
            )
        )

        alert = save_alert(
            db,
            SecurityAlert(
                title="Linked alert",
                description="Test relationship",
                threat_score=85,
                severity="high",
                incident_id=incident.id,
            )
        )

        assert alert.incident_id == incident.id
        assert alert.incident.title == "Test incident"
    finally:
        db.close()
        db.bind.dispose()


def test_recent_event_limit(tmp_path):
    db = create_test_session(tmp_path)
    try:
        for index in range(5):
            save_file_event(
                db,
                FileEvent(event_type="created", source_path=f"/sandbox/{index}.txt")
            )

        assert len(get_recent_events(db, limit=3)) == 3
    finally:
        db.close()
        db.bind.dispose()


def test_invalid_event_limit_is_rejected(tmp_path):
    import pytest

    db = create_test_session(tmp_path)
    try:
        with pytest.raises(ValueError):
            get_recent_events(db, limit=0)
    finally:
        db.close()
        db.bind.dispose()
