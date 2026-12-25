from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.models import Base, FileEvent, ProcessRecord, SecurityAlert, Incident
from app.detectors.detection_engine import DetectionEngine


@pytest.fixture
def database():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    yield factory
    engine.dispose()


def add_event(factory, event_type="modified", entropy=None,
              source="sample.txt", destination=None, seconds_ago=1):
    db = factory()
    db.add(FileEvent(
        event_type=event_type,
        source_path=source,
        destination_path=destination,
        timestamp=datetime.now(timezone.utc).replace(tzinfo=None)
        - timedelta(seconds=seconds_ago),
        is_directory=False,
        entropy=entropy,
    ))
    db.commit()
    db.close()


def test_no_activity_produces_zero_score(database):
    result = DetectionEngine(database).analyze()
    assert result["threat_score"] == 0
    assert result["signals"] == {}
    assert result["alert_created"] is False


def test_rapid_modifications_trigger_detection(database):
    for number in range(20):
        add_event(database, source=f"file_{number}.txt")

    result = DetectionEngine(database).analyze()
    assert result["threat_score"] >= 40
    assert "rapid_modification" in result["signals"]
    assert result["alert_created"] is True


def test_mass_renames_are_detected(database):
    for number in range(10):
        add_event(
            database,
            event_type="renamed",
            source=f"file_{number}.txt",
            destination=f"file_{number}.locked",
        )

    result = DetectionEngine(database).analyze()
    assert "mass_rename" in result["signals"]
    assert "extension_change" in result["signals"]


def test_high_entropy_is_detected(database):
    add_event(database, entropy=7.8)
    result = DetectionEngine(database).analyze()
    assert "high_entropy" in result["signals"]
    assert result["threat_score"] == 25


def test_critical_activity_creates_incident(database):
    for number in range(20):
        add_event(
            database,
            event_type="renamed",
            source=f"file_{number}.txt",
            destination=f"file_{number}.locked",
            entropy=7.8,
        )

    # Add independent modification activity to trigger the rapid-modification signal.
    for number in range(20):
        add_event(
            database,
            event_type="modified",
            source=f"modified_{number}.txt",
            entropy=7.8,
        )

    result = DetectionEngine(database).analyze()
    assert result["threat_score"] == 100
    assert "rapid_modification" in result["signals"]
    assert result["incident_created"] is True
    assert result["alert_created"] is True

    db = database()
    assert db.scalar(select(SecurityAlert)) is not None
    assert db.scalar(select(Incident)) is not None
    db.close()


def test_repeated_analysis_does_not_duplicate_open_alert(database):
    for number in range(20):
        add_event(database, source=f"file_{number}.txt")

    engine = DetectionEngine(database)
    first = engine.analyze()
    second = engine.analyze()

    assert first["alert_created"] is True
    assert second["alert_created"] is False

    db = database()
    assert len(list(db.scalars(select(SecurityAlert)))) == 1
    db.close()


def test_old_events_are_excluded_from_window(database):
    add_event(database, seconds_ago=120)
    result = DetectionEngine(database).analyze()
    assert result["event_count"] == 0
    assert result["threat_score"] == 0



def test_severity_uses_configured_critical_threshold(database):
    from app.core.config import CONFIG

    original = CONFIG["detection"]["critical_score_threshold"]

    try:
        CONFIG["detection"]["critical_score_threshold"] = 90
        engine = DetectionEngine(database)

        assert engine._severity(85) == "high"
        assert engine._severity(90) == "critical"
        assert engine._severity(40) == "medium"
        assert engine._severity(39) == "low"
    finally:
        CONFIG["detection"]["critical_score_threshold"] = original
