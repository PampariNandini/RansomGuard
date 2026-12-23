from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import (
    FileEvent, ProcessRecord, SecurityAlert, Incident
)


def save_file_event(db: Session, event: FileEvent) -> FileEvent:
    db.add(event)
    db.commit()
    db.refresh(event)
    return event


def save_process_record(db: Session, process: ProcessRecord) -> ProcessRecord:
    db.add(process)
    db.commit()
    db.refresh(process)
    return process


def save_alert(db: Session, alert: SecurityAlert) -> SecurityAlert:
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


def save_incident(db: Session, incident: Incident) -> Incident:
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident


def get_recent_events(db: Session, limit: int = 100) -> list[FileEvent]:
    if limit <= 0:
        raise ValueError("limit must be greater than zero")

    return list(
        db.scalars(
            select(FileEvent).order_by(FileEvent.timestamp.desc()).limit(limit)
        )
    )


def get_open_alerts(db: Session) -> list[SecurityAlert]:
    return list(
        db.scalars(
            select(SecurityAlert)
            .where(SecurityAlert.status == "open")
            .order_by(SecurityAlert.timestamp.desc())
        )
    )
