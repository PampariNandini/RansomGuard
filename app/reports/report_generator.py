import csv
import io
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import (
    FileEvent,
    SecurityAlert,
    Incident,
    QuarantineEvidence,
)


def _timestamp(value):
    return value.isoformat() if value else None


def build_full_report(db: Session) -> dict:
    events = db.scalars(
        select(FileEvent).order_by(FileEvent.timestamp.desc())
    ).all()

    alerts = db.scalars(
        select(SecurityAlert).order_by(SecurityAlert.timestamp.desc())
    ).all()

    incidents = db.scalars(
        select(Incident).order_by(Incident.created_at.desc())
    ).all()

    evidence = db.scalars(
        select(QuarantineEvidence).order_by(
            QuarantineEvidence.created_at.desc()
        )
    ).all()

    event_data = [
        {
            "id": item.id,
            "event_type": item.event_type,
            "source_path": item.source_path,
            "destination_path": item.destination_path,
            "timestamp": _timestamp(item.timestamp),
            "is_directory": item.is_directory,
            "entropy": item.entropy,
        }
        for item in events
    ]

    alert_data = [
        {
            "id": item.id,
            "title": item.title,
            "description": item.description,
            "threat_score": item.threat_score,
            "severity": item.severity,
            "status": item.status,
            "timestamp": _timestamp(item.timestamp),
            "incident_id": item.incident_id,
        }
        for item in alerts
    ]

    incident_data = [
        {
            "id": item.id,
            "title": item.title,
            "description": item.description,
            "severity": item.severity,
            "status": item.status,
            "threat_score": item.threat_score,
            "created_at": _timestamp(item.created_at),
            "resolved_at": _timestamp(item.resolved_at),
        }
        for item in incidents
    ]

    evidence_data = [
        {
            "id": item.id,
            "incident_id": item.incident_id,
            "original_path": item.original_path,
            "quarantine_path": item.quarantine_path,
            "sha256": item.sha256,
            "file_size": item.file_size,
            "simulation_mode": item.simulation_mode,
            "action": item.action,
            "created_at": _timestamp(item.created_at),
        }
        for item in evidence
    ]

    return {
        "report_name": "RansomGuard Security Report",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_file_events": len(event_data),
            "total_alerts": len(alert_data),
            "total_incidents": len(incident_data),
            "total_quarantine_evidence": len(evidence_data),
        },
        "file_events": event_data,
        "security_alerts": alert_data,
        "incidents": incident_data,
        "quarantine_evidence": evidence_data,
    }


def report_to_csv(report: dict) -> str:
    columns = [
        "record_type",
        "id",
        "timestamp",
        "event_type",
        "source_path",
        "destination_path",
        "is_directory",
        "entropy",
        "title",
        "description",
        "threat_score",
        "severity",
        "status",
        "incident_id",
        "created_at",
        "resolved_at",
        "original_path",
        "quarantine_path",
        "sha256",
        "file_size",
        "simulation_mode",
        "action",
    ]

    output = io.StringIO()
    writer = csv.DictWriter(
        output,
        fieldnames=columns,
        extrasaction="ignore",
    )
    writer.writeheader()

    datasets = (
        ("file_event", "file_events", "timestamp"),
        ("security_alert", "security_alerts", "timestamp"),
        ("incident", "incidents", "created_at"),
        ("quarantine_evidence", "quarantine_evidence", "created_at"),
    )

    for record_type, key, _ in datasets:
        for item in report[key]:
            writer.writerow({
                "record_type": record_type,
                **item,
            })

    return output.getvalue()
