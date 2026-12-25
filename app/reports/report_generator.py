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
    DetectionScan,
    DetectionSignal,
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

    scans = db.scalars(
        select(DetectionScan).order_by(DetectionScan.timestamp.desc())
    ).all()

    signals = db.scalars(
        select(DetectionSignal).order_by(DetectionSignal.id.desc())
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

    scan_data = [
        {
            "id": item.id,
            "timestamp": _timestamp(item.timestamp),
            "threat_score": item.threat_score,
            "severity": item.severity,
            "event_count": item.event_count,
            "modified_count": item.modified_count,
            "rename_count": item.rename_count,
            "process_count": item.process_count,
            "alert_created": item.alert_created,
            "incident_created": item.incident_created,
            "alert_id": item.alert_id,
            "incident_id": item.incident_id,
        }
        for item in scans
    ]

    signal_data = [
        {
            "id": item.id,
            "scan_id": item.scan_id,
            "signal_name": item.signal_name,
            "weight": item.weight,
            "observed_value": item.observed_value,
            "threshold_value": item.threshold_value,
            "evidence": item.evidence,
        }
        for item in signals
    ]

    from app.detectors.mitre_mapper import map_signals

    mitre_coverage = []
    for scan in scans:
        scan_signal_names = [
            signal.signal_name for signal in scan.signals
        ]
        for mapping in map_signals(scan_signal_names):
            mitre_coverage.append({
                "scan_id": scan.id,
                "technique_id": mapping["technique_id"],
                "technique_name": mapping["name"],
                "tactic": mapping["tactic"],
                "matched_signals": ", ".join(mapping["matched_signals"]),
                "match_count": mapping["match_count"],
                "confidence": mapping["confidence"],
                "limitations": mapping["limitations"],
            })

    return {
        "report_name": "RansomGuard Security Report",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_file_events": len(event_data),
            "total_alerts": len(alert_data),
            "total_incidents": len(incident_data),
            "total_quarantine_evidence": len(evidence_data),
            "total_detection_scans": len(scan_data),
            "total_detection_signals": len(signal_data),
        },
        "file_events": event_data,
        "security_alerts": alert_data,
        "incidents": incident_data,
        "quarantine_evidence": evidence_data,
        "detection_scans": scan_data,
        "detection_signals": signal_data,
        "mitre_coverage": mitre_coverage,
    }


def report_to_csv(report: dict) -> str:
    columns = [
        "record_type", "id", "timestamp",
        "event_type", "source_path", "destination_path",
        "is_directory", "entropy",
        "title", "description", "threat_score",
        "severity", "status", "incident_id",
        "created_at", "resolved_at",
        "original_path", "quarantine_path", "sha256",
        "file_size", "simulation_mode", "action",
        "event_count", "modified_count", "rename_count",
        "process_count", "alert_created", "incident_created",
        "scan_id", "signal_name", "weight",
        "observed_value", "threshold_value", "evidence",
        "technique_id", "technique_name", "tactic",
        "matched_signals", "match_count", "confidence", "limitations",
    ]

    output = io.StringIO()
    writer = csv.DictWriter(
        output,
        fieldnames=columns,
        extrasaction="ignore",
    )
    writer.writeheader()

    datasets = (
        ("file_event", "file_events"),
        ("security_alert", "security_alerts"),
        ("incident", "incidents"),
        ("quarantine_evidence", "quarantine_evidence"),
        ("detection_scan", "detection_scans"),
        ("detection_signal", "detection_signals"),
        ("mitre_technique_mapping", "mitre_coverage"),
    )

    for record_type, key in datasets:
        for item in report.get(key, []):
            writer.writerow({
                "record_type": record_type,
                **item,
            })

    return output.getvalue()
