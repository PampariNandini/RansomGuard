import json
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import CONFIG
from app.database.connection import get_db, initialize_database
from app.database.models import (
    FileEvent,
    Incident,
    ProcessRecord,
    QuarantineEvidence,
    SecurityAlert,
    DetectionScan,
    DetectionSignal,
    AuditLog,
)
from app.detectors.detection_engine import DetectionEngine
from app.reports.report_generator import build_full_report, report_to_csv
from app.response.quarantine_manager import QuarantineManager
from app.security.auth import (
    authenticate, create_access_token, get_current_user, require_role,
)


@asynccontextmanager
async def lifespan(application: FastAPI):
    initialize_database()
    yield


app = FastAPI(
    lifespan=lifespan,
    title="RansomGuard API",
    description="REST API for ransomware behavior detection and response.",
    version="1.0.0",
)


def _write_audit(
    db: Session,
    request: Request,
    user: dict,
    action: str,
    resource_type: str,
    resource_id=None,
    details=None,
):
    db.add(AuditLog(
        actor=user["username"],
        role=user["role"],
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        details=json.dumps(details, ensure_ascii=False) if details else None,
        source_ip=request.client.host if request.client else None,
    ))


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=256)


class SettingsUpdate(BaseModel):
    rapid_modification_threshold: int | None = Field(default=None, ge=1, le=10000)
    mass_rename_threshold: int | None = Field(default=None, ge=1, le=10000)
    high_entropy_threshold: float | None = Field(default=None, ge=0, le=8)
    cpu_spike_threshold: float | None = Field(default=None, ge=0, le=100)
    critical_score_threshold: int | None = Field(default=None, ge=1, le=100)
    alert_score_threshold: int | None = Field(default=None, ge=1, le=100)


@app.post("/auth/token")
def login(credentials: LoginRequest):
    user = authenticate(credentials.username, credentials.password)
    if user is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return {
        "access_token": create_access_token(user),
        "token_type": "bearer",
        "expires_in": 1800,
        "role": user["role"],
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "RansomGuard",
        "timestamp": datetime.now(timezone.utc),
    }


@app.get("/status")
def status(
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    try:
        return {
            "project": CONFIG["project"]["name"],
            "version": CONFIG["project"]["version"],
            "monitoring_enabled": CONFIG["monitoring"]["enabled"],
            "simulation_mode": CONFIG["response"]["simulation_mode"],
            "database": "connected",
            "file_events": db.scalar(
                select(func.count()).select_from(FileEvent)
            ) or 0,
            "process_records": db.scalar(
                select(func.count()).select_from(ProcessRecord)
            ) or 0,
            "open_alerts": db.scalar(
                select(func.count()).select_from(SecurityAlert)
                .where(SecurityAlert.status == "open")
            ) or 0,
            "open_incidents": db.scalar(
                select(func.count()).select_from(Incident)
                .where(Incident.status == "open")
            ) or 0,
            "quarantine_evidence": db.scalar(
                select(func.count()).select_from(QuarantineEvidence)
            ) or 0,
        }
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="Database status unavailable.",
        ) from exc




def _incident_timeline(db: Session, incident: Incident):
    """Build an evidence-based timeline with explicit correlation labels."""
    end_time = incident.resolved_at or datetime.now(timezone.utc)

    alerts = db.scalars(
        select(SecurityAlert)
        .where(SecurityAlert.incident_id == incident.id)
    ).all()

    scans = db.scalars(
        select(DetectionScan)
        .where(DetectionScan.incident_id == incident.id)
    ).all()

    evidence = db.scalars(
        select(QuarantineEvidence)
        .where(QuarantineEvidence.incident_id == incident.id)
    ).all()

    # File events have no incident foreign key. Their relationship is
    # therefore explicitly time-correlated, not confirmed causation.
    events = db.scalars(
        select(FileEvent)
        .where(
            FileEvent.timestamp >= incident.created_at,
            FileEvent.timestamp <= end_time,
        )
        .order_by(FileEvent.timestamp.asc())
    ).all()

    timeline = []

    for item in alerts:
        timeline.append({
            "timestamp": item.timestamp,
            "event_type": "security_alert",
            "source": "SecurityAlert",
            "correlation": "directly_linked",
            "record_id": item.id,
            "title": item.title,
            "description": item.description,
            "severity": item.severity,
            "threat_score": item.threat_score,
        })

    for item in scans:
        timeline.append({
            "timestamp": item.timestamp,
            "event_type": "detection_scan",
            "source": "DetectionScan",
            "correlation": "directly_linked",
            "record_id": item.id,
            "title": f"Detection scan #{item.id}",
            "description": (
                f"{item.event_count} events; "
                f"{item.modified_count} modifications; "
                f"{item.rename_count} renames."
            ),
            "severity": item.severity,
            "threat_score": item.threat_score,
            "signals": [
                {
                    "name": signal.signal_name,
                    "weight": signal.weight,
                    "observed": signal.observed_value,
                    "threshold": signal.threshold_value,
                    "evidence": signal.evidence,
                }
                for signal in item.signals
            ],
        })

    for item in events:
        timeline.append({
            "timestamp": item.timestamp,
            "event_type": "filesystem_activity",
            "source": "FileEvent",
            "correlation": "time_correlated",
            "record_id": item.id,
            "title": f"Filesystem event: {item.event_type}",
            "description": item.source_path,
            "source_path": item.source_path,
            "destination_path": item.destination_path,
            "entropy": item.entropy,
        })

    for item in evidence:
        timeline.append({
            "timestamp": item.created_at,
            "event_type": "evidence_preserved",
            "source": "QuarantineEvidence",
            "correlation": "directly_linked",
            "record_id": item.id,
            "title": f"Evidence copy #{item.id}",
            "description": item.original_path,
            "original_path": item.original_path,
            "evidence_path": item.quarantine_path,
            "sha256": item.sha256,
            "file_size": item.file_size,
            "simulation_mode": item.simulation_mode,
            "action": item.action,
        })

    timeline.sort(
        key=lambda entry: (
            entry["timestamp"].replace(tzinfo=timezone.utc)
            if entry["timestamp"].tzinfo is None
            else entry["timestamp"]
        )
    )

    return {
        "incident_id": incident.id,
        "incident_created_at": incident.created_at,
        "incident_resolved_at": incident.resolved_at,
        "correlation_notes": {
            "directly_linked": (
                "Records explicitly associated with this incident."
            ),
            "time_correlated": (
                "Filesystem events within the incident time window. "
                "Temporal proximity does not prove causation."
            ),
        },
        "counts": {
            "alerts": len(alerts),
            "detection_scans": len(scans),
            "filesystem_events": len(events),
            "evidence_copies": len(evidence),
            "timeline_entries": len(timeline),
        },
        "timeline": timeline,
    }


@app.get("/incidents")
def incidents(
    status_filter: Literal["open", "closed", "all"] = Query(
        "all", alias="status"
    ),
    limit: int = Query(100, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    statement = select(Incident).order_by(Incident.created_at.desc())

    if status_filter != "all":
        statement = statement.where(Incident.status == status_filter)

    records = db.scalars(statement.limit(limit)).all()

    results = []
    for item in records:
        results.append({
            "id": item.id,
            "title": item.title,
            "description": item.description,
            "severity": item.severity,
            "status": item.status,
            "threat_score": item.threat_score,
            "created_at": item.created_at,
            "resolved_at": item.resolved_at,
            "alert_count": len(item.alerts),
            "evidence_count": db.scalar(
                select(func.count()).select_from(QuarantineEvidence)
                .where(QuarantineEvidence.incident_id == item.id)
            ) or 0,
            "timeline_url": f"/incidents/{item.id}/timeline",
        })

    return results


@app.get("/incidents/{incident_id}")
def incident_investigation(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found.")

    investigation = _incident_timeline(db, incident)

    return {
        "incident": {
            "id": incident.id,
            "title": incident.title,
            "description": incident.description,
            "severity": incident.severity,
            "status": incident.status,
            "threat_score": incident.threat_score,
            "created_at": incident.created_at,
            "resolved_at": incident.resolved_at,
        },
        "investigation": investigation,
    }


@app.get("/incidents/{incident_id}/timeline")
def incident_timeline(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found.")

    return _incident_timeline(db, incident)


@app.get("/alerts")
def alerts(
    status_filter: Literal["open", "closed", "all"] = Query("all", alias="status"),
    limit: int = Query(100, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    statement = select(SecurityAlert).order_by(
        SecurityAlert.timestamp.desc()
    )

    if status_filter != "all":
        statement = statement.where(SecurityAlert.status == status_filter)

    records = db.scalars(statement.limit(limit)).all()

    return [
        {
            "id": item.id,
            "title": item.title,
            "description": item.description,
            "threat_score": item.threat_score,
            "severity": item.severity,
            "status": item.status,
            "timestamp": item.timestamp,
            "incident_id": item.incident_id,
        }
        for item in records
    ]


@app.post("/alerts/{alert_id}/close")
def close_alert(
    alert_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role("admin")),
):
    alert = db.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")

    if alert.status == "open":
        alert.status = "closed"
        _write_audit(
            db, request, current_user, "alert.closed",
            "SecurityAlert", alert.id,
        )
        db.commit()

    return {
        "message": "Alert closed.",
        "alert_id": alert.id,
        "status": alert.status,
    }


@app.post("/incidents/{incident_id}/resolve")
def resolve_incident(
    incident_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role("admin")),
):
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found.")

    if incident.status == "open":
        incident.status = "closed"
        incident.resolved_at = datetime.now(timezone.utc)

        linked_alerts = db.scalars(
            select(SecurityAlert).where(
                SecurityAlert.incident_id == incident.id,
                SecurityAlert.status == "open",
            )
        ).all()

        for alert in linked_alerts:
            alert.status = "closed"

        _write_audit(
            db, request, current_user, "incident.resolved",
            "Incident", incident.id,
            {"closed_linked_alerts": len(linked_alerts)},
        )
        db.commit()

    return {
        "message": "Incident resolved.",
        "incident_id": incident.id,
        "status": incident.status,
        "resolved_at": incident.resolved_at,
    }


@app.get("/events")
def events(
    limit: int = Query(100, ge=1, le=1000),
    event_type: str | None = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    statement = select(FileEvent).order_by(FileEvent.timestamp.desc())

    if event_type:
        statement = statement.where(FileEvent.event_type == event_type)

    records = db.scalars(statement.limit(limit)).all()

    return [
        {
            "id": item.id,
            "event_type": item.event_type,
            "source_path": item.source_path,
            "destination_path": item.destination_path,
            "timestamp": item.timestamp,
            "is_directory": item.is_directory,
            "entropy": item.entropy,
        }
        for item in records
    ]


@app.get("/reports")
def reports(
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    total_events = db.scalar(
        select(func.count()).select_from(FileEvent)
    ) or 0

    total_alerts = db.scalar(
        select(func.count()).select_from(SecurityAlert)
    ) or 0

    total_incidents = db.scalar(
        select(func.count()).select_from(Incident)
    ) or 0

    total_evidence = db.scalar(
        select(func.count()).select_from(QuarantineEvidence)
    ) or 0

    severity_rows = db.execute(
        select(
            SecurityAlert.severity,
            func.count(SecurityAlert.id),
        ).group_by(SecurityAlert.severity)
    ).all()

    event_rows = db.execute(
        select(
            FileEvent.event_type,
            func.count(FileEvent.id),
        ).group_by(FileEvent.event_type)
    ).all()

    return {
        "generated_at": datetime.now(timezone.utc),
        "summary": {
            "total_file_events": total_events,
            "total_alerts": total_alerts,
            "total_incidents": total_incidents,
            "total_quarantine_evidence": total_evidence,
        },
        "alerts_by_severity": {
            severity: count for severity, count in severity_rows
        },
        "events_by_type": {
            event_type: count for event_type, count in event_rows
        },
    }


@app.get("/reports/export")
def export_report(
    format: Literal["json", "csv"] = Query("json"),
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    try:
        report = build_full_report(db)

        if format == "json":
            import json

            content = json.dumps(report, indent=2, ensure_ascii=False)
            return Response(
                content=content,
                media_type="application/json",
                headers={
                    "Content-Disposition":
                    'attachment; filename="ransomguard_security_report.json"'
                },
            )

        content = report_to_csv(report)
        return Response(
            content=content,
            media_type="text/csv",
            headers={
                "Content-Disposition":
                'attachment; filename="ransomguard_security_report.csv"'
            },
        )

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Report export failed.",
        ) from exc


@app.post("/scan")
def scan(
    request: Request,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    try:
        result = DetectionEngine().analyze()

        # Persist every successful scan, including scans with no signals.
        scan_record = DetectionScan(
            threat_score=int(result.get("threat_score", 0)),
            severity=str(result.get("severity", "low")),
            event_count=int(result.get("event_count", 0)),
            modified_count=int(result.get("modified_count", 0)),
            rename_count=int(result.get("rename_count", 0)),
            process_count=int(result.get("process_count", 0)),
            alert_created=bool(result.get("alert_created", False)),
            incident_created=bool(result.get("incident_created", False)),
            alert_id=result.get("alert_id"),
            incident_id=result.get("incident_id"),
        )
        db.add(scan_record)
        db.flush()

        signals = result.get("signals") or {}
        for name, details in signals.items():
            if not isinstance(details, dict):
                continue

            db.add(DetectionSignal(
                scan_id=scan_record.id,
                signal_name=str(name),
                weight=int(details.get("weight", 0)),
                observed_value=json.dumps(
                    details.get("observed"),
                    ensure_ascii=False,
                ),
                threshold_value=json.dumps(
                    details.get("threshold"),
                    ensure_ascii=False,
                ),
                evidence=str(details.get("evidence", "")),
            ))

        _write_audit(
            db, request, current_user, "detection.scan",
            "DetectionScan", scan_record.id,
            {"threat_score": scan_record.threat_score,
             "severity": scan_record.severity},
        )
        db.commit()
        evidence_results = []

        if result.get("severity") == "critical" and result.get("incident_id"):
            manager = QuarantineManager()

            for file_path in result.get("evidence_candidates", []):
                try:
                    evidence = manager.preserve_evidence(
                        file_path,
                        incident_id=result["incident_id"],
                    )
                    evidence_results.append(evidence)
                except Exception:
                    # A failed evidence copy must not interrupt the scan.
                    continue

        result["evidence_results"] = evidence_results

        return {
            "message": "Manual behavioral scan completed.",
            "result": result,
        }
    except Exception as exc:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Manual scan failed.",
        ) from exc


@app.get("/scans")
def scans(
    limit: int = Query(100, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    records = db.scalars(
        select(DetectionScan)
        .order_by(DetectionScan.timestamp.desc())
        .limit(limit)
    ).all()

    return [
        {
            "id": item.id,
            "timestamp": item.timestamp,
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
            "signals": [
                {
                    "name": signal.signal_name,
                    "weight": signal.weight,
                    "observed": signal.observed_value,
                    "threshold": signal.threshold_value,
                    "evidence": signal.evidence,
                }
                for signal in item.signals
            ],
        }
        for item in records
    ]


@app.get("/audit-logs")
def audit_logs(
    actor: str | None = Query(None, min_length=1, max_length=255),
    action: str | None = Query(None, min_length=1, max_length=100),
    resource_type: str | None = Query(None, min_length=1, max_length=100),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role("admin")),
):
    """Return audit records for authorized administrators."""

    statement = select(AuditLog)

    if actor is not None:
        statement = statement.where(AuditLog.actor == actor)

    if action is not None:
        statement = statement.where(AuditLog.action == action)

    if resource_type is not None:
        statement = statement.where(
            AuditLog.resource_type == resource_type
        )

    records = db.scalars(
        statement
        .order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()

    return [
        {
            "id": item.id,
            "actor": item.actor,
            "role": item.role,
            "action": item.action,
            "resource_type": item.resource_type,
            "resource_id": item.resource_id,
            "details": item.details,
            "source_ip": item.source_ip,
            "timestamp": item.timestamp,
        }
        for item in records
    ]


@app.post("/settings")
def update_settings(
    settings: SettingsUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role("admin")),
):
    updates = settings.model_dump(exclude_unset=True)

    if not updates:
        raise HTTPException(
            status_code=400,
            detail="Provide at least one supported setting.",
        )

    detection_config = CONFIG["detection"]
    candidate = {**detection_config, **updates}

    if candidate["alert_score_threshold"] > candidate["critical_score_threshold"]:
        raise HTTPException(
            status_code=422,
            detail="Alert score threshold cannot exceed critical score threshold.",
        )

    _write_audit(
        db, request, current_user, "settings.updated",
        "DetectionSettings", details=updates,
    )
    db.commit()

    for key, value in updates.items():
        detection_config[key] = value

    return {
        "message": "Detection settings updated for the current process.",
        "persistent": False,
        "settings": {
            key: detection_config[key]
            for key in updates
        },
    }


@app.get("/mitre/techniques")
def mitre_techniques(
    current_user: dict = Depends(get_current_user),
):
    """List ATT&CK techniques supported by RansomGuard."""
    from app.detectors.mitre_mapper import get_techniques
    return {"count": len(get_techniques()), "techniques": get_techniques()}


@app.get("/mitre/coverage")
def mitre_coverage(
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """Summarize ATT&CK mappings observed in persisted detection scans."""
    from app.detectors.mitre_mapper import map_signals

    stored_signals = db.query(DetectionSignal).join(
        DetectionScan, DetectionSignal.scan_id == DetectionScan.id
    ).all()

    signal_names = [row.signal_name for row in stored_signals]
    mappings = map_signals(signal_names)

    coverage = []
    for mapping in mappings:
        matching_rows = [
            row for row in stored_signals
            if row.signal_name in mapping["matched_signals"]
        ]
        coverage.append({
            **mapping,
            "matching_signal_records": len(matching_rows),
            "matching_scan_count": len({row.scan_id for row in matching_rows}),
        })

    return {
        "mapping_basis": "persisted behavioral detection signals",
        "total_signal_records": len(stored_signals),
        "techniques_observed": len(coverage),
        "coverage": coverage,
        "interpretation": (
            "ATT&CK associations are behavioral leads, not confirmed "
            "adversary attribution or proof of malicious activity."
        ),
    }
