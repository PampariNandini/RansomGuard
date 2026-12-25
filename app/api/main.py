from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query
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
)
from app.detectors.detection_engine import DetectionEngine
from app.reports.report_generator import build_full_report, report_to_csv
from app.response.quarantine_manager import QuarantineManager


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


class SettingsUpdate(BaseModel):
    rapid_modification_threshold: int | None = Field(default=None, ge=1, le=10000)
    mass_rename_threshold: int | None = Field(default=None, ge=1, le=10000)
    high_entropy_threshold: float | None = Field(default=None, ge=0, le=8)
    cpu_spike_threshold: float | None = Field(default=None, ge=0, le=100)
    critical_score_threshold: int | None = Field(default=None, ge=1, le=100)
    alert_score_threshold: int | None = Field(default=None, ge=1, le=100)


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "RansomGuard",
        "timestamp": datetime.now(timezone.utc),
    }


@app.get("/status")
def status(db: Session = Depends(get_db)):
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


@app.get("/alerts")
def alerts(
    status_filter: Literal["open", "closed", "all"] = Query("all", alias="status"),
    limit: int = Query(100, ge=1, le=1000),
    db: Session = Depends(get_db),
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


@app.get("/events")
def events(
    limit: int = Query(100, ge=1, le=1000),
    event_type: str | None = None,
    db: Session = Depends(get_db),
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
def reports(db: Session = Depends(get_db)):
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
def scan():
    try:
        result = DetectionEngine().analyze()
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
        raise HTTPException(
            status_code=500,
            detail="Manual scan failed.",
        ) from exc


@app.post("/settings")
def update_settings(settings: SettingsUpdate):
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
