from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select

from app.core.config import CONFIG
from app.core.logger import app_logger
from app.database.connection import SessionLocal
from app.database.models import FileEvent, ProcessRecord, SecurityAlert, Incident


class DetectionEngine:
    """Explainable behavioral detection using a configurable sliding window."""

    def __init__(self, session_factory=SessionLocal):
        self.session_factory = session_factory
        self.config = CONFIG["detection"]

    def _severity(self, score: int) -> str:
        critical_threshold = int(
            self.config.get("critical_score_threshold", 80)
        )
        if score >= critical_threshold:
            return "critical"
        if score >= 60:
            return "high"
        if score >= 40:
            return "medium"
        return "low"

    @staticmethod
    def _extension_changed(source: str, destination: str | None) -> bool:
        if not destination:
            return False
        source_suffix = Path(source).suffix.lower()
        destination_suffix = Path(destination).suffix.lower()
        return bool(source_suffix and destination_suffix and source_suffix != destination_suffix)

    def analyze(self) -> dict:
        window_seconds = max(
            1, int(self.config.get("sliding_window_seconds", 60))
        )
        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(
            seconds=window_seconds
        )

        db = self.session_factory()
        try:
            events = list(
                db.scalars(
                    select(FileEvent).where(FileEvent.timestamp >= cutoff)
                )
            )

            processes = list(
                db.scalars(
                    select(ProcessRecord)
                    .where(ProcessRecord.timestamp >= cutoff)
                    .order_by(ProcessRecord.timestamp.desc())
                )
            )

            modified_count = sum(
                event.event_type == "modified" for event in events
            )
            rename_count = sum(
                event.event_type == "renamed" for event in events
            )
            extension_changes = sum(
                event.event_type == "renamed"
                and self._extension_changed(
                    event.source_path, event.destination_path
                )
                for event in events
            )
            high_entropy_count = sum(
                event.entropy is not None
                and event.entropy >= float(
                    self.config.get("high_entropy_threshold", 7.2)
                )
                for event in events
            )

            latest_by_pid = {}
            for process in processes:
                if process.pid not in latest_by_pid:
                    latest_by_pid[process.pid] = process

            latest_processes = list(latest_by_pid.values())
            cpu_spike = any(
                process.cpu_percent >= float(
                    self.config.get("cpu_spike_threshold", 80.0)
                )
                for process in latest_processes
            )
            # Missing executable paths can be normal for protected system
            # processes. Only flag records whose process name is unavailable.
            unknown_process = any(
                not process.process_name
                or process.process_name.strip().lower() in {"unknown", "none"}
                for process in latest_processes
            )

            signals = {}
            weights = {
                "rapid_modification": 40,
                "mass_rename": 30,
                "high_entropy": 25,
                "extension_change": 20,
                "cpu_spike": 15,
                "unknown_process": 10,
            }

            if modified_count >= int(
                self.config.get("rapid_modification_threshold", 20)
            ):
                signals["rapid_modification"] = {
                    "weight": weights["rapid_modification"],
                    "evidence": f"{modified_count} file modifications in {window_seconds}s",
                }

            if rename_count >= int(
                self.config.get("mass_rename_threshold", 10)
            ):
                signals["mass_rename"] = {
                    "weight": weights["mass_rename"],
                    "evidence": f"{rename_count} file renames in {window_seconds}s",
                }

            if high_entropy_count:
                signals["high_entropy"] = {
                    "weight": weights["high_entropy"],
                    "evidence": f"{high_entropy_count} files exceeded the entropy threshold",
                }

            if extension_changes:
                signals["extension_change"] = {
                    "weight": weights["extension_change"],
                    "evidence": f"{extension_changes} renamed files changed extension",
                }

            if cpu_spike:
                signals["cpu_spike"] = {
                    "weight": weights["cpu_spike"],
                    "evidence": "At least one observed process exceeded the CPU threshold",
                }

            if unknown_process:
                signals["unknown_process"] = {
                    "weight": weights["unknown_process"],
                    "evidence": "At least one process had unavailable process-name metadata",
                }

            score = min(100, sum(item["weight"] for item in signals.values()))
            alert_threshold = int(
                self.config.get("alert_score_threshold", 40)
            )
            critical_threshold = int(
                self.config.get("critical_score_threshold", 80)
            )

            evidence_candidates = []
            for event in events:
                if event.is_directory:
                    continue

                candidate = None
                if (
                    event.event_type == "renamed"
                    and self._extension_changed(
                        event.source_path, event.destination_path
                    )
                ):
                    candidate = event.destination_path
                elif (
                    event.entropy is not None
                    and event.entropy >= float(
                        self.config.get("high_entropy_threshold", 7.2)
                    )
                ):
                    candidate = event.source_path

                if candidate and candidate not in evidence_candidates:
                    evidence_candidates.append(candidate)

            result = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "window_seconds": window_seconds,
                "event_count": len(events),
                "modified_count": modified_count,
                "rename_count": rename_count,
                "extension_changes": extension_changes,
                "high_entropy_count": high_entropy_count,
                "process_count": len(latest_processes),
                "threat_score": score,
                "severity": self._severity(score),
                "signals": signals,
                "alert_created": False,
                "incident_created": False,
                "alert_id": None,
                "incident_id": None,
                "evidence_candidates": evidence_candidates[:25],
            }

            if score < alert_threshold:
                return result

            title = "Suspicious ransomware-like file activity"
            alert = db.scalar(
                select(SecurityAlert)
                .where(
                    SecurityAlert.title == title,
                    SecurityAlert.status == "open",
                )
                .order_by(SecurityAlert.timestamp.desc())
                .limit(1)
            )

            description = "; ".join(
                f"{name}: {item['evidence']} (+{item['weight']})"
                for name, item in signals.items()
            )

            if alert is None:
                alert = SecurityAlert(
                    title=title,
                    description=description,
                    threat_score=score,
                    severity=self._severity(score),
                    status="open",
                )
                db.add(alert)
                db.flush()
                result["alert_created"] = True
            else:
                alert.threat_score = max(alert.threat_score, score)
                alert.severity = self._severity(alert.threat_score)
                alert.description = description

            result["alert_id"] = alert.id

            if score >= critical_threshold:
                incident = db.scalar(
                    select(Incident)
                    .where(
                        Incident.title == "RansomGuard critical behavioral detection",
                        Incident.status == "open",
                    )
                    .order_by(Incident.created_at.desc())
                    .limit(1)
                )

                if incident is None:
                    incident = Incident(
                        title="RansomGuard critical behavioral detection",
                        description=description,
                        severity="critical",
                        status="open",
                        threat_score=score,
                    )
                    db.add(incident)
                    db.flush()
                    result["incident_created"] = True

                alert.incident_id = incident.id
                result["incident_id"] = incident.id

            db.commit()
            app_logger.warning(
                "Behavioral detection: score={} severity={} signals={}",
                score,
                result["severity"],
                list(signals),
            )
            return result

        except Exception:
            db.rollback()
            app_logger.exception("Behavioral analysis failed")
            raise
        finally:
            db.close()
