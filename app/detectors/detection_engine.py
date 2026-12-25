from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select

from app.core.config import CONFIG
from app.core.logger import app_logger
from app.database.connection import SessionLocal
from app.database.models import FileEvent, ProcessRecord, SecurityAlert, Incident


class DetectionEngine:
    """Explainable behavioral detection using configurable time windows."""

    def __init__(self, session_factory=SessionLocal):
        self.session_factory = session_factory
        self.config = CONFIG["detection"]

    def _severity(self, score: int) -> str:
        critical_threshold = int(
            self.config.get("critical_score_threshold", 80)
        )
        high_threshold = int(
            self.config.get("high_score_threshold", 60)
        )
        medium_threshold = int(
            self.config.get("medium_score_threshold", 40)
        )

        if score >= critical_threshold:
            return "critical"
        if score >= high_threshold:
            return "high"
        if score >= medium_threshold:
            return "medium"
        return "low"

    @staticmethod
    def _signal_signature(description: str) -> frozenset:
        """Extract signal names from the stored explainable description."""
        names = set()
        for part in (description or "").split("; "):
            name, separator, _ = part.partition(":")
            if separator and name.strip():
                names.add(name.strip())
        return frozenset(names)

    @staticmethod
    def _extension_changed(source: str, destination: str | None) -> bool:
        if not destination:
            return False
        source_suffix = Path(source).suffix.lower()
        destination_suffix = Path(destination).suffix.lower()
        return bool(
            source_suffix
            and destination_suffix
            and source_suffix != destination_suffix
        )

    @staticmethod
    def _maximum_events_in_window(events, window_seconds: int) -> int:
        """Return the largest event count inside any rolling time window."""
        timestamps = sorted(event.timestamp for event in events)
        left = 0
        maximum = 0

        for right, current in enumerate(timestamps):
            while (
                current - timestamps[left]
            ).total_seconds() > window_seconds:
                left += 1
            maximum = max(maximum, right - left + 1)

        return maximum

    def analyze(self) -> dict:
        window_seconds = max(
            1, int(self.config.get("sliding_window_seconds", 60))
        )
        burst_window_seconds = max(
            1, int(self.config.get("burst_window_seconds", 10))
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

            modified_events = [
                event for event in events
                if event.event_type == "modified"
            ]
            renamed_events = [
                event for event in events
                if event.event_type == "renamed"
            ]

            modified_count = len(modified_events)
            rename_count = len(renamed_events)

            extension_events = [
                event for event in renamed_events
                if self._extension_changed(
                    event.source_path, event.destination_path
                )
            ]
            extension_changes = len(extension_events)

            entropy_threshold = float(
                self.config.get("high_entropy_threshold", 7.2)
            )
            high_entropy_events = [
                event for event in events
                if event.entropy is not None
                and event.entropy >= entropy_threshold
            ]
            high_entropy_paths = {
                event.source_path for event in high_entropy_events
            }
            high_entropy_count = len(high_entropy_events)
            unique_high_entropy_count = len(high_entropy_paths)

            burst_count = self._maximum_events_in_window(
                modified_events, burst_window_seconds
            )

            latest_by_pid = {}
            for process in processes:
                if process.pid not in latest_by_pid:
                    latest_by_pid[process.pid] = process
            latest_processes = list(latest_by_pid.values())

            cpu_threshold = float(
                self.config.get("cpu_spike_threshold", 80.0)
            )
            cpu_spike = any(
                process.cpu_percent >= cpu_threshold
                for process in latest_processes
            )
            unknown_process = any(
                not process.process_name
                or process.process_name.strip().lower() in {"unknown", "none"}
                for process in latest_processes
            )

            weights = {
                "rapid_modification": 40,
                "burst_modification": 15,
                "mass_rename": 30,
                "high_entropy": 25,
                "entropy_cluster": 15,
                "extension_change": 20,
                "cpu_spike": 15,
                "unknown_process": 10,
            }
            signals = {}

            def add_signal(name, observed, threshold, evidence):
                signals[name] = {
                    "weight": weights[name],
                    "observed": observed,
                    "threshold": threshold,
                    "evidence": evidence,
                }

            rapid_threshold = int(
                self.config.get("rapid_modification_threshold", 20)
            )
            if modified_count >= rapid_threshold:
                add_signal(
                    "rapid_modification",
                    modified_count,
                    rapid_threshold,
                    f"{modified_count} file modifications in {window_seconds}s",
                )

            burst_threshold = int(
                self.config.get("burst_modification_threshold", 8)
            )
            if burst_count >= burst_threshold:
                add_signal(
                    "burst_modification",
                    burst_count,
                    burst_threshold,
                    f"{burst_count} modifications inside a rolling {burst_window_seconds}s window",
                )

            rename_threshold = int(
                self.config.get("mass_rename_threshold", 10)
            )
            if rename_count >= rename_threshold:
                add_signal(
                    "mass_rename",
                    rename_count,
                    rename_threshold,
                    f"{rename_count} file renames in {window_seconds}s",
                )

            if high_entropy_count:
                add_signal(
                    "high_entropy",
                    high_entropy_count,
                    entropy_threshold,
                    f"{high_entropy_count} file events met or exceeded entropy {entropy_threshold}",
                )

            cluster_threshold = int(
                self.config.get("entropy_cluster_threshold", 3)
            )
            if unique_high_entropy_count >= cluster_threshold:
                add_signal(
                    "entropy_cluster",
                    unique_high_entropy_count,
                    cluster_threshold,
                    f"{unique_high_entropy_count} distinct files showed high entropy",
                )

            if extension_changes:
                add_signal(
                    "extension_change",
                    extension_changes,
                    1,
                    f"{extension_changes} renamed files changed extension",
                )

            if cpu_spike:
                observed_cpu = max(
                    process.cpu_percent for process in latest_processes
                )
                add_signal(
                    "cpu_spike",
                    round(observed_cpu, 2),
                    cpu_threshold,
                    "At least one observed process exceeded the CPU threshold",
                )

            if unknown_process:
                add_signal(
                    "unknown_process",
                    1,
                    1,
                    "At least one process had unavailable process-name metadata",
                )

            score = min(
                100,
                sum(item["weight"] for item in signals.values()),
            )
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
                    and event.entropy >= entropy_threshold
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
                "unique_high_entropy_count": unique_high_entropy_count,
                "burst_window_seconds": burst_window_seconds,
                "burst_modification_count": burst_count,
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
            description = "; ".join(
                f"{name}: {item['evidence']} (+{item['weight']})"
                for name, item in signals.items()
            )

            correlation_seconds = max(
                1,
                int(self.config.get("correlation_window_seconds", 300)),
            )
            correlation_cutoff = (
                datetime.now(timezone.utc).replace(tzinfo=None)
                - timedelta(seconds=correlation_seconds)
            )
            current_signature = frozenset(signals)

            recent_alerts = db.scalars(
                select(SecurityAlert)
                .where(
                    SecurityAlert.title == title,
                    SecurityAlert.status == "open",
                    SecurityAlert.timestamp >= correlation_cutoff,
                )
                .order_by(SecurityAlert.timestamp.desc())
            ).all()

            # Exact signal-set matching prevents unrelated detections from
            # being merged into an existing alert.
            alert = next(
                (
                    candidate for candidate in recent_alerts
                    if self._signal_signature(candidate.description)
                    == current_signature
                ),
                None,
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
                incident_title = (
                    "RansomGuard critical behavioral detection"
                )
                incident = None

                # Reuse only the recent, open incident directly linked to
                # this matching alert.
                if alert.incident_id is not None:
                    candidate = db.get(Incident, alert.incident_id)
                    if (
                        candidate is not None
                        and candidate.status == "open"
                        and candidate.created_at >= correlation_cutoff
                    ):
                        incident = candidate

                if incident is None:
                    incident = Incident(
                        title=incident_title,
                        description=description,
                        severity=self._severity(score),
                        status="open",
                        threat_score=score,
                    )
                    db.add(incident)
                    db.flush()
                    result["incident_created"] = True
                else:
                    incident.threat_score = max(
                        incident.threat_score,
                        score,
                    )
                    incident.severity = self._severity(
                        incident.threat_score
                    )
                    incident.description = description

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
