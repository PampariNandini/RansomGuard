import threading

from app.core.config import CONFIG
from app.core.event_collector import EventCollector
from app.core.file_monitor import RansomGuardFileMonitor
from app.core.logger import app_logger
from app.core.process_monitor import ProcessMonitor
from app.database.connection import initialize_database
from app.detectors.detection_engine import DetectionEngine
from app.response.quarantine_manager import QuarantineManager


class RansomGuardRuntime:
    """Coordinate monitoring, persistence, process collection and detection."""

    def __init__(self):
        self.event_collector = EventCollector()
        self.process_monitor = ProcessMonitor()
        self.detection_engine = DetectionEngine()
        self.quarantine_manager = QuarantineManager()
        self.file_monitor = RansomGuardFileMonitor(
            callback=self._handle_file_event
        )

        monitoring = CONFIG["monitoring"]
        self.process_interval = max(
            1.0,
            float(monitoring.get("process_snapshot_seconds", 10)),
        )
        self.detection_interval = max(
            1.0,
            float(CONFIG["detection"].get("analysis_interval_seconds", 5)),
        )

        self._stop_event = threading.Event()
        self._threads = []
        self._started = False
        self._lock = threading.Lock()
        self.latest_detection = None

    def _handle_file_event(self, event):
        try:
            self.event_collector.collect(event)
        except Exception:
            app_logger.exception(
                "Filesystem event persistence failed: {}",
                event.source_path,
            )

    def _process_loop(self):
        while not self._stop_event.is_set():
            try:
                self.process_monitor.save_snapshot()
            except Exception:
                app_logger.exception("Periodic process snapshot failed")
            self._stop_event.wait(self.process_interval)

    def _preserve_incident_evidence(self, result):
        evidence_results = []

        if result.get("severity") != "critical" or not result.get("incident_id"):
            return evidence_results

        for file_path in result.get("evidence_candidates", []):
            try:
                evidence = self.quarantine_manager.preserve_evidence(
                    file_path,
                    incident_id=result["incident_id"],
                )
                evidence_results.append(evidence)
                app_logger.warning(
                    "Incident evidence {}: {}",
                    evidence["status"],
                    file_path,
                )
            except (OSError, ValueError):
                app_logger.warning(
                    "Evidence candidate skipped: {}",
                    file_path,
                )
            except Exception:
                app_logger.exception(
                    "Automatic evidence preservation failed: {}",
                    file_path,
                )

        return evidence_results

    def _detection_loop(self):
        while not self._stop_event.is_set():
            try:
                result = self.detection_engine.analyze()

                if result.get("severity") == "critical":
                    result["evidence_results"] = (
                        self._preserve_incident_evidence(result)
                    )
                else:
                    result["evidence_results"] = []

                with self._lock:
                    self.latest_detection = result

                if result["alert_created"]:
                    app_logger.warning(
                        "New RansomGuard alert: score={} severity={}",
                        result["threat_score"],
                        result["severity"],
                    )

                if result["incident_created"]:
                    app_logger.warning(
                        "New critical incident: {}",
                        result["incident_id"],
                    )

            except Exception:
                app_logger.exception("Periodic behavioral analysis failed")

            self._stop_event.wait(self.detection_interval)

    def start(self):
        if self._started:
            return

        initialize_database()
        self._stop_event.clear()

        self.file_monitor.start()

        self._threads = [
            threading.Thread(
                target=self._process_loop,
                name="RansomGuardProcessMonitor",
                daemon=True,
            ),
            threading.Thread(
                target=self._detection_loop,
                name="RansomGuardDetectionEngine",
                daemon=True,
            ),
        ]

        for thread in self._threads:
            thread.start()

        self._started = True
        app_logger.info(
            "RansomGuard runtime active: process_interval={}s detection_interval={}s",
            self.process_interval,
            self.detection_interval,
        )

    def stop(self):
        if not self._started:
            return

        self._stop_event.set()
        self.file_monitor.stop()

        for thread in self._threads:
            thread.join(timeout=max(self.process_interval, self.detection_interval) + 2)

        self._threads.clear()
        self._started = False
        app_logger.info("RansomGuard runtime stopped")
