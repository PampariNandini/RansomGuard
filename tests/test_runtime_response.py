from pathlib import Path

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.runtime import RansomGuardRuntime
from app.database.models import Base, QuarantineEvidence
from app.response.quarantine_manager import QuarantineManager


def test_critical_incident_automatically_preserves_evidence(tmp_path):
    sandbox = tmp_path / "sandbox"
    quarantine = tmp_path / "quarantine"
    sandbox.mkdir()

    source = sandbox / "suspicious.txt"
    source.write_bytes(b"harmless ransomware simulation evidence")

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    manager = QuarantineManager(factory)
    manager.sandbox = sandbox.resolve()
    manager.quarantine = quarantine.resolve()
    manager.simulation_mode = True
    manager.response_config = {
        "preserve_original_files": True,
        "simulation_mode": True,
    }

    runtime = object.__new__(RansomGuardRuntime)
    runtime.quarantine_manager = manager

    result = runtime._preserve_incident_evidence({
        "severity": "critical",
        "incident_id": 123,
        "evidence_candidates": [str(source)],
    })

    assert len(result) == 1
    assert result[0]["status"] == "preserved"
    assert Path(result[0]["quarantine_path"]).is_file()
    assert source.read_bytes() == b"harmless ransomware simulation evidence"

    with factory() as db:
        record = db.scalar(select(QuarantineEvidence))
        assert record is not None
        assert record.incident_id == 123
        assert record.action == "evidence_copy"

    engine.dispose()


def test_noncritical_detection_does_not_preserve_evidence(tmp_path):
    runtime = object.__new__(RansomGuardRuntime)

    class UnexpectedQuarantine:
        def preserve_evidence(self, *args, **kwargs):
            raise AssertionError("Noncritical evidence must not be preserved")

    runtime.quarantine_manager = UnexpectedQuarantine()

    result = runtime._preserve_incident_evidence({
        "severity": "medium",
        "incident_id": None,
        "evidence_candidates": [str(tmp_path / "sample.txt")],
    })

    assert result == []


def test_runtime_start_initializes_and_starts_workers(monkeypatch):
    import app.core.runtime as module

    calls = []

    class FakeMonitor:
        def start(self):
            calls.append("monitor_start")

        def stop(self):
            calls.append("monitor_stop")

    class FakeThread:
        def __init__(self, target, name, daemon):
            self.target = target
            self.name = name
            self.daemon = daemon

        def start(self):
            calls.append(f"thread_start:{self.name}")

        def join(self, timeout):
            calls.append(f"thread_join:{self.name}")

    monkeypatch.setattr(module, "EventCollector", lambda: object())
    monkeypatch.setattr(module, "ProcessMonitor", lambda: object())
    monkeypatch.setattr(module, "DetectionEngine", lambda: object())
    monkeypatch.setattr(module, "QuarantineManager", lambda: object())
    monkeypatch.setattr(module, "RansomGuardFileMonitor", lambda callback: FakeMonitor())
    monkeypatch.setattr(module, "initialize_database", lambda: calls.append("database_init"))
    monkeypatch.setattr(module.threading, "Thread", FakeThread)

    runtime = module.RansomGuardRuntime()
    runtime.start()

    assert runtime._started is True
    assert len(runtime._threads) == 2
    assert calls == [
        "database_init",
        "monitor_start",
        "thread_start:RansomGuardProcessMonitor",
        "thread_start:RansomGuardDetectionEngine",
    ]

    runtime.start()
    assert calls.count("database_init") == 1

    runtime.stop()

    assert runtime._started is False
    assert runtime._threads == []
    assert "monitor_stop" in calls
    assert sum(item.startswith("thread_join:") for item in calls) == 2


def test_runtime_stop_before_start_is_safe(monkeypatch):
    import app.core.runtime as module

    monkeypatch.setattr(module, "EventCollector", lambda: object())
    monkeypatch.setattr(module, "ProcessMonitor", lambda: object())
    monkeypatch.setattr(module, "DetectionEngine", lambda: object())
    monkeypatch.setattr(module, "QuarantineManager", lambda: object())
    monkeypatch.setattr(
        module,
        "RansomGuardFileMonitor",
        lambda callback: object(),
    )

    runtime = module.RansomGuardRuntime()
    runtime.stop()

    assert runtime._started is False
    assert runtime._threads == []


def test_runtime_file_event_persistence_failure_is_handled():
    runtime = object.__new__(RansomGuardRuntime)

    class BrokenCollector:
        def collect(self, event):
            raise RuntimeError("database unavailable")

    runtime.event_collector = BrokenCollector()

    class Event:
        source_path = "sample.txt"

    runtime._handle_file_event(Event())


def test_process_loop_handles_snapshot_failure():
    import threading

    runtime = object.__new__(RansomGuardRuntime)
    runtime._stop_event = threading.Event()
    runtime.process_interval = 0

    class BrokenProcessMonitor:
        def save_snapshot(self):
            raise RuntimeError("snapshot failed")

    runtime.process_monitor = BrokenProcessMonitor()

    class StopAfterWait:
        calls = 0

        def is_set(self):
            return self.calls > 0

        def wait(self, interval):
            self.calls += 1
            return True

    runtime._stop_event = StopAfterWait()
    runtime._process_loop()

    assert runtime._stop_event.calls == 1


def test_detection_loop_updates_latest_detection():
    import threading

    runtime = object.__new__(RansomGuardRuntime)
    runtime._stop_event = threading.Event()
    runtime.detection_interval = 0
    runtime._lock = threading.Lock()

    expected = {
        "severity": "medium",
        "alert_created": False,
        "incident_created": False,
        "threat_score": 55,
    }

    class FakeEngine:
        def analyze(self):
            return expected.copy()

    class StopAfterWait:
        calls = 0

        def is_set(self):
            return self.calls > 0

        def wait(self, interval):
            self.calls += 1
            return True

    runtime.detection_engine = FakeEngine()
    runtime._stop_event = StopAfterWait()
    runtime._detection_loop()

    assert runtime.latest_detection["severity"] == "medium"
    assert runtime.latest_detection["evidence_results"] == []
    assert runtime._stop_event.calls == 1


def test_detection_loop_handles_analysis_failure():
    import threading

    runtime = object.__new__(RansomGuardRuntime)
    runtime.detection_interval = 0
    runtime._lock = threading.Lock()
    runtime.latest_detection = None

    class BrokenEngine:
        def analyze(self):
            raise RuntimeError("analysis failed")

    class StopAfterWait:
        calls = 0

        def is_set(self):
            return self.calls > 0

        def wait(self, interval):
            self.calls += 1
            return True

    runtime.detection_engine = BrokenEngine()
    runtime._stop_event = StopAfterWait()
    runtime._detection_loop()

    assert runtime.latest_detection is None
    assert runtime._stop_event.calls == 1
