from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.core.process_monitor import ProcessMonitor
from app.database.models import Base, ProcessRecord


def create_session_factory(tmp_path, request):
    engine = create_engine(f"sqlite:///{tmp_path / 'processes.db'}")
    Base.metadata.create_all(engine)
    request.addfinalizer(engine.dispose)
    return sessionmaker(bind=engine, expire_on_commit=False)


def test_process_collection_returns_valid_records():
    records = ProcessMonitor.collect_processes()

    assert isinstance(records, list)
    for record in records:
        assert isinstance(record["pid"], int)
        assert isinstance(record["process_name"], str)
        assert record["pid"] > 0


def test_process_snapshot_is_saved(tmp_path, request):
    factory = create_session_factory(tmp_path, request)

    class TestProcessMonitor(ProcessMonitor):
        @staticmethod
        def collect_processes():
            return [
                {
                    "pid": 12345,
                    "process_name": "safe-test-process",
                    "executable_path": None,
                    "username": "test-user",
                    "memory_percent": 1.5,
                }
            ]

    monitor = TestProcessMonitor(factory)
    saved_count = monitor.save_snapshot()

    assert saved_count == 1

    with factory() as db:
        record = db.scalar(select(ProcessRecord))
        assert record.pid == 12345
        assert record.process_name == "safe-test-process"
        assert record.memory_percent == 1.5


def test_empty_process_snapshot_is_supported(tmp_path, request):
    factory = create_session_factory(tmp_path, request)

    class EmptyProcessMonitor(ProcessMonitor):
        @staticmethod
        def collect_processes():
            return []

    assert EmptyProcessMonitor(factory).save_snapshot() == 0
