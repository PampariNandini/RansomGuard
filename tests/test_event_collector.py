from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.core.event_collector import EventCollector
from app.core.file_monitor import FileEvent
from app.database.models import Base, FileEvent as FileEventModel


def create_session_factory(tmp_path, request):
    engine = create_engine(f"sqlite:///{tmp_path / 'collector.db'}")
    Base.metadata.create_all(engine)
    request.addfinalizer(engine.dispose)
    return sessionmaker(bind=engine, expire_on_commit=False)


def test_created_event_is_persisted(tmp_path, request):
    factory = create_session_factory(tmp_path, request)
    file_path = tmp_path / "sample.txt"
    file_path.write_text("safe test content", encoding="utf-8")

    event = FileEvent(
        event_type="created",
        source_path=str(file_path),
        destination_path=None,
        timestamp="2026-12-21T10:00:00+00:00",
        is_directory=False,
    )

    EventCollector(factory).collect(event)

    with factory() as db:
        record = db.scalar(select(FileEventModel))
        assert record is not None
        assert record.event_type == "created"
        assert record.entropy is not None


def test_deleted_event_is_persisted_without_entropy(tmp_path, request):
    factory = create_session_factory(tmp_path, request)

    event = FileEvent(
        event_type="deleted",
        source_path=str(tmp_path / "removed.txt"),
        destination_path=None,
        timestamp="2026-12-21T10:00:00+00:00",
        is_directory=False,
    )

    EventCollector(factory).collect(event)

    with factory() as db:
        record = db.scalar(select(FileEventModel))
        assert record.event_type == "deleted"
        assert record.entropy is None


def test_renamed_event_preserves_both_paths(tmp_path, request):
    factory = create_session_factory(tmp_path, request)

    event = FileEvent(
        event_type="renamed",
        source_path="/sandbox/old.txt",
        destination_path="/sandbox/new.txt",
        timestamp="2026-12-21T10:00:00+00:00",
        is_directory=False,
    )

    EventCollector(factory).collect(event)

    with factory() as db:
        record = db.scalar(select(FileEventModel))
        assert record.source_path == "/sandbox/old.txt"
        assert record.destination_path == "/sandbox/new.txt"
