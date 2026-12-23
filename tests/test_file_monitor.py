import time

from watchdog.events import (
    DirCreatedEvent,
    FileCreatedEvent,
    FileDeletedEvent,
    FileModifiedEvent,
    FileMovedEvent,
)

from app.core.file_monitor import (
    RansomGuardEventHandler,
    RansomGuardFileMonitor,
)


def test_file_created_event_is_recorded():
    handler = RansomGuardEventHandler()
    handler.on_created(FileCreatedEvent("/sandbox/test.txt"))

    assert len(handler.events) == 1
    assert handler.events[0].event_type == "created"
    assert handler.events[0].source_path == "/sandbox/test.txt"
    assert handler.events[0].timestamp


def test_file_modified_event_is_recorded():
    handler = RansomGuardEventHandler()
    handler.on_modified(FileModifiedEvent("/sandbox/test.txt"))

    assert handler.events[0].event_type == "modified"


def test_file_deleted_event_is_recorded():
    handler = RansomGuardEventHandler()
    handler.on_deleted(FileDeletedEvent("/sandbox/test.txt"))

    assert handler.events[0].event_type == "deleted"


def test_file_rename_records_both_paths():
    handler = RansomGuardEventHandler()
    handler.on_moved(
        FileMovedEvent("/sandbox/old.txt", "/sandbox/new.txt")
    )

    event = handler.events[0]
    assert event.event_type == "renamed"
    assert event.source_path == "/sandbox/old.txt"
    assert event.destination_path == "/sandbox/new.txt"


def test_directory_events_are_ignored():
    handler = RansomGuardEventHandler()
    handler.on_created(DirCreatedEvent("/sandbox/subfolder"))

    assert handler.events == []


def test_duplicate_events_are_suppressed():
    handler = RansomGuardEventHandler(deduplication_seconds=2)
    event = FileCreatedEvent("/sandbox/test.txt")

    handler.on_created(event)
    handler.on_created(event)

    assert len(handler.events) == 1


def test_event_is_recorded_after_deduplication_window():
    handler = RansomGuardEventHandler(deduplication_seconds=0.01)
    event = FileCreatedEvent("/sandbox/test.txt")

    handler.on_created(event)
    time.sleep(0.02)
    handler.on_created(event)

    assert len(handler.events) == 2


def test_callback_receives_recorded_event():
    received = []
    handler = RansomGuardEventHandler(callback=received.append)
    handler.on_created(FileCreatedEvent("/sandbox/test.txt"))

    assert len(received) == 1
    assert received[0].event_type == "created"


def test_negative_deduplication_interval_is_rejected():
    import pytest

    with pytest.raises(ValueError):
        RansomGuardEventHandler(deduplication_seconds=-1)


def test_monitor_uses_configured_sandbox():
    monitor = RansomGuardFileMonitor()

    assert monitor.watch_directory.name == "sandbox"
    assert monitor.watch_directory.parent.name == "data"


def test_real_filesystem_monitor_detects_file_creation(tmp_path):
    monitor = RansomGuardFileMonitor()
    monitor.watch_directory = tmp_path

    monitor.start()
    try:
        test_file = tmp_path / "live_test.txt"
        test_file.write_text("safe monitoring test", encoding="utf-8")

        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if any(
                event["event_type"] == "created"
                and event["source_path"] == str(test_file)
                for event in monitor.get_events()
            ):
                break
            time.sleep(0.05)

        assert any(
            event["event_type"] == "created"
            and event["source_path"] == str(test_file)
            for event in monitor.get_events()
        )
    finally:
        monitor.stop()
