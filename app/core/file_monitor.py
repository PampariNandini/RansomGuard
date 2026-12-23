import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from app.core.config import CONFIG, PROJECT_ROOT
from app.core.logger import app_logger


@dataclass
class FileEvent:
    event_type: str
    source_path: str
    destination_path: str | None
    timestamp: str
    is_directory: bool

    def to_dict(self) -> dict:
        return asdict(self)


class RansomGuardEventHandler(FileSystemEventHandler):
    """Collect filesystem events and suppress rapid duplicate notifications."""

    def __init__(
        self,
        callback: Callable[[FileEvent], None] | None = None,
        deduplication_seconds: float = 1.0,
        max_events: int = 1000,
    ):
        super().__init__()
        if deduplication_seconds < 0:
            raise ValueError("Deduplication interval cannot be negative")
        if max_events < 1:
            raise ValueError("max_events must be at least 1")

        self.callback = callback
        self.deduplication_seconds = deduplication_seconds
        self.max_events = max_events
        self.events: list[FileEvent] = []
        self._recent: dict[tuple, float] = {}
        self._lock = threading.Lock()

    def _record(
        self,
        event_type: str,
        source_path: str,
        destination_path: str | None = None,
        is_directory: bool = False,
    ) -> None:
        if is_directory:
            return

        now = time.monotonic()
        key = (event_type, source_path, destination_path)

        with self._lock:
            previous = self._recent.get(key)
            if previous is not None and now - previous < self.deduplication_seconds:
                return

            self._recent[key] = now
            cutoff = now - max(self.deduplication_seconds * 2, 10)
            self._recent = {
                item: seen_at
                for item, seen_at in self._recent.items()
                if seen_at >= cutoff
            }

            recorded = FileEvent(
                event_type=event_type,
                source_path=source_path,
                destination_path=destination_path,
                timestamp=datetime.now(timezone.utc).isoformat(),
                is_directory=False,
            )
            self.events.append(recorded)
            if len(self.events) > self.max_events:
                del self.events[:-self.max_events]

        app_logger.info(
            "Filesystem event: {} | {} | destination={}",
            event_type,
            source_path,
            destination_path,
        )

        if self.callback:
            self.callback(recorded)

    def on_created(self, event: FileSystemEvent) -> None:
        self._record("created", event.src_path, is_directory=event.is_directory)

    def on_modified(self, event: FileSystemEvent) -> None:
        self._record("modified", event.src_path, is_directory=event.is_directory)

    def on_deleted(self, event: FileSystemEvent) -> None:
        self._record("deleted", event.src_path, is_directory=event.is_directory)

    def on_moved(self, event: FileSystemEvent) -> None:
        self._record(
            "renamed",
            event.src_path,
            destination_path=event.dest_path,
            is_directory=event.is_directory,
        )


class RansomGuardFileMonitor:
    """Monitor only the configured RansomGuard sandbox directory."""

    def __init__(self, callback: Callable[[FileEvent], None] | None = None):
        monitoring = CONFIG["monitoring"]
        configured_path = Path(monitoring["watch_directory"])
        self.watch_directory = (
            configured_path
            if configured_path.is_absolute()
            else PROJECT_ROOT / configured_path
        ).resolve()

        self.recursive = bool(monitoring.get("recursive", True))
        self.handler = RansomGuardEventHandler(
            callback=callback,
            deduplication_seconds=float(
                monitoring.get("event_deduplication_seconds", 1.0)
            ),
        )
        self.observer = Observer()
        self._started = False

    def start(self) -> None:
        if self._started:
            return
        self.watch_directory.mkdir(parents=True, exist_ok=True)
        self.observer.schedule(
            self.handler,
            str(self.watch_directory),
            recursive=self.recursive,
        )
        self.observer.start()
        self._started = True
        app_logger.info("RansomGuard monitoring started: {}", self.watch_directory)

    def stop(self) -> None:
        if not self._started:
            return
        self.observer.stop()
        self.observer.join(timeout=5)
        self._started = False
        app_logger.info("RansomGuard monitoring stopped")

    def get_events(self) -> list[dict]:
        with self.handler._lock:
            return [event.to_dict() for event in self.handler.events]
