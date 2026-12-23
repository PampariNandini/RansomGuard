from datetime import datetime
from pathlib import Path

from app.core.entropy import calculate_file_entropy
from app.core.logger import app_logger
from app.database.connection import SessionLocal
from app.database.models import FileEvent as FileEventModel


class EventCollector:
    def __init__(self, session_factory=SessionLocal):
        self.session_factory = session_factory

    def collect(self, event):
        entropy = None
        source_path = Path(event.source_path)

        if event.event_type in {"created", "modified"} and source_path.is_file():
            try:
                entropy = calculate_file_entropy(source_path)
            except OSError as exc:
                app_logger.warning(
                    f"Could not calculate entropy for {source_path}: {exc}"
                )

        timestamp = event.timestamp
        if isinstance(timestamp, str):
            timestamp = datetime.fromisoformat(timestamp)

        record = FileEventModel(
            event_type=event.event_type,
            source_path=event.source_path,
            destination_path=event.destination_path,
            timestamp=timestamp,
            is_directory=event.is_directory,
            entropy=entropy,
        )

        db = self.session_factory()
        try:
            db.add(record)
            db.commit()
            db.refresh(record)
            app_logger.info(
                f"Filesystem event persisted: {event.event_type} - {event.source_path}"
            )
            return record
        except Exception:
            db.rollback()
            app_logger.exception("Failed to persist filesystem event")
            raise
        finally:
            db.close()
