from datetime import datetime, timezone

import psutil

from app.core.logger import app_logger
from app.database.connection import SessionLocal
from app.database.models import ProcessRecord


class ProcessMonitor:
    """Collect process metadata without terminating or modifying processes."""

    def __init__(self, session_factory=SessionLocal):
        self.session_factory = session_factory

    @staticmethod
    def collect_processes() -> list[dict]:
        records = []

        for process in psutil.process_iter(
            ["pid", "name", "exe", "username", "memory_percent"]
        ):
            try:
                info = process.info
                if not info.get("pid"):
                    continue

                cpu_reader = getattr(process, "cpu_percent", None)
                cpu_percent = float(cpu_reader(interval=None)) if cpu_reader else 0.0

                records.append({
                    "pid": info["pid"],
                    "process_name": info.get("name") or "unknown",
                    "executable_path": info.get("exe"),
                    "username": info.get("username"),
                    "cpu_percent": max(0.0, cpu_percent),
                    "memory_percent": float(info.get("memory_percent") or 0.0),
                })

            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess,
            ):
                continue

        return records

    def save_snapshot(self) -> int:
        records = self.collect_processes()
        db = self.session_factory()

        try:
            for item in records:
                db.add(ProcessRecord(**item))
            db.commit()
            app_logger.info("Saved process snapshot: {} processes", len(records))
            return len(records)
        except Exception:
            db.rollback()
            app_logger.exception("Failed to save process snapshot")
            raise
        finally:
            db.close()
