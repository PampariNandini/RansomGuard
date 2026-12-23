import hashlib
import os
import shutil
import uuid
from pathlib import Path

from sqlalchemy import select

from app.core.config import CONFIG, PROJECT_ROOT
from app.core.logger import app_logger
from app.database.connection import SessionLocal
from app.database.models import QuarantineEvidence


class QuarantineManager:
    """Preserve suspicious sandbox files as non-destructive evidence copies."""

    def __init__(self, session_factory=SessionLocal):
        self.session_factory = session_factory
        self.response_config = CONFIG["response"]
        self.sandbox = (
            PROJECT_ROOT / CONFIG["monitoring"]["watch_directory"]
        ).resolve()
        self.quarantine = (
            PROJECT_ROOT / self.response_config["quarantine_directory"]
        ).resolve()
        self.simulation_mode = bool(
            self.response_config.get("simulation_mode", True)
        )

        if self.sandbox == self.quarantine or self.sandbox in self.quarantine.parents:
            raise ValueError("Quarantine directory must not be inside the sandbox.")

    @staticmethod
    def _sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as file:
            for chunk in iter(lambda: file.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def preserve_evidence(self, file_path, incident_id=None):
        source = Path(file_path).resolve(strict=True)

        if source == self.sandbox or self.sandbox not in source.parents:
            raise ValueError("Evidence source must be a file inside the monitored sandbox.")

        if not source.is_file():
            raise ValueError("Evidence source must be a regular file.")

        if not self.response_config.get("preserve_original_files", True):
            raise ValueError("Original-file preservation must remain enabled.")

        source_hash = self._sha256(source)
        file_size = source.stat().st_size

        db = self.session_factory()
        temporary_path = None
        destination_path = None
        database_committed = False

        try:
            existing = db.scalar(
                select(QuarantineEvidence).where(
                    QuarantineEvidence.original_path == str(source),
                    QuarantineEvidence.sha256 == source_hash,
                )
            )

            if existing and Path(existing.quarantine_path).is_file():
                return {
                    "status": "already_preserved",
                    "evidence_id": existing.id,
                    "original_path": existing.original_path,
                    "quarantine_path": existing.quarantine_path,
                    "sha256": existing.sha256,
                }

            self.quarantine.mkdir(parents=True, exist_ok=True)

            safe_name = f"{source_hash[:16]}_{source.name}"
            destination = self.quarantine / safe_name

            if destination.exists():
                destination = self.quarantine / (
                    f"{source_hash[:16]}_{uuid.uuid4().hex[:8]}_{source.name}"
                )

            temporary_path = self.quarantine / (
                f".{uuid.uuid4().hex}.tmp"
            )

            shutil.copy2(source, temporary_path)

            copied_hash = self._sha256(temporary_path)
            if copied_hash != source_hash:
                raise IOError("Evidence integrity verification failed after copying.")

            os.replace(temporary_path, destination)
            temporary_path = None
            destination_path = destination

            evidence = QuarantineEvidence(
                incident_id=incident_id,
                original_path=str(source),
                quarantine_path=str(destination),
                sha256=source_hash,
                file_size=file_size,
                simulation_mode=self.simulation_mode,
                action="evidence_copy",
            )
            db.add(evidence)
            db.commit()
            database_committed = True
            db.refresh(evidence)

            app_logger.warning(
                "Evidence preserved: id={} sha256={} simulation_mode={}",
                evidence.id,
                source_hash,
                self.simulation_mode,
            )

            return {
                "status": "preserved",
                "evidence_id": evidence.id,
                "original_path": str(source),
                "quarantine_path": str(destination),
                "sha256": source_hash,
                "file_size": file_size,
                "simulation_mode": self.simulation_mode,
            }

        except Exception:
            db.rollback()
            if temporary_path and temporary_path.exists():
                temporary_path.unlink()
            if (
                not database_committed
                and destination_path is not None
                and destination_path.exists()
            ):
                destination_path.unlink()
            app_logger.exception("Evidence preservation failed for {}", source)
            raise
        finally:
            db.close()
