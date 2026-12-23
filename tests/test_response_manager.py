import hashlib
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from app.database.models import Base, QuarantineEvidence
from app.response.quarantine_manager import QuarantineManager


def create_manager(tmp_path, request):
    sandbox = tmp_path / "sandbox"
    quarantine = tmp_path / "quarantine"
    sandbox.mkdir()

    engine = create_engine(
        f"sqlite:///{tmp_path / 'response_test.db'}",
        poolclass=NullPool,
    )
    Base.metadata.create_all(engine)
    request.addfinalizer(engine.dispose)
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    manager = QuarantineManager(factory)
    manager.sandbox = sandbox.resolve()
    manager.quarantine = quarantine.resolve()
    manager.simulation_mode = True
    manager.response_config = {
        "preserve_original_files": True,
        "simulation_mode": True,
    }
    return manager, factory, sandbox, quarantine


def test_evidence_is_copied_and_original_is_preserved(tmp_path, request):
    manager, factory, sandbox, quarantine = create_manager(tmp_path, request)
    source = sandbox / "sample.txt"
    source.write_bytes(b"harmless ransomware simulation data")

    result = manager.preserve_evidence(source, incident_id=None)

    destination = Path(result["quarantine_path"])
    assert result["status"] == "preserved"
    assert destination.exists()
    assert destination.parent == quarantine.resolve()
    assert source.read_bytes() == b"harmless ransomware simulation data"
    assert destination.read_bytes() == source.read_bytes()
    assert result["sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()
    assert result["simulation_mode"] is True

    with factory() as db:
        record = db.scalar(select(QuarantineEvidence))
        assert record is not None
        assert record.sha256 == result["sha256"]
        assert record.action == "evidence_copy"


def test_duplicate_evidence_is_not_copied_again(tmp_path, request):
    manager, factory, sandbox, quarantine = create_manager(tmp_path, request)
    source = sandbox / "duplicate.txt"
    source.write_text("same evidence")

    first = manager.preserve_evidence(source)
    second = manager.preserve_evidence(source)

    assert first["status"] == "preserved"
    assert second["status"] == "already_preserved"

    with factory() as db:
        records = list(db.scalars(select(QuarantineEvidence)))
        assert len(records) == 1


def test_file_outside_sandbox_is_rejected(tmp_path, request):
    manager, factory, sandbox, quarantine = create_manager(tmp_path, request)
    outside = tmp_path / "outside.txt"
    outside.write_text("not allowed")

    with pytest.raises(ValueError, match="inside the monitored sandbox"):
        manager.preserve_evidence(outside)

    assert not quarantine.exists()


def test_directory_is_rejected(tmp_path, request):
    manager, factory, sandbox, quarantine = create_manager(tmp_path, request)
    directory = sandbox / "folder"
    directory.mkdir()

    with pytest.raises(ValueError, match="regular file"):
        manager.preserve_evidence(directory)


def test_missing_evidence_file_is_rejected(tmp_path, request):
    manager, factory, sandbox, quarantine = create_manager(tmp_path, request)
    with pytest.raises(FileNotFoundError):
        manager.preserve_evidence(sandbox / "missing.txt")
    assert not quarantine.exists()


def test_preservation_disabled_is_rejected(tmp_path, request):
    manager, factory, sandbox, quarantine = create_manager(tmp_path, request)
    source = sandbox / "protected.txt"
    source.write_text("preserve the original")
    manager.response_config["preserve_original_files"] = False

    with pytest.raises(ValueError, match="preservation must remain enabled"):
        manager.preserve_evidence(source)

    assert source.read_text() == "preserve the original"
    assert not quarantine.exists()


def test_destination_collision_uses_unique_name(tmp_path, request):
    manager, factory, sandbox, quarantine = create_manager(tmp_path, request)
    source = sandbox / "collision.txt"
    source.write_bytes(b"unique evidence")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    quarantine.mkdir()
    occupied = quarantine / f"{digest[:16]}_{source.name}"
    occupied.write_bytes(b"pre-existing content")

    result = manager.preserve_evidence(source)
    destination = Path(result["quarantine_path"])

    assert result["status"] == "preserved"
    assert destination != occupied
    assert destination.read_bytes() == source.read_bytes()
    assert occupied.read_bytes() == b"pre-existing content"


def test_corrupted_copy_is_rejected_and_cleaned(tmp_path, request, monkeypatch):
    import app.response.quarantine_manager as module

    manager, factory, sandbox, quarantine = create_manager(tmp_path, request)
    source = sandbox / "integrity.txt"
    source.write_bytes(b"original evidence bytes")

    def corrupt_copy(source_path, destination_path):
        Path(destination_path).write_bytes(b"corrupted evidence")

    monkeypatch.setattr(module.shutil, "copy2", corrupt_copy)

    with pytest.raises(IOError, match="integrity verification failed"):
        manager.preserve_evidence(source)

    assert list(quarantine.glob(".*.tmp")) == []
    assert list(quarantine.iterdir()) == []
    assert source.read_bytes() == b"original evidence bytes"


def test_database_commit_failure_removes_unrecorded_copy(tmp_path, request):
    manager, factory, sandbox, quarantine = create_manager(tmp_path, request)
    source = sandbox / "commit-failure.txt"
    source.write_bytes(b"evidence for database failure test")

    class CommitFailingSession:
        def __init__(self, session):
            self.session = session

        def __getattr__(self, name):
            return getattr(self.session, name)

        def commit(self):
            raise RuntimeError("simulated database commit failure")

    manager.session_factory = lambda: CommitFailingSession(factory())

    with pytest.raises(RuntimeError, match="simulated database commit failure"):
        manager.preserve_evidence(source)

    assert source.exists()
    assert not quarantine.exists() or list(quarantine.iterdir()) == []

    with factory() as db:
        assert list(db.scalars(select(QuarantineEvidence))) == []
