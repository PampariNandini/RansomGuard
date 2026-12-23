from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import CONFIG, PROJECT_ROOT
from app.database.models import Base

database_url = CONFIG["database"]["url"]

if database_url.startswith("sqlite:///") and not database_url.startswith("sqlite:////"):
    relative_path = database_url.removeprefix("sqlite:///")
    database_path = (PROJECT_ROOT / relative_path).resolve()
    database_path.parent.mkdir(parents=True, exist_ok=True)
    database_url = f"sqlite:///{database_path}"

engine = create_engine(
    database_url,
    connect_args={"check_same_thread": False} if database_url.startswith("sqlite") else {},
    pool_pre_ping=True,
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    expire_on_commit=False,
)


def initialize_database():
    Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
