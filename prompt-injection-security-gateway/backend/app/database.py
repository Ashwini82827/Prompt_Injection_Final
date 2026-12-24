from typing import Generator, Optional
from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker, Session
from sqlalchemy.exc import SQLAlchemyError

from app.config import get_settings


class Base(DeclarativeBase):
    """SQLAlchemy declarative base for all PostgreSQL models."""


settings = get_settings()

# Enforce PostgreSQL configuration cleanly; never silently substitute SQLite.
engine = create_engine(
    settings.DATABASE_URL,
    pool_pre_ping=True,
    pool_size=10,
    max_overflow=20,
    future=True,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, class_=Session)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a transactional PostgreSQL session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def check_database_health() -> tuple[bool, Optional[str]]:
    """Verify live PostgreSQL connectivity without silent fallback."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True, None
    except SQLAlchemyError as exc:
        return False, (
            f"PostgreSQL connection failed ({exc.__class__.__name__}). "
            "Ensure PostgreSQL is running and DATABASE_URL is configured correctly."
        )
