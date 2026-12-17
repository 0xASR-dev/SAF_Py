"""
Database Connection for SAF-Py
==============================

PostgreSQL database connection using SQLAlchemy.
"""

import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.pool import StaticPool
from typing import Generator

# Load environment variables
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


def get_database_url() -> str:
    """Get database URL from environment or use default."""
    return os.getenv(
        'DATABASE_URL',
        'postgresql://postgres:password@localhost:5432/saf_py'
    )


def make_engine(url: str):
    """
    Create the SQLAlchemy engine for a database URL.

    File-based SQLite gets a normal pool (one connection per session) and a
    busy timeout, because scans write from a worker thread while requests
    read. Only in-memory SQLite shares a single connection (StaticPool),
    since that is the only way all sessions see the same in-memory data.
    """
    if url.startswith('sqlite'):
        in_memory = url in ('sqlite://', 'sqlite:///:memory:') or 'mode=memory' in url
        if in_memory:
            return create_engine(url, connect_args={"check_same_thread": False},
                                 poolclass=StaticPool)
        return create_engine(url, connect_args={"check_same_thread": False, "timeout": 30})
    return create_engine(url, pool_pre_ping=True, pool_size=10, max_overflow=20)


# Create engine
DATABASE_URL = get_database_url()
engine = make_engine(DATABASE_URL)

# Create session factory
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db() -> Generator[Session, None, None]:
    """
    Dependency for getting database session.
    
    Yields:
        Database session
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Initialize database tables."""
    from saf_py.database.models import Base
    Base.metadata.create_all(bind=engine)


def drop_db():
    """Drop all database tables."""
    from saf_py.database.models import Base
    Base.metadata.drop_all(bind=engine)
