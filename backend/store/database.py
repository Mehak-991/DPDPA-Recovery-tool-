"""Engine, session factory and FastAPI session dependency.

The engine is created lazily on first use, so importing the application never opens
a database connection, and the API can start while PostgreSQL is unavailable.
"""

from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from backend.common.config import Settings, get_settings


class DatabaseNotConfiguredError(RuntimeError):
    """Raised when DATABASE_URL is missing from the environment."""


def build_engine(settings: Settings) -> Engine:
    if not settings.database_url:
        raise DatabaseNotConfiguredError(
            "DATABASE_URL is not set. Copy .env.example to .env and configure it."
        )
    # create_engine() does not connect; connections are opened on first checkout.
    return create_engine(
        settings.database_url,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_timeout=settings.db_pool_timeout,
        pool_recycle=settings.db_pool_recycle,
        pool_pre_ping=True,  # transparently replace connections dropped by the server
        # Fail fast instead of hanging when PostgreSQL is unreachable.
        connect_args={"connect_timeout": settings.db_connect_timeout},
        echo=settings.db_echo,
    )


@lru_cache
def get_engine() -> Engine:
    return build_engine(get_settings())


@lru_cache
def get_session_factory() -> sessionmaker[Session]:
    return sessionmaker(bind=get_engine(), autoflush=False, expire_on_commit=False)


def get_db() -> Iterator[Session]:
    """FastAPI dependency: yields a session and always closes it.

    Rolls back on error so a failed request never leaks an open transaction.
    """
    session = get_session_factory()()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
