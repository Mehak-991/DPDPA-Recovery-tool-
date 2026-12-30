"""Engine, session factory and FastAPI session dependency.

The engine is created lazily on first use, so importing the application never opens
a database connection, and the API can start while PostgreSQL is unavailable.
"""

from collections.abc import Iterator
from functools import lru_cache
from typing import Any, Final

from sqlalchemy import Engine, create_engine, make_url
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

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


PROBE_TIMEOUT_SECONDS: Final = 3


def build_probe_engine(settings: Settings) -> Engine:
    """An engine for health checks only: no pool, short timeouts.

    Separate from the request pool, so a busy pool is not reported as a database outage
    and a health check never waits for (or takes) a request's connection.
    """
    if not settings.database_url:
        raise DatabaseNotConfiguredError("DATABASE_URL is not set.")
    connect_args: dict[str, Any] = {}
    if make_url(settings.database_url).get_backend_name() == "postgresql":
        connect_args = {
            "connect_timeout": min(PROBE_TIMEOUT_SECONDS, settings.db_connect_timeout),
            "options": f"-c statement_timeout={PROBE_TIMEOUT_SECONDS * 1000}",
            "tcp_user_timeout": PROBE_TIMEOUT_SECONDS * 1000,
        }
    return create_engine(settings.database_url, poolclass=NullPool, connect_args=connect_args)


@lru_cache
def get_engine() -> Engine:
    return build_engine(get_settings())


@lru_cache
def get_session_factory() -> sessionmaker[Session]:
    return sessionmaker(bind=get_engine(), autoflush=False, expire_on_commit=False)


@lru_cache
def _ops_session_factory(database_url: str) -> sessionmaker[Session]:
    engine = build_engine(get_settings().model_copy(update={"database_url": database_url}))
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_ops_session_factory() -> sessionmaker[Session]:
    """Sessions of the maintenance scheduler and the admin command line: the login in
    ``OPS_DATABASE_URL``, which may list the tenants, or ``DATABASE_URL`` if it is unset."""
    url = get_settings().ops_database_url
    return _ops_session_factory(url) if url else get_session_factory()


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
