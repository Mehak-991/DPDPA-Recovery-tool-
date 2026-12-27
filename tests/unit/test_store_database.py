"""Database configuration tests. No database connection required."""

from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.pool import NullPool

from backend.common.config import Settings
from backend.store import database
from backend.store.database import (
    DatabaseNotConfiguredError,
    build_engine,
    build_probe_engine,
    get_db,
)

# Unroutable TEST-NET-1 address: proves nothing below ever opens a connection.
UNREACHABLE_URL = "postgresql+psycopg://user:placeholder@192.0.2.1:5432/nowhere"


def _settings(**overrides: object) -> Settings:
    return Settings(_env_file=None, **overrides)  # type: ignore[call-arg]


def test_missing_database_url_raises_clear_error() -> None:
    with pytest.raises(DatabaseNotConfiguredError, match="DATABASE_URL"):
        build_engine(_settings(database_url=None))


def test_engine_uses_psycopg3_and_pool_settings() -> None:
    engine = build_engine(
        _settings(database_url=UNREACHABLE_URL, db_pool_size=3, db_max_overflow=7)
    )
    try:
        assert engine.dialect.name == "postgresql"
        assert engine.dialect.driver == "psycopg"
        assert engine.pool.size() == 3  # type: ignore[attr-defined]
        assert engine.pool._max_overflow == 7  # type: ignore[attr-defined]
        assert engine.pool._pre_ping is True
    finally:
        engine.dispose()


def test_engine_creation_does_not_connect() -> None:
    # Would hang / fail if create_engine connected eagerly.
    engine = build_engine(_settings(database_url=UNREACHABLE_URL))
    assert engine.pool.checkedout() == 0  # type: ignore[attr-defined]
    engine.dispose()


def test_app_starts_without_database_but_reports_unhealthy() -> None:
    from backend.api.health import DatabaseProbe, get_database_probe
    from backend.api.main import create_app

    app = create_app()
    probe = DatabaseProbe(lambda: build_probe_engine(_settings(database_url=UNREACHABLE_URL)))
    app.dependency_overrides[get_database_probe] = lambda: probe
    client = TestClient(app)
    assert client.get("/").status_code == 200  # the process itself starts and answers
    response = client.get("/health")
    assert response.status_code == 503 and response.json() == {"status": "unavailable"}


def test_probe_engine_does_not_use_the_request_pool() -> None:
    engine = build_probe_engine(_settings(database_url=UNREACHABLE_URL))
    assert isinstance(engine.pool, NullPool)
    with pytest.raises(DatabaseNotConfiguredError):
        build_probe_engine(_settings(database_url=None))


def test_get_db_closes_session(monkeypatch: pytest.MonkeyPatch) -> None:
    session = MagicMock()
    monkeypatch.setattr(database, "get_session_factory", lambda: lambda: session)

    gen = get_db()
    assert next(gen) is session
    with pytest.raises(StopIteration):
        next(gen)

    session.close.assert_called_once()
    session.rollback.assert_not_called()


def test_get_db_rolls_back_and_closes_on_error(monkeypatch: pytest.MonkeyPatch) -> None:
    session = MagicMock()
    monkeypatch.setattr(database, "get_session_factory", lambda: lambda: session)

    gen = get_db()
    next(gen)
    with pytest.raises(ValueError):
        gen.throw(ValueError("request failed"))

    session.rollback.assert_called_once()
    session.close.assert_called_once()
