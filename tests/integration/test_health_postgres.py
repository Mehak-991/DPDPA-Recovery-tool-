"""``/health`` and ``/ready`` against live PostgreSQL (Day 19)."""

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import URL

from backend.api.health import DatabaseProbe, get_database_probe
from backend.api.main import create_app
from backend.common.config import Settings
from backend.store.database import build_probe_engine


@pytest.fixture
def client(test_db_url: URL) -> TestClient:
    settings = Settings(
        _env_file=None, database_url=test_db_url.render_as_string(hide_password=False)
    )
    probe = DatabaseProbe(lambda: build_probe_engine(settings), ttl_seconds=0)
    app = create_app()
    app.dependency_overrides[get_database_probe] = lambda: probe
    return TestClient(app)


@pytest.fixture
def old_revision(engine: Engine) -> Iterator[None]:
    with engine.begin() as conn:
        head = conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
        conn.execute(text("UPDATE alembic_version SET version_num = '6d821c26bb0a'"))
    yield
    with engine.begin() as conn:
        conn.execute(text("UPDATE alembic_version SET version_num = :v"), {"v": head})


def test_migrated_database_is_healthy_and_ready(client: TestClient) -> None:
    assert client.get("/health").status_code == 200
    response = client.get("/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "checks": {"database": "ok", "schema": "ok"}}


@pytest.mark.usefixtures("old_revision")
def test_outdated_schema_is_not_ready(client: TestClient) -> None:
    assert client.get("/health").status_code == 200
    response = client.get("/ready")
    assert response.status_code == 503
    assert response.json()["checks"] == {"database": "ok", "schema": "outdated"}


def test_missing_migrations_are_not_ready(test_db_url: URL) -> None:
    """A reachable database without the version table (the server's own one)."""
    engine = create_engine(test_db_url.set(database="postgres"))
    try:
        status = DatabaseProbe(lambda: engine).check()
    finally:
        engine.dispose()
    assert status.reachable and status.schema == "outdated"


def test_probe_statements_time_out(test_db_url: URL) -> None:
    settings = Settings(
        _env_file=None, database_url=test_db_url.render_as_string(hide_password=False)
    )
    with build_probe_engine(settings).connect() as conn:
        assert conn.execute(text("SHOW statement_timeout")).scalar_one() == "3s"
