"""Integration fixtures against a real PostgreSQL (the docker compose service).

Uses a SEPARATE throwaway database (default "discovery_test"), built with Alembic
migrations. The application database is never touched. All tests are skipped when
PostgreSQL is not reachable.

By default the test database sits on the server of DATABASE_URL. Override the target with
TEST_DATABASE_URL if needed. It is dropped and recreated, so its name must end with "_test".
"""

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, create_engine, make_url, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from backend.common.config import get_settings
from tests.database_guard import (
    UnsafeTestDatabaseError,
    check_test_target,
    drop_test_database,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
TEST_DB_NAME = "discovery_test"


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for item in items:
        if Path(item.fspath).is_relative_to(Path(__file__).parent):
            item.add_marker(pytest.mark.integration)


def _test_url() -> URL | None:
    explicit = os.environ.get("TEST_DATABASE_URL")
    if explicit:
        return make_url(explicit)
    app_url = get_settings().database_url
    if not app_url:
        return None
    return make_url(app_url).set(database=TEST_DB_NAME)


@pytest.fixture(scope="session")
def test_db_url() -> URL:
    url = _test_url()
    if url is None:
        pytest.skip("DATABASE_URL / TEST_DATABASE_URL not configured")
    app_url = get_settings().database_url
    try:
        check_test_target(url, make_url(app_url).database if app_url else None)
    except UnsafeTestDatabaseError as exc:
        pytest.fail(str(exc))

    admin = create_engine(
        url.set(database="postgres"),
        isolation_level="AUTOCOMMIT",
        connect_args={"connect_timeout": 3},
    )
    try:
        with admin.connect() as conn:
            drop_test_database(conn, str(url.database))
            conn.execute(text(f'CREATE DATABASE "{url.database}"'))
    except OperationalError as exc:
        pytest.skip(f"PostgreSQL not reachable: {exc.orig.__class__.__name__}")
    finally:
        admin.dispose()

    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.attributes["database_url"] = url.render_as_string(hide_password=False)
    command.upgrade(cfg, "head")
    return url


@pytest.fixture(scope="session")
def engine(test_db_url: URL) -> Iterator[Engine]:
    eng = create_engine(test_db_url, connect_args={"connect_timeout": 3})
    yield eng
    eng.dispose()


@pytest.fixture
def session(engine: Engine) -> Iterator[Session]:
    """Each test runs inside a transaction that is always rolled back."""
    with engine.connect() as conn:
        trans = conn.begin()
        sess = Session(bind=conn, join_transaction_mode="create_savepoint")
        try:
            yield sess
        finally:
            sess.close()
            trans.rollback()
