"""Integration fixtures against a real PostgreSQL (the docker compose service).

Uses a SEPARATE throwaway database (default "discovery_test"), built with Alembic
migrations. The application database is never touched. All tests are skipped when
PostgreSQL is not reachable.

By default the test database sits on the server of DATABASE_URL. Override the target with
TEST_DATABASE_URL if needed. It is dropped and recreated, so its name must end with "_test".

Row-level security (Day 25). When the server has the logins of
infrastructure/database/roles.sql and the test login is a member of them, that script is
applied to the test database, and every service transaction of every test runs with the
rights of ``dpdpa_app`` (``dpdpa_ops`` where all tenants are listed). The tests' own set-up
and assertions keep the owner's rights. Without the logins those checks do not happen;
DPDPA_REQUIRE_DB_ROLES=1 (set in CI) turns that into a failure.

Source logins (Day 25). The agent refuses a source account that can write, so tests that run
it need a second, read-only login: TEST_SOURCE_DATABASE_URL (same PostgreSQL server; a login
without any rights, the tests grant it SELECT on their own schemas) and
TEST_SOURCE_MYSQL_URL (SELECT and SHOW VIEW on the database of TEST_MYSQL_URL). Those tests
are skipped without it, or fail with DPDPA_REQUIRE_DB_ROLES=1.
"""

import os
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, create_engine, make_url, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from backend.common.config import get_settings
from backend.store import tenancy
from tests.database_guard import (
    UnsafeTestDatabaseError,
    check_test_target,
    drop_test_database,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
TEST_DB_NAME = "discovery_test"
ROLES_SCRIPT = REPO_ROOT / "infrastructure" / "database" / "roles.sql"
ROLES = ("dpdpa_owner", "dpdpa_app", "dpdpa_ops")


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


def _source_login(variable: str) -> URL:
    raw = os.environ.get(variable)
    if raw:
        return make_url(raw)
    message = f"{variable} not configured: no read-only source login"
    if os.environ.get("DPDPA_REQUIRE_DB_ROLES") == "1":
        pytest.fail(message)
    pytest.skip(message)


@pytest.fixture(scope="session")
def source_db_url(test_db_url: URL) -> URL:
    """The test database as the agent sees it: through a read-only login."""
    login = _source_login("TEST_SOURCE_DATABASE_URL")
    return test_db_url.set(username=login.username, password=login.password)


@pytest.fixture(scope="session")
def source_mysql_url() -> URL:
    return _source_login("TEST_SOURCE_MYSQL_URL")


def grant_read(engine: Engine, schema: str, reader: URL) -> None:
    """Let the read-only source login read one test schema."""
    with engine.begin() as conn:
        conn.execute(text(f'GRANT USAGE ON SCHEMA "{schema}" TO "{reader.username}"'))
        conn.execute(
            text(f'GRANT SELECT ON ALL TABLES IN SCHEMA "{schema}" TO "{reader.username}"')
        )


def apply_roles(engine: Engine) -> bool:
    """Run roles.sql on a test database. ``False`` if the test login may not."""
    with engine.connect() as conn:
        usable = conn.scalar(
            text(
                "SELECT count(*) FROM pg_roles "
                "WHERE rolname = ANY(:roles) AND pg_has_role(oid, 'MEMBER')"
            ),
            {"roles": list(ROLES)},
        )
        if usable != len(ROLES):
            return False
        raw: Any = conn.connection.driver_connection
        raw.execute(ROLES_SCRIPT.read_text(encoding="utf-8"))
    return True


@pytest.fixture(scope="session")
def database_roles(engine: Engine) -> bool:
    applied = apply_roles(engine)
    if not applied and os.environ.get("DPDPA_REQUIRE_DB_ROLES") == "1":
        pytest.fail("the test login is not a member of dpdpa_owner, dpdpa_app and dpdpa_ops")
    return applied


@pytest.fixture(autouse=True)
def restricted_service_rights(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Service transactions run with the production logins' rights (see the module text)."""
    if "engine" not in request.fixturenames or not request.getfixturevalue("database_roles"):
        return
    target = request.getfixturevalue("engine")
    begin: Callable[..., None] = tenancy.begin

    def begin_restricted(session: Session, tenant_id: Any, **options: Any) -> None:
        begin(session, tenant_id, **options)
        if session.get_bind().engine is target:
            role = session.info.get("role", "dpdpa_ops" if tenant_id is None else "dpdpa_app")
            session.execute(text(f"SET LOCAL ROLE {role}"))

    monkeypatch.setattr(tenancy, "begin", begin_restricted)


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
