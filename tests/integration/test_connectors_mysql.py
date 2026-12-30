"""MySQL adapter against a live server. All data SYNTHETIC.

Needs ``TEST_MYSQL_URL`` (the optional ``test-sources`` MySQL); skipped with the reason
shown when it is unset or unreachable.
"""

import os
from collections.abc import Iterator

import pytest
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import OperationalError

from agent.connectors.contract import AssetKind, AssetRef, ConnectionState, ResultStatus
from agent.connectors.database import DatabaseConnectorConfig, MySQLConnector
from agent.connectors.errors import (
    ConnectorAuthenticationError,
    ConnectorAuthorizationError,
    ConnectorNotFoundError,
    ConnectorSamplingError,
    UnsupportedOperationError,
)
from agent.connectors.registry import build_default_registry
from agent.extractor import MySQLSampler

TABLES = ("conn_people", "conn_nopk")
WRONG_PW = "zz-sentinel-wrong-password"


@pytest.fixture(scope="module")
def mysql_engine() -> Iterator[Engine]:
    url = os.environ.get("TEST_MYSQL_URL")
    if not url:
        pytest.skip("TEST_MYSQL_URL not configured: MySQL adapter tests not run")
    eng = create_engine(url, connect_args={"connect_timeout": 3})
    try:
        with eng.connect() as conn:
            conn.execute(text("SELECT 1"))
    except OperationalError as exc:
        eng.dispose()
        pytest.skip(f"MySQL not reachable ({exc.orig.__class__.__name__}): not run")
    with eng.begin() as conn:
        for t in TABLES:
            conn.execute(text(f"DROP TABLE IF EXISTS {t}"))
        conn.execute(
            text(
                "CREATE TABLE conn_people "
                "(id INT PRIMARY KEY, email VARCHAR(100), phone VARCHAR(20))"
            )
        )
        conn.execute(
            text("INSERT INTO conn_people VALUES (:i, :e, :p)"),
            [{"i": i, "e": f"user{i}@example.com", "p": f"9{i:09d}"} for i in range(1, 31)],
        )
        conn.execute(text("CREATE TABLE conn_nopk (email VARCHAR(100))"))
        conn.execute(text("CREATE OR REPLACE VIEW conn_view AS SELECT email FROM conn_people"))
    yield eng
    with eng.begin() as conn:
        conn.execute(text("DROP VIEW IF EXISTS conn_view"))
        for t in TABLES:
            conn.execute(text(f"DROP TABLE IF EXISTS {t}"))
    eng.dispose()


def connect(engine: Engine) -> MySQLConnector:
    created = build_default_registry().create("mysql", DatabaseConnectorConfig(), engine=engine)
    assert isinstance(created, MySQLConnector)
    return created


@pytest.fixture
def connector(mysql_engine: Engine, source_mysql_url: URL) -> Iterator[MySQLConnector]:
    """The source through a login that may only read."""
    eng = create_engine(source_mysql_url, connect_args={"connect_timeout": 3})
    yield connect(eng)
    eng.dispose()


def _asset(connector: MySQLConnector, name: str) -> AssetRef:
    return next(a for a in connector.list_assets() if a.name == name)


def test_test_connection(connector: MySQLConnector) -> None:
    check = connector.test_connection()
    assert check.ok and check.state is ConnectionState.OK and check.details["dialect"] == "mysql"


def test_list_assets_and_schema(connector: MySQLConnector) -> None:
    names = {a.name for a in connector.list_assets()}
    assert set(TABLES) <= names
    schema = connector.get_schema(_asset(connector, "conn_people"))
    assert schema.field_names == ("id", "email", "phone")
    assert schema.sampleable and next(f for f in schema.fields if f.name == "id").primary_key


def test_views_are_listed_with_their_own_kind_and_not_sampled(connector: MySQLConnector) -> None:
    kinds = {a.name: a.kind for a in connector.list_assets()}
    assert kinds["conn_view"] is AssetKind.VIEW and kinds["conn_people"] is AssetKind.TABLE
    view = _asset(connector, "conn_view")
    schema = connector.get_schema(view)
    assert schema.field_names == ("email",) and not schema.sampleable
    with pytest.raises(UnsupportedOperationError):
        connector.sample(view)


def test_account_with_write_access_is_refused(mysql_engine: Engine) -> None:
    writer = connect(mysql_engine)  # has all rights on the test database
    check = writer.test_connection()
    assert not check.ok and check.state is ConnectionState.WRITE_ACCESS
    with pytest.raises(ConnectorAuthorizationError) as exc_info:
        writer.list_assets()
    assert exc_info.value.cause_code == "write_access"


def test_table_without_primary_key_is_flagged_not_sampleable(connector: MySQLConnector) -> None:
    asset = _asset(connector, "conn_nopk")
    schema = connector.get_schema(asset)
    assert not schema.sampleable and "no primary key" in schema.notes[0]
    with pytest.raises(ConnectorSamplingError) as exc_info:
        connector.sample(asset)
    assert exc_info.value.cause_type == "MissingPrimaryKeyError"


def test_sample_matches_the_unchanged_sampler(
    connector: MySQLConnector, mysql_engine: Engine
) -> None:
    batch = connector.sample(_asset(connector, "conn_people"))
    direct = MySQLSampler(mysql_engine).sample("conn_people")
    assert batch.rows == direct.rows and batch.method == direct.method == "mysql_pk_range_full"
    assert batch.row_count == 30 and batch.limited is False and batch.complete is True
    assert batch.status is ResultStatus.OK


def test_discovery_is_read_only(mysql_engine: Engine) -> None:
    # A READ ONLY transaction blocks data changes (error 1792). DDL is not covered: MySQL
    # implicitly commits before DDL. The adapters issue catalog reads only; a read-only
    # database user remains the primary control (see docs/connector-architecture.md).
    # Uses the login that may write, so that only the transaction stops the statement.
    with mysql_engine.connect() as conn, pytest.raises(OperationalError) as exc_info:
        connect(mysql_engine)._sampler._begin_read_only(conn)
        conn.execute(text("DELETE FROM conn_people"))
    assert exc_info.value.orig.args[0] == 1792
    with mysql_engine.connect() as conn:
        assert conn.execute(text("SELECT COUNT(*) FROM conn_people")).scalar_one() == 30


def test_missing_table(connector: MySQLConnector) -> None:
    ghost = AssetRef("mysql", "x.ghost", AssetKind.TABLE, "ghost", None)
    with pytest.raises(ConnectorNotFoundError):
        connector.sample(ghost)


def test_wrong_password_is_authentication_error_without_secrets(mysql_engine: Engine) -> None:
    bad = create_engine(
        mysql_engine.url.set(password=WRONG_PW), connect_args={"connect_timeout": 3}
    )
    try:
        connector = build_default_registry().create("mysql", DatabaseConnectorConfig(), engine=bad)
        check = connector.test_connection()
        assert check.state is ConnectionState.AUTHENTICATION_FAILED
        with pytest.raises(ConnectorAuthenticationError) as exc_info:
            connector.list_assets()
    finally:
        bad.dispose()
    err = exc_info.value
    assert err.cause_code == "1045"
    text_out = str(err) + repr(err) + check.message
    for secret in (WRONG_PW, str(mysql_engine.url.username), "sampler_test"):
        assert secret not in text_out
