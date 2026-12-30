"""PostgreSQL adapter against a live server (discovery_test). All data SYNTHETIC."""

from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import Connection, Engine, create_engine, event, text
from sqlalchemy.engine import URL

from agent.connectors.contract import AssetKind, AssetRef, Capability, ConnectionState, ResultStatus
from agent.connectors.database import DatabaseConnectorConfig, PostgresConnector
from agent.connectors.errors import (
    ConnectorAuthenticationError,
    ConnectorAuthorizationError,
    ConnectorNotFoundError,
    ErrorCategory,
    UnsupportedOperationError,
)
from agent.connectors.registry import build_default_registry
from agent.extractor import PostgresSampler
from tests.integration.conftest import grant_read

SCHEMA = "conn_src"
WRONG_PW = "zz-sentinel-wrong-password"


@pytest.fixture(scope="module")
def source(engine: Engine) -> Iterator[Engine]:
    with engine.begin() as conn:
        conn.execute(text(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE"))
        conn.execute(text(f"CREATE SCHEMA {SCHEMA}"))
        conn.execute(
            text(f"CREATE TABLE {SCHEMA}.people (id int PRIMARY KEY, email text, phone text)")
        )
        conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.people "  # noqa: S608
                "SELECT g, 'user' || g || '@example.com', '9' || lpad(g::text, 9, '0') "
                "FROM generate_series(1, 30) g"
            )
        )
        conn.execute(text(f"CREATE TABLE {SCHEMA}.events (payload text)"))
        conn.execute(text(f"CREATE VIEW {SCHEMA}.contacts AS SELECT email FROM {SCHEMA}.people"))  # noqa: S608
        conn.execute(
            text(
                f"CREATE MATERIALIZED VIEW {SCHEMA}.totals AS "  # noqa: S608
                f"SELECT count(*) AS n FROM {SCHEMA}.people"
            )
        )
    yield engine
    with engine.begin() as conn:
        conn.execute(text(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE"))


@pytest.fixture(scope="module")
def reader(source: Engine, source_db_url: URL) -> Iterator[Engine]:
    """The source through a login that may only read."""
    grant_read(source, SCHEMA, source_db_url)
    eng = create_engine(source_db_url, connect_args={"connect_timeout": 3})
    yield eng
    eng.dispose()


def connect(engine: Engine) -> PostgresConnector:
    created = build_default_registry().create(
        "postgresql", DatabaseConnectorConfig(schemas=(SCHEMA,), seed=7), engine=engine
    )
    assert isinstance(created, PostgresConnector)
    return created


@pytest.fixture
def connector(reader: Engine) -> PostgresConnector:
    return connect(reader)


def _people(connector: PostgresConnector) -> AssetRef:
    return next(a for a in connector.list_assets() if a.name == "people")


def test_test_connection(connector: PostgresConnector) -> None:
    check = connector.test_connection()
    assert check.ok and check.state is ConnectionState.OK
    assert check.details["dialect"] == "postgresql"
    assert check.details["server_version"].split(".")[0].isdigit()


def test_list_assets(connector: PostgresConnector) -> None:
    assets = connector.list_assets()
    assert [(a.asset_id, a.kind) for a in assets] == [
        (f"{SCHEMA}.contacts", AssetKind.VIEW),
        (f"{SCHEMA}.events", AssetKind.TABLE),
        (f"{SCHEMA}.people", AssetKind.TABLE),
        (f"{SCHEMA}.totals", AssetKind.VIEW),
    ]
    assert all(a.container == SCHEMA for a in assets)
    assert connector.list_assets(limit=1) == assets[:1]


@pytest.mark.parametrize(("name", "columns"), [("contacts", ("email",)), ("totals", ("n",))])
def test_views_have_a_schema_but_are_not_sampled(
    connector: PostgresConnector, name: str, columns: tuple[str, ...]
) -> None:
    view = next(a for a in connector.list_assets() if a.name == name)
    schema = connector.get_schema(view)
    assert schema.field_names == columns
    assert not schema.sampleable and "views are not sampled" in schema.notes[0]
    with pytest.raises(UnsupportedOperationError):
        connector.sample(view)


def assert_refused(engine: Engine) -> None:
    connector = connect(engine)
    check = connector.test_connection()
    assert not check.ok and check.state is ConnectionState.WRITE_ACCESS
    people = AssetRef("postgresql", f"{SCHEMA}.people", AssetKind.TABLE, "people", SCHEMA)
    for operation in (
        connector.list_assets,
        lambda: connector.get_schema(people),
        lambda: connector.sample(people),
    ):
        with pytest.raises(ConnectorAuthorizationError) as exc_info:
            operation()
        assert exc_info.value.cause_code == "write_access"
        assert str(engine.url.username) not in str(exc_info.value)


def test_owner_of_the_tables_is_refused(source: Engine) -> None:
    assert_refused(source)


@pytest.mark.parametrize(
    ("right", "target"),
    [
        ("INSERT", "people"),
        ("UPDATE (email)", "people"),
        ("DELETE", "events"),
        ("TRUNCATE", "events"),
        ("UPDATE", "contacts"),  # writes through a view reach the table
    ],
)
@pytest.mark.parametrize("to_everyone", [False, True])
def test_any_right_to_change_data_is_refused(
    source: Engine, reader: Engine, right: str, target: str, to_everyone: bool
) -> None:
    grantee = "PUBLIC" if to_everyone else f'"{reader.url.username}"'
    with source.begin() as conn:
        conn.execute(text(f"GRANT {right} ON {SCHEMA}.{target} TO {grantee}"))
    try:
        assert_refused(reader)
    finally:
        with source.begin() as conn:
            conn.execute(text(f"REVOKE {right} ON {SCHEMA}.{target} FROM {grantee}"))
    assert connect(reader).test_connection().ok


def test_get_schema(connector: PostgresConnector) -> None:
    schema = connector.get_schema(_people(connector))
    assert schema.field_names == ("id", "email", "phone")
    by_name = {f.name: f for f in schema.fields}
    assert by_name["id"].primary_key and by_name["id"].data_type == "INTEGER"
    assert by_name["email"].data_type == "TEXT" and by_name["email"].nullable is True
    assert schema.sampleable and schema.status is ResultStatus.OK


def test_sample_matches_the_unchanged_sampler(connector: PostgresConnector, source: Engine) -> None:
    batch = connector.sample(_people(connector))
    direct = PostgresSampler(source, seed=7).sample("people", schema=SCHEMA)
    assert batch.rows == direct.rows  # identical sampling behaviour
    assert batch.columns == direct.columns == ("id", "email", "phone")
    assert batch.method == direct.method and batch.row_limit == 1000
    assert batch.row_count == 30 and batch.limited is False


def test_sample_column_subset_and_empty_table(connector: PostgresConnector) -> None:
    batch = connector.sample(_people(connector), columns=["email"])
    assert batch.columns == ("email",) and batch.row_count == 30
    events = next(a for a in connector.list_assets() if a.name == "events")
    empty = connector.sample(events)
    assert empty.status is ResultStatus.EMPTY and empty.complete is True and empty.rows == []


def test_discovery_runs_in_a_read_only_transaction(
    connector: PostgresConnector, reader: Engine
) -> None:
    with connector._read_only() as conn:
        assert conn.execute(text("SHOW transaction_read_only")).scalar_one() == "on"
    seen: list[str] = []

    def capture(conn: Connection, cursor: Any, statement: str, *args: Any) -> None:
        seen.append(statement.lstrip().upper())

    event.listen(reader, "before_cursor_execute", capture)
    try:
        connector.list_assets()
        connector.get_schema(_people(connector))
    finally:
        event.remove(reader, "before_cursor_execute", capture)
    assert seen and all(s.startswith(("SELECT", "WITH", "SHOW")) for s in seen)


def test_missing_table_and_column(connector: PostgresConnector) -> None:
    ghost = AssetRef("postgresql", f"{SCHEMA}.ghost", AssetKind.TABLE, "ghost", SCHEMA)
    with pytest.raises(ConnectorNotFoundError):
        connector.get_schema(ghost)
    with pytest.raises(ConnectorNotFoundError) as exc_info:
        connector.sample(ghost)
    assert exc_info.value.cause_type == "TableNotFoundError"
    with pytest.raises(ConnectorNotFoundError):
        connector.sample(_people(connector), columns=["missing_col"])


def test_wrong_password_is_authentication_error_without_secrets(source: Engine) -> None:
    bad = create_engine(source.url.set(password=WRONG_PW), connect_args={"connect_timeout": 3})
    try:
        connector = build_default_registry().create(
            "postgresql", DatabaseConnectorConfig(), engine=bad
        )
        check = connector.test_connection()
        assert check.state is ConnectionState.AUTHENTICATION_FAILED and not check.ok
        with pytest.raises(ConnectorAuthenticationError) as exc_info:
            connector.list_assets()
    finally:
        bad.dispose()
    err = exc_info.value
    # psycopg 3 gives no SQLSTATE for connection-time failures; the code is derived from
    # the libpq message marker (the message itself is never exposed).
    assert err.cause_code == "libpq:authentication_failed"
    text_out = str(err) + repr(err) + check.message + str(check.details)
    for secret in (WRONG_PW, str(source.url.username), str(source.url.host), "discovery_test"):
        assert secret not in text_out
    assert err.__cause__ is None


def test_unknown_database_is_not_found(source: Engine) -> None:
    missing = create_engine(source.url.set(database="zz_does_not_exist_test"))
    try:
        connector = build_default_registry().create(
            "postgresql", DatabaseConnectorConfig(), engine=missing
        )
        assert connector.test_connection().state is ConnectionState.NOT_FOUND
    finally:
        missing.dispose()


def test_unsupported_capabilities_on_live_connector(connector: PostgresConnector) -> None:
    assert not connector.supports(Capability.STREAM)
    with pytest.raises(Exception) as exc_info:
        connector.security_posture()
    assert exc_info.value.category is ErrorCategory.UNSUPPORTED_OPERATION  # type: ignore[attr-defined]
