"""The integration tests may only ever drop a test database. Nothing here connects."""

from typing import Any, cast

import pytest
from sqlalchemy import Connection, make_url
from sqlalchemy.exc import ProgrammingError

from tests.database_guard import (
    UnsafeTestDatabaseError,
    check_test_target,
    drop_test_database,
)
from tests.integration.conftest import TEST_DB_NAME

MARKER = "hunter2-synthetic"
BASE = f"postgresql+psycopg://u:{MARKER}@127.0.0.1:1/"


@pytest.mark.parametrize("name", [TEST_DB_NAME, "other_project_test"])
def test_test_databases_are_accepted(name: str) -> None:
    url = make_url(BASE + name)
    assert check_test_target(url, "discovery") is url


@pytest.mark.parametrize(
    "name",
    [
        "discovery",
        "discovery ",
        "Discovery",
        "MeetFlow",
        "postgres",
        "template1",
        "",
        "_test",
        "discovery_testing",
        "discovery_test ",
        "Discovery_test",
        'x"; DROP DATABASE y; --_test',
    ],
)
def test_anything_else_is_refused_without_showing_the_password(name: str) -> None:
    url = make_url(BASE).set(database=name)
    with pytest.raises(UnsafeTestDatabaseError) as caught:
        check_test_target(url, "discovery")
    assert MARKER not in str(caught.value)


def test_the_application_database_is_refused_even_with_a_test_name() -> None:
    with pytest.raises(UnsafeTestDatabaseError, match="application database"):
        check_test_target(make_url(BASE + "pilot_test"), "pilot_test")


@pytest.mark.parametrize(
    "url",
    [
        "mysql+pymysql://u:p@127.0.0.1:1/sampler_test",
        BASE + "discovery_test?dbname=MeetFlow",
        BASE + "discovery_test?service=production",
    ],
)
def test_a_url_that_leads_elsewhere_is_refused(url: str) -> None:
    with pytest.raises(UnsafeTestDatabaseError, match="TEST_DATABASE_URL"):
        check_test_target(make_url(url), "discovery")


class RefusingConnection:
    """Records statements and answers the first ones with the given SQLSTATEs."""

    def __init__(self, *sqlstates: str) -> None:
        self.sqlstates = list(sqlstates)
        self.statements: list[str] = []

    def execute(self, statement: Any) -> None:
        self.statements.append(str(statement))
        if self.sqlstates:
            cause = Exception("refused")
            cause.sqlstate = self.sqlstates.pop(0)  # type: ignore[attr-defined]
            raise ProgrammingError(str(statement), None, cause)


FORCED = 'DROP DATABASE IF EXISTS "x_test" WITH (FORCE)'
PLAIN = 'DROP DATABASE IF EXISTS "x_test"'


@pytest.mark.parametrize(
    ("sqlstates", "statements"), [((), [FORCED]), (("42501",), [FORCED, PLAIN])]
)
def test_drop_falls_back_only_when_force_is_not_permitted(
    sqlstates: tuple[str, ...], statements: list[str]
) -> None:
    conn = RefusingConnection(*sqlstates)
    drop_test_database(cast(Connection, conn), "x_test")
    assert conn.statements == statements


@pytest.mark.parametrize(
    ("sqlstates", "attempts"), [(("42601",), 1), (("42501", "42501"), 2), (("42501", "55006"), 2)]
)
def test_other_drop_errors_are_raised(sqlstates: tuple[str, ...], attempts: int) -> None:
    conn = RefusingConnection(*sqlstates)
    with pytest.raises(ProgrammingError):
        drop_test_database(cast(Connection, conn), "x_test")
    assert len(conn.statements) == attempts
