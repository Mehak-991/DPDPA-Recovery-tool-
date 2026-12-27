"""The integration tests may only ever drop a test database. Nothing here connects."""

import pytest
from sqlalchemy import make_url

from tests.database_guard import UnsafeTestDatabaseError, check_test_target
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
