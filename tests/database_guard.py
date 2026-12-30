"""Which database the integration tests may drop and recreate.

The tests force-drop their target, and a developer's server often holds other projects'
databases. So the target must be recognisably a test database, whatever the login may do.
"""

import re

from sqlalchemy import Connection, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import ProgrammingError

# No quotes, spaces or capitals: the name is used in DROP DATABASE.
_TEST_DATABASE_NAME = re.compile(r"[a-z0-9_]{1,40}_test")


class UnsafeTestDatabaseError(RuntimeError):
    """The integration tests were pointed at something that is not a test database."""


def check_test_target(target: URL, app_database: str | None) -> URL:
    """Return ``target`` if the tests may drop it, else raise before anything connects."""
    name = target.database or ""
    if app_database is not None and name.strip().lower() == app_database.strip().lower():
        raise UnsafeTestDatabaseError(
            "Refusing to run integration tests against the application database"
        )
    if target.get_backend_name() != "postgresql":
        raise UnsafeTestDatabaseError("TEST_DATABASE_URL must be a PostgreSQL URL")
    if not _TEST_DATABASE_NAME.fullmatch(name):
        raise UnsafeTestDatabaseError(
            f"Refusing to drop and recreate database {name!r}: a test database name uses "
            "only a-z, 0-9 and _ and ends with '_test'"
        )
    if "dbname" in target.query or "service" in target.query:
        raise UnsafeTestDatabaseError("TEST_DATABASE_URL must not choose a database in its query")
    return target


def drop_test_database(conn: Connection, name: str) -> None:
    """Drop a throwaway database, ending the tests' own leftover connections.

    ``conn`` is in autocommit mode. ``FORCE`` is refused with SQLSTATE 42501 while an
    autovacuum worker is in the database, because only a superuser may end that. A plain
    ``DROP DATABASE`` makes the server stop the worker itself, and is still refused when
    anybody else is connected.
    """
    statement = f'DROP DATABASE IF EXISTS "{name}"'
    try:
        conn.execute(text(f"{statement} WITH (FORCE)"))
    except ProgrammingError as exc:
        if getattr(exc.orig, "sqlstate", None) != "42501":
            raise
        conn.execute(text(statement))
