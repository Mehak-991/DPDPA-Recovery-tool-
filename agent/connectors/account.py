"""Can the source account change data? (Day 25)

The scanner only ever reads, and runs in read-only transactions. That is not enough: the
account itself must be unable to write, so that neither a bug nor a stolen password can
change the client's data. A connector refuses to work with any other account.

* **PostgreSQL:** refused for a superuser or a role that may manage roles, write files on the
  server or run programs there, and for any right to insert, update, delete or truncate on any
  table or view of the database, however it was obtained (ownership, ``PUBLIC``, single
  columns, any role the account can switch to).
* **MySQL:** refused unless every privilege, including those of the account's roles, is in
  :data:`MYSQL_READ_PRIVILEGES`. Anything not understood counts as write access.

A right to create *new* objects is not checked on PostgreSQL: before version 15 every account
has it in the schema ``public``, and it does not reach the client's existing data.
"""

import re
from collections.abc import Iterable
from typing import Final

from sqlalchemy import Connection, text

MYSQL_READ_PRIVILEGES: Final = frozenset(
    {
        "USAGE",
        "SELECT",
        "SHOW VIEW",
        "SHOW DATABASES",
        "SHOW_ROUTINE",
        "PROCESS",
        "REFERENCES",  # makes tables visible without reading rows; changes nothing by itself
        "REPLICATION CLIENT",
    }
)

_POSTGRES_CAN_WRITE: Final = text(
    """
    WITH usable AS (
        SELECT oid, rolname, rolsuper, rolcreaterole FROM pg_catalog.pg_roles
        WHERE pg_has_role(current_user, oid, 'MEMBER')
    )
    SELECT EXISTS (
            SELECT 1 FROM usable
            WHERE rolsuper OR rolcreaterole
               OR rolname IN ('pg_write_server_files', 'pg_execute_server_program'))
        OR EXISTS (
            SELECT 1
            FROM usable u, pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
              AND n.nspname <> 'information_schema' AND n.nspname !~ '^pg_'
              AND (has_table_privilege(u.oid, c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE')
                   OR has_any_column_privilege(u.oid, c.oid, 'INSERT, UPDATE')))
    """
)
_NAME: Final = r"`(?:[^`]|``)+`@`(?:[^`]|``)*`"
_ROLE_GRANT: Final = re.compile(rf"GRANT ({_NAME}(?:,\s*{_NAME})*) TO ")
_PRIVILEGE_GRANT: Final = re.compile(r"GRANT (.+?) ON ")
_COLUMN_LIST: Final = re.compile(r"\((?:`(?:[^`]|``)*`|[^`)])*\)")


def postgres_can_write(conn: Connection) -> bool:
    return bool(conn.scalar(_POSTGRES_CAN_WRITE))


def mysql_roles(grants: Iterable[str]) -> list[str]:
    """The quoted role lists of ``SHOW GRANTS`` lines."""
    return [m.group(1) for line in grants if (m := _ROLE_GRANT.match(line))]


def mysql_grants_allow_writes(grants: Iterable[str]) -> bool:
    """Whether any line of ``SHOW GRANTS`` goes beyond reading."""
    for line in grants:
        if _ROLE_GRANT.match(line) or line.startswith("REVOKE "):
            continue  # roles are expanded by the caller; a revoke only takes away
        found = _PRIVILEGE_GRANT.match(_COLUMN_LIST.sub("", line))
        if found is None:
            return True
        privileges = {p.strip().upper() for p in found.group(1).split(",")}
        if not privileges <= MYSQL_READ_PRIVILEGES:
            return True
    return False


def mysql_can_write(conn: Connection) -> bool:
    grants = [str(row[0]) for row in conn.execute(text("SHOW GRANTS"))]
    roles = mysql_roles(grants)
    if roles:  # also roles that are not active: the account could activate them
        # The driver formats the statement, so the "%" of a role's host must be doubled.
        names = ", ".join(roles).replace("%", "%%")
        statement = f"SHOW GRANTS FOR CURRENT_USER() USING {names}"
        grants = [str(row[0]) for row in conn.exec_driver_sql(statement)]
    return not grants or mysql_grants_allow_writes(grants)
