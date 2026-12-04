"""Validation and quoting of SQL identifiers (schema, table and column names).

Identifiers cannot be sent as bind parameters, so they are validated against a strict
allow-list pattern *before* being quoted and placed into SQL text. Anything outside the
pattern (quotes, dots, semicolons, whitespace, comment markers, ...) is rejected rather
than escaped.
"""

import re
from typing import Literal

from agent.extractor.errors import InvalidIdentifierError

Dialect = Literal["postgresql", "mysql"]

# Letters, digits, underscore and "$"; must not start with a digit or "$".
# 63 is PostgreSQL's identifier limit (MySQL allows 64), so it is safe for both.
_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_$]{0,62}", re.ASCII)

_QUOTE_CHAR: dict[Dialect, str] = {"postgresql": '"', "mysql": "`"}


def validate_identifier(name: str, *, kind: str = "identifier") -> str:
    """Return ``name`` unchanged if it is a safe identifier, else raise.

    Raises:
        InvalidIdentifierError: if ``name`` is not a string or does not match the
            allow-list pattern.
    """
    if not isinstance(name, str) or _IDENTIFIER_RE.fullmatch(name) is None:
        shown = repr(name)[:80]
        raise InvalidIdentifierError(f"Invalid {kind} name: {shown}")
    return name


def quote_identifier(name: str, dialect: Dialect, *, kind: str = "identifier") -> str:
    """Validate ``name`` and quote it for ``dialect``."""
    q = _QUOTE_CHAR[dialect]
    return f"{q}{validate_identifier(name, kind=kind)}{q}"


def qualified_table(table: str, schema: str | None, dialect: Dialect) -> str:
    """Return the quoted, optionally schema-qualified, table reference."""
    quoted = quote_identifier(table, dialect, kind="table")
    if schema is None:
        return quoted
    return f"{quote_identifier(schema, dialect, kind='schema')}.{quoted}"
