"""Seed the synthetic corpus into an isolated **test** database (PostgreSQL or MySQL).

Safety rules (enforced, not just documented):

* The target database name must end with ``_test`` (for example ``discovery_test`` or
  ``sampler_test``); anything else raises :class:`UnsafeSeedTargetError` before any
  statement is sent. The application database (``discovery``) can never be seeded.
* Only the corpus tables (``eval_*``) are touched, in a dedicated schema on PostgreSQL
  (``eval_corpus``). Nothing else is dropped, and no database or volume is removed.
* Seeding is idempotent: each corpus table is dropped and recreated from the
  deterministic corpus, so re-running never creates duplicate rows.

This module writes synthetic data to a test source database. It is evaluation tooling,
not part of the read-only scanning path.
"""

import logging

from sqlalchemy import Connection, Engine, text

from agent.evaluation.corpus import Corpus, CorpusTable
from agent.extractor.identifiers import Dialect, qualified_table, quote_identifier

logger = logging.getLogger(__name__)

POSTGRES_EVAL_SCHEMA = "eval_corpus"
REQUIRED_DB_SUFFIX = "_test"


class UnsafeSeedTargetError(RuntimeError):
    """The engine does not point at an isolated test database."""


def check_test_database(engine: Engine) -> Dialect:
    """Return the dialect if ``engine`` targets a ``*_test`` PostgreSQL/MySQL database."""
    name = engine.url.database or ""
    if not name.endswith(REQUIRED_DB_SUFFIX):
        raise UnsafeSeedTargetError(
            f"Refusing to seed database {name!r}: the name must end with {REQUIRED_DB_SUFFIX!r}"
        )
    dialect = engine.dialect.name
    if dialect == "postgresql":
        return "postgresql"
    if dialect in ("mysql", "mariadb"):
        return "mysql"
    raise UnsafeSeedTargetError(f"Unsupported dialect for seeding: {dialect!r}")


def default_schema(engine: Engine) -> str | None:
    """``eval_corpus`` on PostgreSQL; ``None`` (the connected database) on MySQL."""
    return POSTGRES_EVAL_SCHEMA if engine.dialect.name == "postgresql" else None


def _create_table(
    conn: Connection, table: CorpusTable, schema: str | None, dialect: Dialect
) -> None:
    ref = qualified_table(table.name, schema, dialect)
    text_type = "TEXT" if dialect == "postgresql" else "VARCHAR(255)"
    columns = [f"{quote_identifier('id', dialect)} INTEGER PRIMARY KEY"] + [
        f"{quote_identifier(c, dialect)} {text_type}" for c in table.columns[1:]
    ]
    conn.execute(text(f"DROP TABLE IF EXISTS {ref}"))
    conn.execute(text(f"CREATE TABLE {ref} ({', '.join(columns)})"))
    names = ", ".join(quote_identifier(c, dialect) for c in table.columns)
    params = ", ".join(f":p{i}" for i in range(len(table.columns)))
    insert = text(f"INSERT INTO {ref} ({names}) VALUES ({params})")  # noqa: S608
    conn.execute(insert, [{f"p{i}": v for i, v in enumerate(row)} for row in table.rows])


def seed_corpus(engine: Engine, corpus: Corpus, *, schema: str | None = None) -> dict[str, int]:
    """(Re)create every corpus table and return ``{table: row_count}`` read back."""
    dialect = check_test_database(engine)
    if schema is None:
        schema = default_schema(engine)
    with engine.begin() as conn:
        if dialect == "postgresql" and schema is not None:
            conn.execute(text(f"CREATE SCHEMA IF NOT EXISTS {quote_identifier(schema, dialect)}"))
        for table in corpus.tables:
            _create_table(conn, table, schema, dialect)
    counts: dict[str, int] = {}
    with engine.connect() as conn:
        for table in corpus.tables:
            ref = qualified_table(table.name, schema, dialect)
            counts[table.name] = int(conn.execute(text(f"SELECT COUNT(*) FROM {ref}")).scalar_one())  # noqa: S608
    logger.info("Seeded %d corpus table(s) into %s (%s)", len(counts), engine.url.database, dialect)
    return counts
