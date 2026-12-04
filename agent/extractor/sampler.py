"""Bounded, read-only row sampling from client source databases.

Two strategies are implemented:

* :class:`PostgresSampler` uses ``TABLESAMPLE BERNOULLI`` with a percentage derived
  from the planner's row estimate, plus ``LIMIT``.
* :class:`MySQLSampler` uses primary-key range sampling: it reads ``MIN``/``MAX`` of a
  single-column integer primary key, picks random start points across the key space
  and reads short index-ordered runs from each. It never uses ``ORDER BY RAND()``.

Guarantees shared by both samplers:

* **Hard cap.** No sample ever holds more than :data:`HARD_MAX_SAMPLE_ROWS` rows. The cap
  is applied in SQL (``LIMIT``) *and* again client-side with ``fetchmany``.
* **Read-only.** Every sample runs inside a read-only transaction that is always rolled
  back. Only ``SELECT`` statements are issued. Use a read-only database user as well;
  this is defence in depth, not a replacement for least privilege.
* **Safe SQL.** Schema, table and column names are validated against an allow-list and
  quoted (see :mod:`agent.extractor.identifiers`); all values are bind parameters.
* **No raw values leave memory.** Sampled values are returned to the caller only. They
  are never logged, and query errors are re-raised without the driver exception chained
  (driver messages may echo values).
"""

import logging
import math
import random
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar, Final

from sqlalchemy import Connection, Engine, text
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.types import Integer

from agent.extractor.errors import (
    ColumnNotFoundError,
    MissingPrimaryKeyError,
    SampleLimitError,
    SamplingError,
    SamplingQueryError,
    TableNotFoundError,
    UnsupportedDialectError,
    UnsupportedPrimaryKeyError,
)
from agent.extractor.identifiers import (
    Dialect,
    qualified_table,
    quote_identifier,
    validate_identifier,
)

logger = logging.getLogger(__name__)

HARD_MAX_SAMPLE_ROWS: Final = 1000
"""Absolute upper bound on rows held by any sample. Not configurable upwards."""

DEFAULT_STATEMENT_TIMEOUT_MS: Final = 30_000

Row = tuple[Any, ...]


def validate_sample_size(max_rows: int) -> int:
    """Return ``max_rows`` if it is an int in ``1..HARD_MAX_SAMPLE_ROWS``, else raise."""
    if isinstance(max_rows, bool) or not isinstance(max_rows, int):
        raise SampleLimitError(f"max_rows must be an int, got {type(max_rows).__name__}")
    if not 1 <= max_rows <= HARD_MAX_SAMPLE_ROWS:
        raise SampleLimitError(
            f"max_rows must be between 1 and {HARD_MAX_SAMPLE_ROWS}, got {max_rows}"
        )
    return max_rows


@dataclass(frozen=True, slots=True)
class TableInfo:
    """Structure of a source table, as reported by the database catalog."""

    columns: tuple[str, ...]
    primary_key: tuple[str, ...]
    integer_columns: frozenset[str]


@dataclass(frozen=True, slots=True)
class SampleResult:
    """Rows sampled from one table. Holds raw values: keep in memory, never log or persist.

    ``rows`` is excluded from ``repr()`` so that printing or logging a result can never
    reveal sampled values.
    """

    table: str
    schema: str | None
    columns: tuple[str, ...]
    rows: list[Row] = field(repr=False)
    method: str
    row_limit: int
    table_empty: bool

    @property
    def row_count(self) -> int:
        return len(self.rows)


class TableSampler(ABC):
    """Base class: validation, read-only transaction handling and error wrapping."""

    dialect: ClassVar[Dialect]
    accepted_dialect_names: ClassVar[frozenset[str]]

    def __init__(
        self,
        engine: Engine,
        *,
        max_rows: int = HARD_MAX_SAMPLE_ROWS,
        statement_timeout_ms: int = DEFAULT_STATEMENT_TIMEOUT_MS,
    ) -> None:
        if engine.dialect.name not in self.accepted_dialect_names:
            raise UnsupportedDialectError(
                f"{type(self).__name__} cannot sample a {engine.dialect.name!r} database"
            )
        if isinstance(statement_timeout_ms, bool) or not (
            isinstance(statement_timeout_ms, int) and statement_timeout_ms > 0
        ):
            raise ValueError("statement_timeout_ms must be a positive int")
        self._engine = engine
        self._max_rows = validate_sample_size(max_rows)
        self._timeout_ms = statement_timeout_ms

    @property
    def max_rows(self) -> int:
        return self._max_rows

    def sample(
        self,
        table: str,
        *,
        schema: str | None = None,
        columns: Sequence[str] | None = None,
    ) -> SampleResult:
        """Sample up to ``max_rows`` rows from ``schema.table``.

        Args:
            table: Table name (validated identifier).
            schema: Optional schema (PostgreSQL) or database (MySQL) name.
            columns: Columns to read. Defaults to every column of the table.

        Raises:
            InvalidIdentifierError: a name is not a safe identifier.
            TableNotFoundError / ColumnNotFoundError: the table or a column is missing.
            MissingPrimaryKeyError / UnsupportedPrimaryKeyError: MySQL range sampling
                is not possible for this table.
            SamplingQueryError: the database failed a query (no values in the message).
        """
        validate_identifier(table, kind="table")
        if schema is not None:
            validate_identifier(schema, kind="schema")
        if columns is not None:
            for name in columns:
                validate_identifier(name, kind="column")

        table_ref = f"{schema}.{table}" if schema else table
        with self._engine.connect() as conn:
            try:
                self._begin_read_only(conn)
                info = _describe_table(conn, table, schema)
                selected = _resolve_columns(info, columns, table_ref)
                rows, method, empty = self._sample_rows(conn, table, schema, info, selected)
            except SamplingError:
                raise
            except SQLAlchemyError as exc:
                cause = type(getattr(exc, "orig", None) or exc).__name__
                raise SamplingQueryError(
                    f"Sampling query on {table_ref} failed ({cause})", cause_type=cause
                ) from None
            finally:
                _safe_rollback(conn)

        # Defensive: the cap must hold even if a strategy misbehaves.
        if len(rows) > self._max_rows:  # pragma: no cover - guarded by fetchmany
            rows = rows[: self._max_rows]
        # Metadata only: never log row contents.
        logger.info(
            "Sampled %d row(s) from %s via %s (limit %d)",
            len(rows),
            table_ref,
            method,
            self._max_rows,
        )
        return SampleResult(
            table=table,
            schema=schema,
            columns=selected,
            rows=rows,
            method=method,
            row_limit=self._max_rows,
            table_empty=empty,
        )

    def _quote(self, name: str, kind: str = "column") -> str:
        return quote_identifier(name, self.dialect, kind=kind)

    @staticmethod
    def _fetch(conn: Connection, sql: str, params: dict[str, Any], limit: int) -> list[Row]:
        """Execute ``sql`` and materialise at most ``limit`` rows."""
        result = conn.execute(text(sql), params)
        try:
            return [tuple(r) for r in result.fetchmany(limit)]
        finally:
            result.close()

    @abstractmethod
    def _begin_read_only(self, conn: Connection) -> None:
        """Start a read-only transaction with a statement timeout."""

    @abstractmethod
    def _sample_rows(
        self,
        conn: Connection,
        table: str,
        schema: str | None,
        info: TableInfo,
        selected: tuple[str, ...],
    ) -> tuple[list[Row], str, bool]:
        """Return ``(rows, method, table_empty)``."""


class PostgresSampler(TableSampler):
    """PostgreSQL sampling with ``TABLESAMPLE BERNOULLI`` and a hard ``LIMIT``.

    The Bernoulli percentage is ``limit * OVERSAMPLE / reltuples``, capped at 100%, so the
    expected sample is slightly larger than the limit and ``LIMIT`` stops the scan early.
    If statistics are missing (``reltuples`` <= 0) 100% is used, which is still bounded
    by ``LIMIT``. If a sub-100% sample returns no rows (stale statistics on a small
    table), one bounded retry at 100% is made.
    """

    dialect = "postgresql"
    accepted_dialect_names = frozenset({"postgresql"})

    OVERSAMPLE: ClassVar[float] = 1.25
    MIN_PERCENT: ClassVar[float] = 0.000_001

    def __init__(
        self,
        engine: Engine,
        *,
        max_rows: int = HARD_MAX_SAMPLE_ROWS,
        statement_timeout_ms: int = DEFAULT_STATEMENT_TIMEOUT_MS,
        seed: int | None = None,
    ) -> None:
        super().__init__(engine, max_rows=max_rows, statement_timeout_ms=statement_timeout_ms)
        self._seed = seed

    def _begin_read_only(self, conn: Connection) -> None:
        # Connection characteristic: psycopg opens the transaction as READ ONLY, and
        # SQLAlchemy resets it when the connection returns to the pool.
        conn.execution_options(postgresql_readonly=True)
        conn.execute(
            text("SELECT set_config('statement_timeout', :timeout, true)"),
            {"timeout": str(self._timeout_ms)},
        )

    def bernoulli_percent(self, estimated_rows: float | None) -> float:
        """Sampling percentage for a table with ``estimated_rows`` rows."""
        if estimated_rows is None or estimated_rows <= 0:
            return 100.0
        pct = self._max_rows * self.OVERSAMPLE / estimated_rows * 100.0
        return min(100.0, max(self.MIN_PERCENT, pct))

    def _sample_rows(
        self,
        conn: Connection,
        table: str,
        schema: str | None,
        info: TableInfo,
        selected: tuple[str, ...],
    ) -> tuple[list[Row], str, bool]:
        table_sql = qualified_table(table, schema, self.dialect)
        estimate = conn.execute(
            text("SELECT c.reltuples FROM pg_catalog.pg_class c WHERE c.oid = to_regclass(:rel)"),
            {"rel": table_sql},
        ).scalar()
        pct = self.bernoulli_percent(None if estimate is None else float(estimate))

        rows = self._bernoulli(conn, table_sql, selected, pct)
        method = "postgresql_tablesample_bernoulli"
        if not rows and pct < 100.0:
            rows = self._bernoulli(conn, table_sql, selected, 100.0)
            method = "postgresql_tablesample_bernoulli_full"
        # A 100% Bernoulli sample that returns nothing means the table is empty.
        return rows, method, not rows

    def _bernoulli(
        self, conn: Connection, table_sql: str, selected: tuple[str, ...], pct: float
    ) -> list[Row]:
        cols = ", ".join(self._quote(c) for c in selected)
        params: dict[str, Any] = {"pct": pct, "limit": self._max_rows}
        repeatable = ""
        if self._seed is not None:
            repeatable = " REPEATABLE (CAST(:seed AS double precision))"
            params["seed"] = self._seed
        # Identifiers are allow-list validated and quoted; values are bind parameters.
        sql = (
            f"SELECT {cols} FROM {table_sql} "  # noqa: S608
            f"TABLESAMPLE BERNOULLI (CAST(:pct AS real)){repeatable} LIMIT :limit"
        )
        return self._fetch(conn, sql, params, self._max_rows)


class MySQLSampler(TableSampler):
    """MySQL / MariaDB sampling by primary-key ranges.

    Needs a single-column integer primary key. The key space ``[MIN, MAX]`` is split into
    ``chunks`` equal buckets; in each bucket a random start key is chosen and up to
    ``ceil(limit / chunks)`` rows are read with ``WHERE pk >= :start ORDER BY pk LIMIT n``
    (an index range scan). Duplicate rows from overlapping runs are dropped. When the key
    span is no larger than the limit, the whole (small) table is read with ``LIMIT``.
    """

    dialect = "mysql"
    accepted_dialect_names = frozenset({"mysql", "mariadb"})

    def __init__(
        self,
        engine: Engine,
        *,
        max_rows: int = HARD_MAX_SAMPLE_ROWS,
        statement_timeout_ms: int = DEFAULT_STATEMENT_TIMEOUT_MS,
        chunks: int = 10,
        rng: random.Random | None = None,
    ) -> None:
        super().__init__(engine, max_rows=max_rows, statement_timeout_ms=statement_timeout_ms)
        if isinstance(chunks, bool) or not (isinstance(chunks, int) and chunks > 0):
            raise ValueError("chunks must be a positive int")
        self._chunks = min(chunks, self._max_rows)
        self._rng = rng or random.SystemRandom()

    def _begin_read_only(self, conn: Connection) -> None:
        # Must be the first statement of the transaction.
        conn.execute(text("START TRANSACTION READ ONLY"))

    def _select_prefix(self) -> str:
        # Per-statement timeout hint (MySQL 5.7.8+; ignored as a comment elsewhere).
        return f"SELECT /*+ MAX_EXECUTION_TIME({int(self._timeout_ms)}) */"

    def _sample_rows(
        self,
        conn: Connection,
        table: str,
        schema: str | None,
        info: TableInfo,
        selected: tuple[str, ...],
    ) -> tuple[list[Row], str, bool]:
        table_ref = f"{schema}.{table}" if schema else table
        if not info.primary_key:
            raise MissingPrimaryKeyError(
                f"Table {table_ref} has no primary key; primary-key range sampling is not possible"
            )
        if len(info.primary_key) != 1 or info.primary_key[0] not in info.integer_columns:
            raise UnsupportedPrimaryKeyError(
                f"Table {table_ref} needs a single-column integer primary key for range "
                f"sampling (found: {', '.join(info.primary_key)})"
            )

        pk = info.primary_key[0]
        pk_sql = self._quote(pk)
        table_sql = qualified_table(table, schema, self.dialect)
        prefix = self._select_prefix()

        bounds = conn.execute(text(f"{prefix} MIN({pk_sql}), MAX({pk_sql}) FROM {table_sql}")).one()
        low, high = bounds[0], bounds[1]
        if low is None or high is None:
            return [], "mysql_pk_range", True
        low, high = int(low), int(high)

        # Always read the PK so duplicate rows from overlapping runs can be dropped.
        read_cols = selected if pk in selected else (*selected, pk)
        pk_index = read_cols.index(pk)
        cols_sql = ", ".join(self._quote(c) for c in read_cols)
        base_sql = f"{prefix} {cols_sql} FROM {table_sql}"

        span = high - low + 1
        if span <= self._max_rows:
            sql = f"{base_sql} WHERE {pk_sql} BETWEEN :low AND :high ORDER BY {pk_sql} LIMIT :n"
            raw = self._fetch(
                conn, sql, {"low": low, "high": high, "n": self._max_rows}, self._max_rows
            )
            method = "mysql_pk_range_full"
        else:
            raw = self._sample_ranges(conn, base_sql, pk_sql, pk_index, low, span)
            method = "mysql_pk_range"

        if read_cols != selected:
            raw = [row[:pk_index] + row[pk_index + 1 :] for row in raw]
        return raw, method, not raw

    def _sample_ranges(
        self,
        conn: Connection,
        base_sql: str,
        pk_sql: str,
        pk_index: int,
        low: int,
        span: int,
    ) -> list[Row]:
        sql = f"{base_sql} WHERE {pk_sql} >= :start ORDER BY {pk_sql} LIMIT :n"
        per_chunk = math.ceil(self._max_rows / self._chunks)
        seen: set[Any] = set()
        rows: list[Row] = []
        for i in range(self._chunks):
            remaining = self._max_rows - len(rows)
            if remaining <= 0:
                break
            bucket_low = low + (span * i) // self._chunks
            bucket_high = low + (span * (i + 1)) // self._chunks - 1
            n = min(per_chunk, remaining)
            # Start early enough that a run over dense keys fits inside the bucket, so
            # the last bucket does not run off the end of the key space.
            start = self._rng.randint(bucket_low, max(bucket_low, bucket_high - n + 1))
            for row in self._fetch(conn, sql, {"start": start, "n": n}, n):
                key = row[pk_index]
                if key not in seen:
                    seen.add(key)
                    rows.append(row)
        return rows[: self._max_rows]


def create_sampler(engine: Engine, **kwargs: Any) -> TableSampler:
    """Return the sampler matching ``engine``'s dialect.

    Raises:
        UnsupportedDialectError: for databases other than PostgreSQL, MySQL and MariaDB.
    """
    name = engine.dialect.name
    if name in PostgresSampler.accepted_dialect_names:
        return PostgresSampler(engine, **kwargs)
    if name in MySQLSampler.accepted_dialect_names:
        return MySQLSampler(engine, **kwargs)
    raise UnsupportedDialectError(f"No sampler available for {name!r} databases")


def _describe_table(conn: Connection, table: str, schema: str | None) -> TableInfo:
    """Read column names, primary key and integer columns from the catalog."""
    insp = sa_inspect(conn)
    table_ref = f"{schema}.{table}" if schema else table
    if not insp.has_table(table, schema=schema):
        raise TableNotFoundError(f"Table {table_ref} does not exist or is not accessible")
    cols = insp.get_columns(table, schema=schema)
    pk = insp.get_pk_constraint(table, schema=schema).get("constrained_columns") or []
    return TableInfo(
        columns=tuple(c["name"] for c in cols),
        primary_key=tuple(pk),
        integer_columns=frozenset(c["name"] for c in cols if isinstance(c["type"], Integer)),
    )


def _resolve_columns(
    info: TableInfo, requested: Sequence[str] | None, table_ref: str
) -> tuple[str, ...]:
    if requested is None:
        if not info.columns:
            raise ColumnNotFoundError(f"Table {table_ref} has no columns")
        return info.columns
    wanted = tuple(dict.fromkeys(requested))  # de-duplicate, keep order
    if not wanted:
        raise ColumnNotFoundError("At least one column must be requested")
    missing = [c for c in wanted if c not in info.columns]
    if missing:
        raise ColumnNotFoundError(f"Column(s) not found in {table_ref}: {', '.join(missing)}")
    return wanted


def _safe_rollback(conn: Connection) -> None:
    """Roll back the sampling transaction; never let cleanup mask the real error."""
    try:
        conn.rollback()
    except SQLAlchemyError:  # pragma: no cover - connection already broken
        logger.warning("Rollback after sampling failed; connection will be discarded")
