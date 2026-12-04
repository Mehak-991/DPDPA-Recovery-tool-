"""Sampler unit tests against a fake engine (no database). Data is SYNTHETIC.

The fake connection records every SQL statement and answers it via a handler, so these
tests pin down the SQL each sampler emits, the 1,000-row hard cap, read-only handling,
error wrapping and logging hygiene.
"""

import logging
import random
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, cast

import pytest
from sqlalchemy import Engine
from sqlalchemy.exc import OperationalError

from agent.extractor import (
    HARD_MAX_SAMPLE_ROWS,
    ColumnNotFoundError,
    InvalidIdentifierError,
    MissingPrimaryKeyError,
    MySQLSampler,
    PostgresSampler,
    SampleLimitError,
    SamplingQueryError,
    TableNotFoundError,
    UnsupportedDialectError,
    UnsupportedPrimaryKeyError,
    create_sampler,
)
from agent.extractor import sampler as sampler_mod
from agent.extractor.identifiers import qualified_table, quote_identifier
from agent.extractor.sampler import TableInfo, validate_sample_size

Handler = Callable[[str, dict[str, Any]], "FakeResult"]


# --------------------------------------------------------------------------- fakes


class FakeResult:
    def __init__(self, rows: Sequence[tuple[Any, ...]] = (), scalar: Any = None) -> None:
        self._rows = list(rows)
        self._scalar = scalar
        self.fetchmany_sizes: list[int] = []

    def fetchmany(self, size: int) -> list[tuple[Any, ...]]:
        self.fetchmany_sizes.append(size)
        return self._rows[:size]

    def scalar(self) -> Any:
        return self._scalar

    def one(self) -> tuple[Any, ...]:
        return self._rows[0]

    def close(self) -> None:
        pass


@dataclass
class FakeConnection:
    handler: Handler
    statements: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    options: dict[str, Any] = field(default_factory=dict)
    rolled_back: int = 0

    def execution_options(self, **kw: Any) -> "FakeConnection":
        assert not self.statements, "execution options must be set before any statement"
        self.options.update(kw)
        return self

    def execute(self, clause: Any, params: dict[str, Any] | None = None) -> FakeResult:
        sql = str(clause)
        self.statements.append((sql, dict(params or {})))
        return self.handler(sql, dict(params or {}))

    def rollback(self) -> None:
        self.rolled_back += 1

    def __enter__(self) -> "FakeConnection":
        return self

    def __exit__(self, *exc: object) -> None:
        pass


class FakeEngine:
    def __init__(self, dialect: str, handler: Handler) -> None:
        self.dialect = type("D", (), {"name": dialect})()
        self.handler = handler
        self.connections: list[FakeConnection] = []

    def connect(self) -> FakeConnection:
        conn = FakeConnection(self.handler)
        self.connections.append(conn)
        return conn

    @property
    def conn(self) -> FakeConnection:
        return self.connections[-1]


def engine_of(fake: FakeEngine) -> Engine:
    return cast(Engine, fake)


def use_table(
    monkeypatch: pytest.MonkeyPatch,
    columns: Sequence[str] = ("id", "email", "phone"),
    primary_key: Sequence[str] = ("id",),
    integer_columns: Sequence[str] = ("id",),
    exists: bool = True,
) -> None:
    def describe(conn: Any, table: str, schema: str | None) -> TableInfo:
        if not exists:
            raise TableNotFoundError(f"Table {table} does not exist or is not accessible")
        return TableInfo(tuple(columns), tuple(primary_key), frozenset(integer_columns))

    monkeypatch.setattr(sampler_mod, "_describe_table", describe)


def seeded_rng(seed: int) -> random.Random:
    """Deterministic RNG so sampling tests are reproducible (not used for security)."""
    return random.Random(seed)  # noqa: S311


def synthetic_row(i: int) -> tuple[Any, ...]:
    return (i, f"user{i}@example.com", f"98{i:08d}")


# --------------------------------------------------------------------------- limits


@pytest.mark.parametrize("value", [1, 500, HARD_MAX_SAMPLE_ROWS])
def test_sample_size_accepts_range(value: int) -> None:
    assert validate_sample_size(value) == value


@pytest.mark.parametrize("value", [0, -1, HARD_MAX_SAMPLE_ROWS + 1, 10**6, True, 10.0, "10"])
def test_sample_size_rejects_out_of_range(value: Any) -> None:
    with pytest.raises(SampleLimitError):
        validate_sample_size(value)


@pytest.mark.parametrize("cls", [PostgresSampler, MySQLSampler])
def test_sampler_refuses_limit_above_hard_max(cls: type[PostgresSampler | MySQLSampler]) -> None:
    dialect = "postgresql" if cls is PostgresSampler else "mysql"
    fake = FakeEngine(dialect, lambda s, p: FakeResult())
    with pytest.raises(SampleLimitError):
        cls(engine_of(fake), max_rows=HARD_MAX_SAMPLE_ROWS + 1)


def test_hard_max_is_1000() -> None:
    assert HARD_MAX_SAMPLE_ROWS == 1000


# --------------------------------------------------------------------------- identifiers


BAD_IDENTIFIERS = [
    "users; DROP TABLE users",
    'a"b',
    "a`b",
    "schema.table",
    "",
    "1abc",
    "has space",
    "--comment",
    "x/*y*/",
    "naïve",
    "a" * 64,
]


@pytest.mark.parametrize("bad", BAD_IDENTIFIERS)
@pytest.mark.parametrize("dialect", ["postgresql", "mysql"])
def test_invalid_identifiers_rejected_before_connecting(
    bad: str, dialect: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_table(monkeypatch)
    fake = FakeEngine(dialect, lambda s, p: FakeResult())
    sampler = create_sampler(engine_of(fake))
    with pytest.raises(InvalidIdentifierError):
        sampler.sample(bad)
    with pytest.raises(InvalidIdentifierError):
        sampler.sample("customers", schema=bad)
    with pytest.raises(InvalidIdentifierError):
        sampler.sample("customers", columns=["email", bad])
    assert fake.connections == []


def test_identifier_quoting() -> None:
    assert quote_identifier("Customers_2", "postgresql") == '"Customers_2"'
    assert quote_identifier("customers", "mysql") == "`customers`"
    assert qualified_table("t", "s", "postgresql") == '"s"."t"'
    assert qualified_table("t", None, "mysql") == "`t`"
    assert quote_identifier("a" * 63, "postgresql") == f'"{"a" * 63}"'


# --------------------------------------------------------------------------- PostgreSQL


def pg_handler(table_rows: int, estimate: float | None = None) -> Handler:
    rows = [synthetic_row(i) for i in range(table_rows)]

    def handle(sql: str, params: dict[str, Any]) -> FakeResult:
        if "set_config" in sql:
            return FakeResult(scalar="30000")
        if "reltuples" in sql:
            return FakeResult(scalar=table_rows if estimate is None else estimate)
        if "TABLESAMPLE" in sql:
            # Simulate a database that ignores LIMIT to prove the client-side cap.
            return FakeResult(rows)
        raise AssertionError(f"unexpected SQL: {sql}")

    return handle


def test_postgres_uses_tablesample_bernoulli_with_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    use_table(monkeypatch)
    fake = FakeEngine("postgresql", pg_handler(100_000))
    result = PostgresSampler(engine_of(fake)).sample("customers", schema="crm")

    sample_sql, params = fake.conn.statements[-1]
    assert sample_sql == (
        'SELECT "id", "email", "phone" FROM "crm"."customers" '
        "TABLESAMPLE BERNOULLI (CAST(:pct AS real)) LIMIT :limit"
    )
    assert params["limit"] == HARD_MAX_SAMPLE_ROWS
    assert params["pct"] == pytest.approx(1000 * 1.25 / 100_000 * 100)
    assert result.row_count == HARD_MAX_SAMPLE_ROWS
    assert result.columns == ("id", "email", "phone")
    assert result.method == "postgresql_tablesample_bernoulli"
    assert not result.table_empty
    assert "ORDER BY" not in sample_sql.upper()


def test_postgres_hard_limit_enforced_client_side(monkeypatch: pytest.MonkeyPatch) -> None:
    use_table(monkeypatch)
    fake = FakeEngine("postgresql", pg_handler(5_000))
    result = PostgresSampler(engine_of(fake)).sample("customers")
    assert result.row_count == 1000
    assert result.row_limit == 1000


def test_postgres_smaller_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    use_table(monkeypatch)
    fake = FakeEngine("postgresql", pg_handler(5_000))
    result = PostgresSampler(engine_of(fake), max_rows=25).sample("customers")
    assert result.row_count == 25
    assert fake.conn.statements[-1][1]["limit"] == 25


def test_postgres_read_only_transaction_and_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    use_table(monkeypatch)
    fake = FakeEngine("postgresql", pg_handler(10))
    PostgresSampler(engine_of(fake), statement_timeout_ms=5000).sample("customers")

    conn = fake.conn
    assert conn.options == {"postgresql_readonly": True}
    first_sql, first_params = conn.statements[0]
    assert "set_config('statement_timeout', :timeout, true)" in first_sql
    assert first_params == {"timeout": "5000"}
    assert conn.rolled_back == 1
    for sql, _ in conn.statements:
        assert sql.lstrip().upper().startswith("SELECT")


@pytest.mark.parametrize(
    ("estimate", "expected"),
    [(None, 100.0), (-1, 100.0), (0, 100.0), (500, 100.0), (1250, 100.0), (1e6, 0.125)],
)
def test_bernoulli_percent(estimate: float | None, expected: float) -> None:
    sampler = PostgresSampler(engine_of(FakeEngine("postgresql", pg_handler(0))))
    assert sampler.bernoulli_percent(estimate) == pytest.approx(expected)


def test_bernoulli_percent_has_floor() -> None:
    sampler = PostgresSampler(engine_of(FakeEngine("postgresql", pg_handler(0))))
    assert sampler.bernoulli_percent(1e15) == PostgresSampler.MIN_PERCENT


def test_postgres_empty_table(monkeypatch: pytest.MonkeyPatch) -> None:
    use_table(monkeypatch)
    fake = FakeEngine("postgresql", pg_handler(0, estimate=0))
    result = PostgresSampler(engine_of(fake)).sample("customers")
    assert result.rows == []
    assert result.table_empty
    # 100% sample on an empty table: no retry needed.
    assert sum("TABLESAMPLE" in s for s, _ in fake.conn.statements) == 1


def test_postgres_stale_statistics_retry_at_full_percentage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    use_table(monkeypatch)
    calls: list[float] = []

    def handle(sql: str, params: dict[str, Any]) -> FakeResult:
        if "reltuples" in sql:
            return FakeResult(scalar=10_000_000)  # stale: table really has 3 rows
        if "TABLESAMPLE" in sql:
            calls.append(params["pct"])
            return FakeResult([] if len(calls) == 1 else [synthetic_row(i) for i in range(3)])
        return FakeResult()

    fake = FakeEngine("postgresql", handle)
    result = PostgresSampler(engine_of(fake)).sample("customers")
    assert calls[0] < 100.0
    assert calls[1] == 100.0
    assert result.row_count == 3
    assert result.method == "postgresql_tablesample_bernoulli_full"
    assert not result.table_empty


def test_postgres_repeatable_seed(monkeypatch: pytest.MonkeyPatch) -> None:
    use_table(monkeypatch)
    fake = FakeEngine("postgresql", pg_handler(10))
    PostgresSampler(engine_of(fake), seed=42).sample("customers")
    sql, params = fake.conn.statements[-1]
    assert "REPEATABLE (CAST(:seed AS double precision))" in sql
    assert params["seed"] == 42


def test_column_selection_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    use_table(monkeypatch)
    fake = FakeEngine("postgresql", pg_handler(10))
    sampler = PostgresSampler(engine_of(fake))

    result = sampler.sample("customers", columns=["email", "email", "phone"])
    assert result.columns == ("email", "phone")
    assert fake.conn.statements[-1][0].startswith('SELECT "email", "phone" FROM')

    with pytest.raises(ColumnNotFoundError, match="missing_col"):
        sampler.sample("customers", columns=["email", "missing_col"])
    with pytest.raises(ColumnNotFoundError):
        sampler.sample("customers", columns=[])


def test_table_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    use_table(monkeypatch, exists=False)
    fake = FakeEngine("postgresql", pg_handler(10))
    with pytest.raises(TableNotFoundError):
        PostgresSampler(engine_of(fake)).sample("nope")
    assert fake.conn.rolled_back == 1


def test_query_errors_are_wrapped_without_values(monkeypatch: pytest.MonkeyPatch) -> None:
    use_table(monkeypatch)
    synthetic_value = "9876543210"

    def handle(sql: str, params: dict[str, Any]) -> FakeResult:
        if "TABLESAMPLE" in sql:
            raise OperationalError(
                sql, {"v": synthetic_value}, RuntimeError(f"bad value {synthetic_value}")
            )
        return FakeResult(scalar=10)

    fake = FakeEngine("postgresql", handle)
    with pytest.raises(SamplingQueryError) as exc_info:
        PostgresSampler(engine_of(fake)).sample("customers")

    err = exc_info.value
    assert synthetic_value not in str(err)
    assert err.cause_type == "RuntimeError"
    assert err.__cause__ is None
    assert err.__suppress_context__
    assert fake.conn.rolled_back == 1


# --------------------------------------------------------------------------- MySQL


def mysql_handler(keys: Sequence[int]) -> Handler:
    """Fake MySQL table whose primary keys are ``keys`` (sorted).

    Rows are projected onto the backtick-quoted columns of the SELECT list.
    """
    keys = sorted(keys)
    all_columns = ("id", "email", "phone")

    def project(sql: str, run: list[int]) -> FakeResult:
        select_list = sql.split("*/", 1)[1].split(" FROM ", 1)[0]
        idx = [all_columns.index(c) for c in re.findall(r"`(\w+)`", select_list)]
        return FakeResult([tuple(synthetic_row(k)[i] for i in idx) for k in run])

    def handle(sql: str, params: dict[str, Any]) -> FakeResult:
        if sql.startswith("START TRANSACTION"):
            return FakeResult()
        if "MIN(" in sql:
            return FakeResult([(keys[0], keys[-1]) if keys else (None, None)])
        if ">= :start" in sql:
            return project(sql, [k for k in keys if k >= params["start"]][: params["n"]])
        if "BETWEEN" in sql:
            return project(sql, [k for k in keys if params["low"] <= k <= params["high"]])
        raise AssertionError(f"unexpected SQL: {sql}")

    return handle


def test_mysql_pk_range_sampling(monkeypatch: pytest.MonkeyPatch) -> None:
    use_table(monkeypatch)
    fake = FakeEngine("mysql", mysql_handler(range(1, 1_000_001)))
    result = MySQLSampler(engine_of(fake), rng=seeded_rng(7)).sample("customers")

    assert result.row_count == HARD_MAX_SAMPLE_ROWS
    assert result.method == "mysql_pk_range"
    ids = [r[0] for r in result.rows]
    assert len(set(ids)) == len(ids)
    # Spread across the key space, not one contiguous block.
    assert min(ids) < 100_000
    assert max(ids) > 900_000

    statements = [s for s, _ in fake.conn.statements]
    assert statements[0] == "START TRANSACTION READ ONLY"
    range_sql = [s for s in statements if ">= :start" in s]
    assert len(range_sql) == 10
    assert range_sql[0] == (
        "SELECT /*+ MAX_EXECUTION_TIME(30000) */ `id`, `email`, `phone` FROM `customers` "
        "WHERE `id` >= :start ORDER BY `id` LIMIT :n"
    )
    for sql in statements:
        assert "RAND(" not in sql.upper()
    assert fake.conn.rolled_back == 1


def test_mysql_hard_limit_respected_per_chunk(monkeypatch: pytest.MonkeyPatch) -> None:
    use_table(monkeypatch)

    def greedy(sql: str, params: dict[str, Any]) -> FakeResult:
        # A misbehaving server returning far more rows than LIMIT asks for.
        if "MIN(" in sql:
            return FakeResult([(1, 10_000_000)])
        if ">= :start" in sql:
            return FakeResult([synthetic_row(params["start"] + i) for i in range(5_000)])
        return FakeResult()

    fake = FakeEngine("mysql", greedy)
    result = MySQLSampler(engine_of(fake), rng=seeded_rng(1)).sample("customers")
    assert result.row_count == HARD_MAX_SAMPLE_ROWS


@pytest.mark.parametrize("seed", range(50))
def test_mysql_dense_keys_always_fill_the_limit(monkeypatch: pytest.MonkeyPatch, seed: int) -> None:
    # Regression: a run starting near MAX(pk) must not leave the sample short.
    use_table(monkeypatch)
    fake = FakeEngine("mysql", mysql_handler(range(1, 5_001)))
    result = MySQLSampler(engine_of(fake), rng=seeded_rng(seed)).sample("customers")
    assert result.row_count == HARD_MAX_SAMPLE_ROWS


def test_mysql_limit_and_chunks(monkeypatch: pytest.MonkeyPatch) -> None:
    use_table(monkeypatch)
    fake = FakeEngine("mysql", mysql_handler(range(1, 100_001)))
    result = MySQLSampler(engine_of(fake), max_rows=30, chunks=3, rng=seeded_rng(3)).sample(
        "customers"
    )
    assert result.row_count == 30
    assert [p["n"] for s, p in fake.conn.statements if ">= :start" in s] == [10, 10, 10]


def test_mysql_small_table_read_whole_with_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    use_table(monkeypatch)
    fake = FakeEngine("mysql", mysql_handler(range(1, 51)))
    result = MySQLSampler(engine_of(fake)).sample("customers")
    assert result.row_count == 50
    assert result.method == "mysql_pk_range_full"
    sql, params = fake.conn.statements[-1]
    assert "BETWEEN :low AND :high ORDER BY `id` LIMIT :n" in sql
    assert params == {"low": 1, "high": 50, "n": 1000}


def test_mysql_sparse_keys_deduplicated(monkeypatch: pytest.MonkeyPatch) -> None:
    use_table(monkeypatch)
    # Keys clustered at the top of a huge range: chunks overlap heavily.
    keys = [1, *range(9_999_900, 10_000_000)]
    fake = FakeEngine("mysql", mysql_handler(keys))
    result = MySQLSampler(engine_of(fake), rng=seeded_rng(5)).sample("customers")
    ids = [r[0] for r in result.rows]
    assert len(ids) == len(set(ids))
    assert result.row_count <= len(keys)


def test_mysql_empty_table(monkeypatch: pytest.MonkeyPatch) -> None:
    use_table(monkeypatch)
    fake = FakeEngine("mysql", mysql_handler([]))
    result = MySQLSampler(engine_of(fake)).sample("customers")
    assert result.rows == []
    assert result.table_empty
    assert not any(">= :start" in s or "BETWEEN" in s for s, _ in fake.conn.statements)


def test_mysql_pk_column_dropped_when_not_requested(monkeypatch: pytest.MonkeyPatch) -> None:
    use_table(monkeypatch)
    fake = FakeEngine("mysql", mysql_handler(range(1, 11)))
    result = MySQLSampler(engine_of(fake)).sample("customers", columns=["email"])
    assert result.columns == ("email",)
    assert result.rows[0] == ("user1@example.com",)
    assert "`email`, `id` FROM" in fake.conn.statements[-1][0]


def test_mysql_missing_primary_key(monkeypatch: pytest.MonkeyPatch) -> None:
    use_table(monkeypatch, primary_key=())
    fake = FakeEngine("mysql", mysql_handler(range(10)))
    with pytest.raises(MissingPrimaryKeyError, match="no primary key"):
        MySQLSampler(engine_of(fake)).sample("audit_events")
    assert fake.conn.rolled_back == 1


@pytest.mark.parametrize(
    ("primary_key", "integer_columns"),
    [(("id", "email"), ("id",)), (("email",), ("id",))],
    ids=["composite", "non-integer"],
)
def test_mysql_unsupported_primary_key(
    monkeypatch: pytest.MonkeyPatch,
    primary_key: tuple[str, ...],
    integer_columns: tuple[str, ...],
) -> None:
    use_table(monkeypatch, primary_key=primary_key, integer_columns=integer_columns)
    fake = FakeEngine("mysql", mysql_handler(range(10)))
    with pytest.raises(UnsupportedPrimaryKeyError):
        MySQLSampler(engine_of(fake)).sample("customers")


# --------------------------------------------------------------------------- dialects


def test_create_sampler_by_dialect() -> None:
    noop: Handler = lambda s, p: FakeResult()  # noqa: E731
    assert isinstance(create_sampler(engine_of(FakeEngine("postgresql", noop))), PostgresSampler)
    assert isinstance(create_sampler(engine_of(FakeEngine("mysql", noop))), MySQLSampler)
    assert isinstance(create_sampler(engine_of(FakeEngine("mariadb", noop))), MySQLSampler)
    with pytest.raises(UnsupportedDialectError):
        create_sampler(engine_of(FakeEngine("sqlite", noop)))


def test_sampler_rejects_wrong_dialect() -> None:
    noop: Handler = lambda s, p: FakeResult()  # noqa: E731
    with pytest.raises(UnsupportedDialectError):
        PostgresSampler(engine_of(FakeEngine("mysql", noop)))
    with pytest.raises(UnsupportedDialectError):
        MySQLSampler(engine_of(FakeEngine("postgresql", noop)))


# --------------------------------------------------------------------------- privacy


@pytest.mark.parametrize("dialect", ["postgresql", "mysql"])
def test_no_raw_values_in_logs_or_repr(
    dialect: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    use_table(monkeypatch)
    # Alembic's fileConfig (run by the integration fixtures) disables existing loggers.
    monkeypatch.setattr(sampler_mod.logger, "disabled", False)
    handler = pg_handler(20) if dialect == "postgresql" else mysql_handler(range(20))
    fake = FakeEngine(dialect, handler)

    with caplog.at_level(logging.DEBUG):
        result = create_sampler(engine_of(fake)).sample("customers")

    assert result.row_count == 20
    assert caplog.records, "expected a metadata log line"
    rendered = caplog.text + repr(result) + str(result)
    assert re.search(r"user\d+@example\.com", rendered) is None
    assert re.search(r"98\d{8}", rendered) is None
    assert "customers" in caplog.text  # metadata only
