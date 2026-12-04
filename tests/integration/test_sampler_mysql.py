"""MySQL sampler against a real server. All data is SYNTHETIC.

Needs the optional MySQL test source and ``TEST_MYSQL_URL``:

    docker compose --profile test-sources up -d --wait mysql
    TEST_MYSQL_URL=mysql+pymysql://scanner:<password>@127.0.0.1:3306/sampler_test

Skipped when ``TEST_MYSQL_URL`` is unset or the server is unreachable.
"""

import os
from collections.abc import Iterator
from typing import Any, ClassVar

import pytest
from sqlalchemy import Connection, Engine, create_engine, event, text
from sqlalchemy.exc import DBAPIError, OperationalError

from agent.classifier import PIICategory, count_matches
from agent.extractor import (
    HARD_MAX_SAMPLE_ROWS,
    MissingPrimaryKeyError,
    MySQLSampler,
    SamplingQueryError,
    TableNotFoundError,
    UnsupportedPrimaryKeyError,
    create_sampler,
)
from agent.extractor.sampler import TableInfo

BIG_ROWS = 5_000
TABLES = ("customers", "sparse", "small", "empty_table", "no_pk", "composite_pk", "uuid_pk")


@pytest.fixture(scope="module")
def mysql_engine() -> Iterator[Engine]:
    url = os.environ.get("TEST_MYSQL_URL")
    if not url:
        pytest.skip("TEST_MYSQL_URL not configured")
    eng = create_engine(url, connect_args={"connect_timeout": 3})
    try:
        with eng.connect() as conn:
            conn.execute(text("SELECT 1"))
    except OperationalError as exc:
        eng.dispose()
        pytest.skip(f"MySQL not reachable: {exc.orig.__class__.__name__}")

    with eng.begin() as conn:
        for table in TABLES:
            conn.execute(text(f"DROP TABLE IF EXISTS {table}"))
        conn.execute(
            text(
                "CREATE TABLE customers (id INT AUTO_INCREMENT PRIMARY KEY,"
                " email VARCHAR(100), phone VARCHAR(20), note VARCHAR(100))"
            )
        )
        conn.execute(
            text("INSERT INTO customers (email, phone, note) VALUES (:e, :p, :n)"),
            [
                {"e": f"user{i}@example.com", "p": f"9{i:09d}", "n": f"synthetic row {i}"}
                for i in range(1, BIG_ROWS + 1)
            ],
        )
        # Keys spread over a wide, gappy range.
        conn.execute(text("CREATE TABLE sparse (id BIGINT PRIMARY KEY, email VARCHAR(100))"))
        conn.execute(
            text("INSERT INTO sparse VALUES (:i, :e)"),
            [{"i": i * 997, "e": f"sparse{i}@example.com"} for i in range(1, 3_001)],
        )
        conn.execute(text("CREATE TABLE small (id INT PRIMARY KEY, pan CHAR(10))"))
        conn.execute(
            text("INSERT INTO small VALUES (:i, :p)"),
            [{"i": i, "p": f"ABCPE{i:04d}F"} for i in range(1, 11)],
        )
        conn.execute(text("CREATE TABLE empty_table (id INT PRIMARY KEY, email VARCHAR(100))"))
        conn.execute(text("CREATE TABLE no_pk (email VARCHAR(100))"))
        conn.execute(text("INSERT INTO no_pk VALUES ('nopk@example.com')"))
        conn.execute(
            text("CREATE TABLE composite_pk (a INT, b INT, email VARCHAR(100), PRIMARY KEY (a, b))")
        )
        conn.execute(text("CREATE TABLE uuid_pk (id CHAR(36) PRIMARY KEY, email VARCHAR(100))"))
    yield eng
    with eng.begin() as conn:
        for table in TABLES:
            conn.execute(text(f"DROP TABLE IF EXISTS {table}"))
    eng.dispose()


def _row_count(engine: Engine, table: str) -> int:
    with engine.connect() as conn:
        return int(conn.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one())  # noqa: S608


def test_create_sampler_selects_mysql(mysql_engine: Engine) -> None:
    assert isinstance(create_sampler(mysql_engine), MySQLSampler)


def test_large_table_capped_at_1000(mysql_engine: Engine) -> None:
    result = MySQLSampler(mysql_engine).sample("customers")
    assert result.row_count == HARD_MAX_SAMPLE_ROWS
    assert result.method == "mysql_pk_range"
    ids = [row[0] for row in result.rows]
    assert len(set(ids)) == len(ids)
    assert min(ids) <= BIG_ROWS // 10
    assert max(ids) > BIG_ROWS * 9 // 10


def test_smaller_limit_and_column_subset(mysql_engine: Engine) -> None:
    result = MySQLSampler(mysql_engine, max_rows=40).sample("customers", columns=["email"])
    assert result.row_count == 40
    assert result.columns == ("email",)
    assert all(len(row) == 1 for row in result.rows)


def test_sparse_keys(mysql_engine: Engine) -> None:
    result = MySQLSampler(mysql_engine).sample("sparse")
    ids = [row[0] for row in result.rows]
    assert 0 < len(ids) <= HARD_MAX_SAMPLE_ROWS
    assert len(set(ids)) == len(ids)
    assert all(i % 997 == 0 for i in ids)


def test_small_table_returned_whole(mysql_engine: Engine) -> None:
    result = MySQLSampler(mysql_engine).sample("small")
    assert result.row_count == 10
    assert result.method == "mysql_pk_range_full"


def test_empty_table(mysql_engine: Engine) -> None:
    result = MySQLSampler(mysql_engine).sample("empty_table")
    assert result.rows == []
    assert result.table_empty


def test_missing_primary_key(mysql_engine: Engine) -> None:
    with pytest.raises(MissingPrimaryKeyError):
        MySQLSampler(mysql_engine).sample("no_pk")


@pytest.mark.parametrize("table", ["composite_pk", "uuid_pk"])
def test_unsupported_primary_key(mysql_engine: Engine, table: str) -> None:
    with pytest.raises(UnsupportedPrimaryKeyError):
        MySQLSampler(mysql_engine).sample(table)


def test_missing_table(mysql_engine: Engine) -> None:
    with pytest.raises(TableNotFoundError):
        MySQLSampler(mysql_engine).sample("does_not_exist")


def test_no_order_by_rand_and_read_only_statements(mysql_engine: Engine) -> None:
    seen: list[str] = []

    def capture(conn: Connection, cursor: Any, statement: str, *args: Any) -> None:
        seen.append(statement)

    event.listen(mysql_engine, "before_cursor_execute", capture)
    try:
        MySQLSampler(mysql_engine).sample("customers")
    finally:
        event.remove(mysql_engine, "before_cursor_execute", capture)

    assert seen[0] == "START TRANSACTION READ ONLY"
    for statement in seen[1:]:
        assert statement.lstrip().upper().startswith(("SELECT", "SHOW", "DESCRIBE")), statement
        assert "RAND(" not in statement.upper()


ER_CANT_EXECUTE_IN_READ_ONLY_TRANSACTION = 1792


class _WritingSampler(MySQLSampler):
    """Test double that tries to write inside the sampling transaction."""

    error_codes: ClassVar[list[int]] = []

    def _sample_rows(
        self,
        conn: Connection,
        table: str,
        schema: str | None,
        info: TableInfo,
        selected: tuple[str, ...],
    ) -> Any:
        try:
            conn.execute(text("DELETE FROM small"))
        except DBAPIError as exc:
            self.error_codes.append(exc.orig.args[0])
            raise
        raise AssertionError("write unexpectedly succeeded")


def test_transaction_is_read_only_and_data_unchanged(mysql_engine: Engine) -> None:
    before = _row_count(mysql_engine, "small")
    with pytest.raises(SamplingQueryError):
        _WritingSampler(mysql_engine).sample("small")
    assert _WritingSampler.error_codes == [ER_CANT_EXECUTE_IN_READ_ONLY_TRANSACTION]
    assert _row_count(mysql_engine, "small") == before


def test_end_to_end_match_counts(mysql_engine: Engine) -> None:
    result = MySQLSampler(mysql_engine).sample("customers")
    counts = {(c.column, c.category): c for c in count_matches(result.rows, result.columns)}
    assert counts[("email", PIICategory.EMAIL)].match_count == result.row_count
    assert counts[("phone", PIICategory.INDIAN_MOBILE)].match_count == result.row_count
