"""PostgreSQL sampler against a real server. All data is SYNTHETIC.

Source tables are created in a dedicated ``sampler_src`` schema of the throwaway
``discovery_test`` database (see conftest.py) and dropped afterwards.
"""

import re
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import Connection, Engine, event, text

from agent.classifier import PIICategory, count_matches
from agent.extractor import (
    HARD_MAX_SAMPLE_ROWS,
    MissingPrimaryKeyError,
    PostgresSampler,
    SamplingQueryError,
    TableNotFoundError,
    create_sampler,
)
from agent.extractor.sampler import TableInfo

SCHEMA = "sampler_src"
BIG_ROWS = 5_000


@pytest.fixture(scope="module")
def source(engine: Engine) -> Iterator[Engine]:
    with engine.begin() as conn:
        conn.execute(text(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE"))
        conn.execute(text(f"CREATE SCHEMA {SCHEMA}"))
        conn.execute(
            text(
                f"CREATE TABLE {SCHEMA}.customers ("
                " id bigserial PRIMARY KEY, email text, phone text, note text)"
            )
        )
        conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.customers (email, phone, note) "  # noqa: S608
                "SELECT 'user' || g || '@example.com', "
                "       '9' || lpad(g::text, 9, '0'), "
                "       'synthetic row ' || g "
                f"FROM generate_series(1, {BIG_ROWS}) AS g"
            )
        )
        conn.execute(text(f"CREATE TABLE {SCHEMA}.small (id int PRIMARY KEY, pan text)"))
        conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.small "  # noqa: S608
                "SELECT g, 'ABCPE' || lpad(g::text, 4, '0') || 'F' FROM generate_series(1, 10) g"
            )
        )
        conn.execute(text(f"CREATE TABLE {SCHEMA}.empty_table (id int PRIMARY KEY, email text)"))
        # No ANALYZE on this one: reltuples stays -1 (unknown statistics).
        conn.execute(text(f"CREATE TABLE {SCHEMA}.no_stats (email text)"))
        conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.no_stats "  # noqa: S608
                "SELECT 'nostats' || g || '@example.com' FROM generate_series(1, 30) g"
            )
        )
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        for table in ("customers", "small", "empty_table"):
            conn.execute(text(f"ANALYZE {SCHEMA}.{table}"))
    yield engine
    with engine.begin() as conn:
        conn.execute(text(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE"))


def _row_count(engine: Engine, table: str) -> int:
    with engine.connect() as conn:
        return int(conn.execute(text(f"SELECT count(*) FROM {SCHEMA}.{table}")).scalar_one())  # noqa: S608


def test_create_sampler_selects_postgres(source: Engine) -> None:
    assert isinstance(create_sampler(source), PostgresSampler)


def test_large_table_capped_at_1000(source: Engine) -> None:
    result = PostgresSampler(source).sample("customers", schema=SCHEMA)
    assert result.row_count == HARD_MAX_SAMPLE_ROWS
    assert result.method == "postgresql_tablesample_bernoulli"
    assert result.columns == ("id", "email", "phone", "note")
    ids = [row[0] for row in result.rows]
    assert len(set(ids)) == len(ids)
    # Bernoulli rows come from across the table, not just its first 1,000 rows.
    assert max(ids) > HARD_MAX_SAMPLE_ROWS


def test_smaller_limit_and_column_subset(source: Engine) -> None:
    """Contract of a probabilistic Bernoulli sample, not an exact row count.

    TABLESAMPLE BERNOULLI selects each row independently. With max_rows=50 on 5,000
    analysed rows the sampler asks for 50 * 1.25 / 5000 = 1.25% (about 62.5 rows on
    average) and LIMIT 50, so a single sample comes back short about 4% of the time.
    The guarantees are: never more than max_rows, the right SQL bounds, only the
    requested column, and genuine, distinct table rows.
    """
    limit = 50
    statements: list[tuple[str, Any]] = []

    def capture(conn: Connection, cursor: Any, statement: str, parameters: Any, *a: Any) -> None:
        statements.append((statement, parameters))

    sampler = PostgresSampler(source, max_rows=limit)
    event.listen(source, "before_cursor_execute", capture)
    try:
        result = sampler.sample("customers", schema=SCHEMA, columns=["email"])
    finally:
        event.remove(source, "before_cursor_execute", capture)

    # Hard cap and shape.
    assert 0 < result.row_count <= limit
    assert result.row_limit == limit
    assert result.columns == ("email",)
    assert all(len(row) == 1 for row in result.rows)
    assert result.method == "postgresql_tablesample_bernoulli"  # no full-table fallback
    assert not result.table_empty

    # Genuine, distinct rows of the source table.
    emails = [row[0] for row in result.rows]
    assert len(set(emails)) == len(emails)
    assert all(re.fullmatch(r"user(\d+)@example\.com", e) for e in emails)
    assert all(1 <= int(e[4:].split("@")[0]) <= BIG_ROWS for e in emails)

    # The query requests the documented percentage and LIMIT.
    [(sql, params)] = [(s, p) for s, p in statements if "TABLESAMPLE BERNOULLI" in s]
    assert '"email"' in sql and '"phone"' not in sql
    assert params["limit"] == limit
    assert params["pct"] == pytest.approx(limit * PostgresSampler.OVERSAMPLE / BIG_ROWS * 100)

    # The cap is normally reached: P(10 consecutive short samples) ~ 0.043**10 ~ 2e-14.
    counts = [
        sampler.sample("customers", schema=SCHEMA, columns=["email"]).row_count for _ in range(10)
    ]
    assert max(counts) == limit
    assert all(c <= limit for c in counts)


def test_seeded_sample_is_repeatable(source: Engine) -> None:
    a = PostgresSampler(source, max_rows=100, seed=11).sample("customers", schema=SCHEMA)
    b = PostgresSampler(source, max_rows=100, seed=11).sample("customers", schema=SCHEMA)
    assert a.rows == b.rows


def test_small_table_returned_whole(source: Engine) -> None:
    result = PostgresSampler(source).sample("small", schema=SCHEMA)
    assert result.row_count == 10
    assert not result.table_empty


def test_empty_table(source: Engine) -> None:
    result = PostgresSampler(source).sample("empty_table", schema=SCHEMA)
    assert result.rows == []
    assert result.table_empty


def test_table_without_statistics(source: Engine) -> None:
    result = PostgresSampler(source).sample("no_stats", schema=SCHEMA)
    assert result.row_count == 30


def test_missing_table(source: Engine) -> None:
    with pytest.raises(TableNotFoundError):
        PostgresSampler(source).sample("does_not_exist", schema=SCHEMA)


def test_only_select_statements_are_issued(source: Engine) -> None:
    seen: list[str] = []

    def capture(conn: Connection, cursor: Any, statement: str, *args: Any) -> None:
        seen.append(statement)

    event.listen(source, "before_cursor_execute", capture)
    try:
        PostgresSampler(source).sample("customers", schema=SCHEMA)
    finally:
        event.remove(source, "before_cursor_execute", capture)

    assert any("TABLESAMPLE BERNOULLI" in s for s in seen)
    for statement in seen:
        assert statement.lstrip().upper().startswith(("SELECT", "WITH")), statement
        assert "RANDOM()" not in statement.upper()


class _WritingSampler(PostgresSampler):
    """Test double that tries to write inside the sampling transaction."""

    def _sample_rows(
        self,
        conn: Connection,
        table: str,
        schema: str | None,
        info: TableInfo,
        selected: tuple[str, ...],
    ) -> Any:
        conn.execute(text(f"DELETE FROM {SCHEMA}.small"))  # noqa: S608
        raise AssertionError("write unexpectedly succeeded")


def test_transaction_is_read_only_and_data_unchanged(source: Engine) -> None:
    before = _row_count(source, "small")
    with pytest.raises(SamplingQueryError) as exc_info:
        _WritingSampler(source).sample("small", schema=SCHEMA)
    assert exc_info.value.cause_type == "ReadOnlySqlTransaction"
    assert _row_count(source, "small") == before


def test_read_only_flag_does_not_leak_to_pooled_connections(source: Engine) -> None:
    PostgresSampler(source).sample("small", schema=SCHEMA)
    with source.connect() as conn:
        assert conn.execute(text("SHOW transaction_read_only")).scalar_one() == "off"


def test_end_to_end_match_counts(source: Engine) -> None:
    result = PostgresSampler(source).sample("customers", schema=SCHEMA)
    counts = {(c.column, c.category): c for c in count_matches(result.rows, result.columns)}

    email = counts[("email", PIICategory.EMAIL)]
    assert email.match_count == email.sample_size == result.row_count
    phone = counts[("phone", PIICategory.INDIAN_MOBILE)]
    assert phone.match_count == result.row_count
    assert not any(column == "note" for column, _ in counts)


def test_missing_primary_key_is_not_required_for_postgres(source: Engine) -> None:
    # Bernoulli sampling does not depend on a primary key (no_stats has none).
    try:
        PostgresSampler(source, max_rows=5).sample("no_stats", schema=SCHEMA)
    except MissingPrimaryKeyError:  # pragma: no cover
        pytest.fail("PostgreSQL sampling must not require a primary key")
