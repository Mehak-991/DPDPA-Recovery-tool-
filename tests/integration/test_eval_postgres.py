"""Seeded evaluation against real PostgreSQL. All data is SYNTHETIC.

Uses the throwaway ``discovery_test`` database from conftest.py (which refuses the
application database) and the dedicated ``eval_corpus`` schema, dropped afterwards.
"""

from collections.abc import Iterator

import pytest
from sqlalchemy import Engine, text

from agent.evaluation.corpus import Corpus, generate_corpus
from agent.evaluation.ground_truth import build_manifest
from agent.evaluation.runner import evaluate, sample_database, samples_from_corpus
from agent.evaluation.seeding import POSTGRES_EVAL_SCHEMA, seed_corpus


@pytest.fixture(scope="module")
def corpus() -> Corpus:
    return generate_corpus()


@pytest.fixture(scope="module")
def seeded(engine: Engine, corpus: Corpus) -> Iterator[Engine]:
    assert engine.url.database == "discovery_test"
    seed_corpus(engine, corpus)
    yield engine
    with engine.begin() as conn:
        conn.execute(text(f"DROP SCHEMA IF EXISTS {POSTGRES_EVAL_SCHEMA} CASCADE"))


def _count(engine: Engine, table: str) -> int:
    with engine.connect() as conn:
        sql = text(f"SELECT COUNT(*) FROM {POSTGRES_EVAL_SCHEMA}.{table}")  # noqa: S608
        return int(conn.execute(sql).scalar_one())


def test_seeding_writes_every_row(seeded: Engine, corpus: Corpus) -> None:
    for table in corpus.tables:
        assert _count(seeded, table.name) == len(table.rows)


def test_reseeding_is_idempotent(seeded: Engine, corpus: Corpus) -> None:
    counts = seed_corpus(seeded, corpus)
    counts_again = seed_corpus(seeded, corpus)
    assert counts == counts_again == {t.name: len(t.rows) for t in corpus.tables}


def test_seeded_values_round_trip_exactly(seeded: Engine, corpus: Corpus) -> None:
    samples = sample_database(seeded, build_manifest(corpus), schema=POSTGRES_EVAL_SCHEMA)
    for table in corpus.tables:
        columns, rows = samples[table.name]
        assert columns == table.columns
        assert sorted(tuple(r) for r in rows) == sorted(table.rows)


def test_database_evaluation_matches_in_memory(seeded: Engine, corpus: Corpus) -> None:
    manifest = build_manifest(corpus)
    db = evaluate(
        manifest, sample_database(seeded, manifest, schema=POSTGRES_EVAL_SCHEMA), source="pg"
    )
    mem = evaluate(manifest, samples_from_corpus(corpus), source="mem")
    assert db.sampled_rows == db.expected_rows
    assert db.cell_counts == mem.cell_counts
    assert db.field_outcomes == mem.field_outcomes
    assert db.gstin == mem.gstin
    assert not [w for w in db.coverage_warnings if "sampled" in w]


def test_application_database_untouched(seeded: Engine) -> None:
    # The corpus lives only in the eval schema of discovery_test.
    with seeded.connect() as conn:
        tables = conn.execute(
            text(
                "SELECT table_schema FROM information_schema.tables "
                "WHERE table_name LIKE 'eval\\_%'"
            )
        ).scalars()
        assert set(tables) == {POSTGRES_EVAL_SCHEMA}
