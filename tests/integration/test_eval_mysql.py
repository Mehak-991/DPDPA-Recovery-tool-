"""Seeded evaluation against real MySQL. All data is SYNTHETIC.

Needs the optional MySQL test source and ``TEST_MYSQL_URL`` (a ``*_test`` database);
skipped, with the reason shown, when it is unset or unreachable. Corpus tables are
``eval_*`` tables dropped afterwards.
"""

import os
from collections.abc import Iterator

import pytest
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import OperationalError

from agent.evaluation.corpus import Corpus, generate_corpus
from agent.evaluation.ground_truth import build_manifest
from agent.evaluation.runner import evaluate, sample_database, samples_from_corpus
from agent.evaluation.seeding import seed_corpus


@pytest.fixture(scope="module")
def corpus() -> Corpus:
    return generate_corpus()


@pytest.fixture(scope="module")
def seeded(corpus: Corpus) -> Iterator[Engine]:
    url = os.environ.get("TEST_MYSQL_URL")
    if not url:
        pytest.skip("TEST_MYSQL_URL not configured: MySQL seeding/evaluation not run")
    engine = create_engine(url, connect_args={"connect_timeout": 3})
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except OperationalError as exc:
        engine.dispose()
        pytest.skip(f"MySQL not reachable ({exc.orig.__class__.__name__}): not run")
    seed_corpus(engine, corpus)
    yield engine
    with engine.begin() as conn:
        for table in corpus.tables:
            conn.execute(text(f"DROP TABLE IF EXISTS `{table.name}`"))
    engine.dispose()


def test_seeding_writes_every_row(seeded: Engine, corpus: Corpus) -> None:
    with seeded.connect() as conn:
        for table in corpus.tables:
            sql = text(f"SELECT COUNT(*) FROM `{table.name}`")  # noqa: S608
            assert conn.execute(sql).scalar_one() == len(table.rows)


def test_reseeding_is_idempotent(seeded: Engine, corpus: Corpus) -> None:
    assert seed_corpus(seeded, corpus) == seed_corpus(seeded, corpus)


def test_seeded_values_round_trip_exactly(seeded: Engine, corpus: Corpus) -> None:
    samples = sample_database(seeded, build_manifest(corpus), schema=None)
    for table in corpus.tables:
        columns, rows = samples[table.name]
        assert columns == table.columns
        assert sorted(tuple(r) for r in rows) == sorted(table.rows)


def test_database_evaluation_matches_in_memory(seeded: Engine, corpus: Corpus) -> None:
    manifest = build_manifest(corpus)
    db = evaluate(manifest, sample_database(seeded, manifest, schema=None), source="mysql")
    mem = evaluate(manifest, samples_from_corpus(corpus), source="mem")
    assert db.sampled_rows == db.expected_rows
    assert db.cell_counts == mem.cell_counts
    assert db.field_outcomes == mem.field_outcomes
    assert db.gstin == mem.gstin
