"""Seeded corpus, ground truth, metrics and report tests (no database). SYNTHETIC data only."""

import json
import logging
from pathlib import Path

import pytest
from sqlalchemy import create_engine

from agent.classifier.categories import PIICategory
from agent.classifier.detectors import DEFAULT_DETECTORS
from agent.classifier.findings import build_findings
from agent.classifier.scoring import SCORERS
from agent.classifier.validators import ValidationStatus, validate
from agent.evaluation.corpus import (
    CORPUS_VERSION,
    DEFAULT_SEED,
    Corpus,
    LabelStatus,
    generate_corpus,
)
from agent.evaluation.ground_truth import (
    build_manifest,
    corpus_digest,
    dump_manifest,
    load_manifest,
)
from agent.evaluation.metrics import Counts, format_ratio, precision, recall
from agent.evaluation.report import SourceStatus, render_report, render_scoring_comparison
from agent.evaluation.runner import EvaluationResult, evaluate, samples_from_corpus
from agent.evaluation.seeding import UnsafeSeedTargetError, check_test_database

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = REPO_ROOT / "tests" / "corpus" / "day5_ground_truth.json"
DETECTORS = {d.category: d for d in DEFAULT_DETECTORS}


@pytest.fixture(scope="module")
def corpus() -> Corpus:
    return generate_corpus()


@pytest.fixture(scope="module")
def result(corpus: Corpus) -> EvaluationResult:
    return evaluate(build_manifest(corpus), samples_from_corpus(corpus), source="in-memory")


def _raw_values(corpus: Corpus) -> list[str]:
    """Every labelled identifier / look-alike value of 8+ characters.

    For free-text cells (``remarks``) the embedded identifier is extracted with the
    labelled category's detector, so identifiers inside sentences are checked too.
    """
    cells = {
        (t.name, r[0], c): v
        for t in corpus.tables
        for r in t.rows
        for c, v in zip(t.columns, r, strict=True)
    }
    values: set[str] = set()
    for label in corpus.labels:
        value = cells[(label.table, label.row_id, label.column)]
        if not isinstance(value, str):
            continue
        if label.column == "remarks":
            values.update(m.value for m in DETECTORS[label.category].find_all(value))
        elif len(value) >= 8:
            values.add(value)
    return sorted(v for v in values if len(v) >= 8)


def _assert_no_raw(haystack: str, corpus: Corpus, where: str) -> None:
    for index, value in enumerate(_raw_values(corpus)):
        if value in haystack:
            pytest.fail(f"raw corpus value #{index} found in {where}", pytrace=False)


# --------------------------------------------------------------------------- metrics


@pytest.mark.parametrize(
    ("tp", "fp", "fn", "p", "r"),
    [(8, 2, 2, 0.8, 0.8), (5, 0, 5, 1.0, 0.5), (0, 3, 3, 0.0, 0.0), (10, 0, 0, 1.0, 1.0)],
)
def test_precision_recall(tp: int, fp: int, fn: int, p: float, r: float) -> None:
    counts = Counts(tp, fp, fn)
    assert counts.precision == pytest.approx(p)
    assert counts.recall == pytest.approx(r)
    assert (counts.detected, counts.expected) == (tp + fp, tp + fn)


def test_zero_denominators_are_undefined_not_zero() -> None:
    assert precision(0, 0) is None
    assert recall(0, 0) is None
    assert Counts(0, 0, 4).precision is None
    assert Counts(0, 4, 0).recall is None
    assert format_ratio(None) == "n/a"
    assert format_ratio(0.5) == "0.500"


@pytest.mark.parametrize("bad", [-1, 1.5, True])
def test_counts_reject_invalid(bad: object) -> None:
    with pytest.raises(ValueError, match="non-negative"):
        Counts(tp=bad)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- corpus


def test_corpus_is_reproducible(corpus: Corpus) -> None:
    again = generate_corpus(DEFAULT_SEED)
    assert corpus_digest(again) == corpus_digest(corpus)
    assert again.labels == corpus.labels
    assert corpus_digest(generate_corpus(DEFAULT_SEED + 1)) != corpus_digest(corpus)


def _normalized_text(path: Path) -> str:
    """File content with CRLF/CR normalised to LF, independent of how it was checked out.

    Explicit on purpose: comparing must not depend on ``read_text``'s implicit
    universal-newline handling.
    """
    return path.read_bytes().decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")


def test_manifest_comparison_is_line_ending_independent(corpus: Corpus, tmp_path: Path) -> None:
    generated = dump_manifest(build_manifest(corpus))
    crlf = tmp_path / "manifest_crlf.json"
    crlf.write_bytes(generated.replace("\n", "\r\n").encode("utf-8"))
    lf = tmp_path / "manifest_lf.json"
    lf.write_bytes(generated.encode("utf-8"))
    assert b"\r\n" in crlf.read_bytes()
    assert _normalized_text(crlf) == _normalized_text(lf) == generated


def test_manifest_is_checked_out_with_lf_attribute() -> None:
    attributes = (REPO_ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert "tests/corpus/*.json text eol=lf" in attributes


def test_committed_manifest_matches_generator(corpus: Corpus) -> None:
    committed = _normalized_text(MANIFEST_PATH)
    assert committed == dump_manifest(build_manifest(corpus)), (
        "Manifest is stale: run `uv run python -m agent.evaluation manifest`"
    )
    manifest = load_manifest(MANIFEST_PATH)
    assert manifest["corpus_version"] == CORPUS_VERSION
    assert manifest["seed"] == DEFAULT_SEED


def test_corpus_shape(corpus: Corpus) -> None:
    assert [t.name for t in corpus.tables] == ["eval_customers", "eval_payments", "eval_lookalikes"]
    for table in corpus.tables:
        assert table.columns[0] == "id"
        assert [r[0] for r in table.rows] == list(range(1, len(table.rows) + 1))
        assert all(len(r) == len(table.columns) for r in table.rows)
        assert len(table.rows) <= 1000  # whole table fits in one sample


def test_corpus_has_required_variety(corpus: Corpus) -> None:
    statuses = {(lb.category, lb.status) for lb in corpus.labels}
    for category in PIICategory:
        assert (category, LabelStatus.VALID) in statuses, category
    for category in (
        PIICategory.AADHAAR,
        PIICategory.CARD_NUMBER,
        PIICategory.PAN,
        PIICategory.GSTIN,
    ):
        assert (category, LabelStatus.INVALID) in statuses, category
    assert (PIICategory.GSTIN, LabelStatus.LEGACY) in statuses
    assert (PIICategory.EMAIL, LabelStatus.LOOKALIKE) in statuses
    values = [v for t in corpus.tables for r in t.rows for v in r[1:]]
    assert None in values and "" in values  # NULL and empty cells
    columns = {c for t in corpus.tables for c in t.columns}
    assert {"aadhaar_number", "field_1", "data_2", "remarks", "order_number", "event_ts"} <= columns


def test_ground_truth_is_consistent_with_values(corpus: Corpus) -> None:
    """Every label agrees with what its value is, independently checked."""
    cells = {
        (t.name, r[0], c): v
        for t in corpus.tables
        for r in t.rows
        for c, v in zip(t.columns, r, strict=True)
    }
    for label in corpus.labels:
        value = cells[(label.table, label.row_id, label.column)]
        assert isinstance(value, str) and value
        candidates = [m.value for m in DETECTORS[label.category].find_all(value)]
        statuses = {validate(label.category, c) for c in candidates}
        if label.status is LabelStatus.VALID:
            assert statuses & {ValidationStatus.VALID, ValidationStatus.NOT_APPLICABLE}, label
        elif label.status is LabelStatus.LEGACY:
            assert statuses == {ValidationStatus.LEGACY}, label
        elif label.status is LabelStatus.INVALID:
            # Broken values are either not detected at all or rejected by validation.
            assert statuses <= {ValidationStatus.INVALID}, label


def test_manifest_counts_match_labels(corpus: Corpus) -> None:
    manifest = build_manifest(corpus)
    for category in PIICategory:
        info = manifest["categories"][category.value]
        fields = [f for f in manifest["fields"] if f["category"] == category.value]
        assert info["expected_valid"] == sum(len(f["valid_rows"]) for f in fields)
        assert info["expected_legacy"] == sum(len(f["legacy_rows"]) for f in fields)
        assert info["expected_identifiers"] == info["expected_valid"] + info["expected_legacy"]
        for f in fields:
            assert (f["expected_outcome"] == "detect") == bool(f["valid_rows"] or f["legacy_rows"])
    for table, info in manifest["tables"].items():
        assert info["row_count"] == 300, table


def test_manifest_contains_no_raw_values(corpus: Corpus) -> None:
    _assert_no_raw(MANIFEST_PATH.read_text(encoding="utf-8"), corpus, "ground-truth manifest")


# --------------------------------------------------------------------------- evaluation


def test_evaluation_compares_against_ground_truth(result: EvaluationResult, corpus: Corpus) -> None:
    manifest = build_manifest(corpus)
    for category in PIICategory:
        counts = result.cell_counts[category]
        assert counts.expected == manifest["categories"][category.value]["expected_identifiers"]


def test_rejected_invalid_values_are_never_true_positives(corpus: Corpus) -> None:
    # Evaluate a manifest in which INVALID cells are (wrongly) marked positive:
    # the pipeline must not detect them, so they all become false negatives.
    manifest = build_manifest(corpus)
    for f in manifest["fields"]:
        if f["category"] in ("aadhaar", "card_number", "gstin"):
            f["valid_rows"], f["legacy_rows"] = list(f["invalid_rows"]), []
            f["expected_outcome"] = "detect" if f["valid_rows"] else "not_detect"
    for category in ("aadhaar", "card_number", "gstin"):
        manifest["categories"][category]["expected_identifiers"] = 0
    r = evaluate(manifest, samples_from_corpus(corpus), source="inverted")
    for category in (PIICategory.AADHAAR, PIICategory.CARD_NUMBER, PIICategory.GSTIN):
        invalid_cells = sum(
            lb.category is category and lb.status is LabelStatus.INVALID for lb in corpus.labels
        )
        assert invalid_cells > 0
        # Only invalid cells are "positive" here, so any TP would be an accepted invalid.
        assert r.cell_counts[category].tp == 0, category
        assert r.cell_counts[category].fn == invalid_cells


def test_gstin_current_and_legacy_kept_apart(result: EvaluationResult, corpus: Corpus) -> None:
    g = result.gstin
    labels = [lb for lb in corpus.labels if lb.category is PIICategory.GSTIN]
    assert g.expected_legacy == sum(lb.status is LabelStatus.LEGACY for lb in labels)
    assert g.legacy_as_legacy == g.expected_legacy
    assert g.current_as_legacy == 0
    assert g.legacy_as_current == 0
    assert g.negatives_accepted == 0


def test_route_distribution_reported(result: EvaluationResult) -> None:
    assert sum(result.route_counts.values()) == len([o for o in result.field_outcomes if o.route])


def test_coverage_warnings_flag_thin_categories(result: EvaluationResult) -> None:
    text = "\n".join(result.coverage_warnings)
    assert "ifsc: no invalid or look-alike examples" in text


def test_lookalike_columns_are_not_confirmed(result: EvaluationResult) -> None:
    for o in result.field_outcomes:
        if o.table == "eval_lookalikes":
            assert o.route is not None and o.route.value != "confirm", (o.column, o.category)


# --------------------------------------------------------------------------- report


def test_report_renders_and_contains_no_raw_values(
    result: EvaluationResult, corpus: Corpus
) -> None:
    report = render_report(
        build_manifest(corpus),
        [
            SourceStatus("In-memory", "no database", result),
            SourceStatus("MySQL", "no URL", None, "no database URL configured"),
        ],
    )
    assert "**not run**: no database URL configured" in report
    assert "Precision" in report and "Known false positives" in report
    _assert_no_raw(report, corpus, "baseline report")


def test_findings_payloads_on_corpus_contain_no_raw_values(corpus: Corpus) -> None:
    payloads = [f.to_payload() for t in corpus.tables for f in build_findings(t.rows, t.columns)]
    _assert_no_raw(json.dumps(payloads), corpus, "finding payloads")


# --------------------------------------------------------------------------- seeding guard


@pytest.mark.parametrize(
    "url",
    [
        "postgresql+psycopg://u:p@127.0.0.1:1/discovery",
        "postgresql+psycopg://u:p@127.0.0.1:1/discovery_testing",
        "mysql+pymysql://u:p@127.0.0.1:1/sampler",
        "postgresql+psycopg://u:p@127.0.0.1:1/",
    ],
)
def test_seeding_refuses_non_test_databases(url: str) -> None:
    engine = create_engine(url)
    with pytest.raises(UnsafeSeedTargetError, match="_test"):
        check_test_database(engine)
    assert engine.pool.checkedout() == 0  # type: ignore[attr-defined]  # never connected


def test_seeding_accepts_test_databases() -> None:
    assert (
        check_test_database(create_engine("postgresql+psycopg://u:p@h:1/discovery_test"))
        == "postgresql"
    )
    assert check_test_database(create_engine("mysql+pymysql://u:p@h:1/sampler_test")) == "mysql"


def test_evaluation_logs_contain_no_raw_values(
    corpus: Corpus, caplog: pytest.LogCaptureFixture
) -> None:
    for name in list(logging.root.manager.loggerDict):
        if name.startswith("agent"):
            logging.getLogger(name).disabled = False  # undo Alembic's fileConfig
    with caplog.at_level(logging.DEBUG):
        evaluate(build_manifest(corpus), samples_from_corpus(corpus), source="logs")
    assert caplog.records
    _assert_no_raw(caplog.text, corpus, "evaluation logs")


def test_committed_baseline_report_contains_no_raw_values(corpus: Corpus) -> None:
    report = REPO_ROOT / "docs" / "evaluation" / "day5-baseline.md"
    text = report.read_text(encoding="utf-8")
    assert build_manifest(corpus)["corpus_sha256"] in text  # report matches this corpus
    _assert_no_raw(text, corpus, "committed baseline report")


def test_scoring_comparison_reports_both_formulas_without_raw_values(corpus: Corpus) -> None:
    manifest = build_manifest(corpus)
    samples = samples_from_corpus(corpus)
    results = {n: evaluate(manifest, samples, source="mem", scorer=s) for n, s in SCORERS.items()}
    # Cell-level detection does not depend on the scorer.
    assert results["weighted"].cell_counts == results["guide"].cell_counts
    text = render_scoring_comparison(
        manifest,
        [
            (SourceStatus("In-memory", "no database", None), results),
            (SourceStatus("MySQL", "no URL", None, "no database URL configured"), {}),
        ],
    )
    assert "| weighted | guide |" in text
    assert "**not run**: no database URL configured" in text
    _assert_no_raw(text, corpus, "scoring comparison report")


def test_committed_scoring_comparison_contains_no_raw_values(corpus: Corpus) -> None:
    text = (REPO_ROOT / "docs" / "evaluation" / "day5-scoring-comparison.md").read_text(
        encoding="utf-8"
    )
    assert build_manifest(corpus)["corpus_sha256"] in text
    _assert_no_raw(text, corpus, "committed scoring comparison")
