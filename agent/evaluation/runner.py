"""Evaluate the classifier pipeline against the independent ground-truth manifest.

Two levels:

* **Cell level** (value detection): unit = one (table, row id, column) cell, per
  category. Ground truth: the manifest says the cell holds a valid or legacy identifier.
  Prediction: running the real pipeline (detect → validate) on that one cell accepts at
  least one candidate of the category. A candidate rejected by its checksum is **not** a
  prediction, so it can never be a true positive.
* **Field level** (routing): unit = one (table, column) per category. Ground truth:
  ``expected_outcome == "detect"``. Prediction: the field-level finding's route, either
  ``confirm`` only, or ``confirm`` + ``review``.

Only row ids and names are kept in results. Cell values are processed in memory and never
stored, logged or rendered.
"""

import logging
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from sqlalchemy import Engine

from agent.classifier.categories import PIICategory
from agent.classifier.findings import ColumnFinding, build_findings
from agent.classifier.scoring import Route, Scorer, confidence_score
from agent.evaluation.corpus import Cell, Corpus
from agent.evaluation.ground_truth import Manifest
from agent.evaluation.metrics import Counts
from agent.extractor import create_sampler

logger = logging.getLogger(__name__)

TableSample = tuple[tuple[str, ...], Sequence[Sequence[Cell]]]
CellKey = tuple[str, int, str, PIICategory]

MIN_POSITIVE_CELLS = 30
MIN_POSITIVE_FIELDS = 3


@dataclass(frozen=True, slots=True)
class RowRef:
    table: str
    column: str
    category: PIICategory
    row_id: int


@dataclass(frozen=True, slots=True)
class FieldOutcome:
    table: str
    column: str
    category: PIICategory
    expected_detect: bool
    route: Route | None
    """``None`` when the field had no candidate of this category at all."""
    confidence: float
    match_count: int
    candidate_count: int
    sample_size: int


@dataclass(frozen=True, slots=True)
class GstinBreakdown:
    expected_current: int = 0
    expected_legacy: int = 0
    current_as_current: int = 0
    legacy_as_legacy: int = 0
    current_as_legacy: int = 0
    legacy_as_current: int = 0
    negatives_accepted: int = 0


@dataclass
class EvaluationResult:
    source: str
    corpus_version: str
    expected_rows: dict[str, int]
    sampled_rows: dict[str, int]
    cell_counts: dict[PIICategory, Counts]
    field_confirm: dict[PIICategory, Counts]
    field_confirm_or_review: dict[PIICategory, Counts]
    route_counts: dict[Route, int]
    field_outcomes: list[FieldOutcome]
    false_positives: list[RowRef] = field(default_factory=list)
    false_negatives: list[RowRef] = field(default_factory=list)
    gstin: GstinBreakdown = field(default_factory=GstinBreakdown)
    coverage_warnings: list[str] = field(default_factory=list)


def samples_from_corpus(corpus: Corpus) -> dict[str, TableSample]:
    """In-memory "sample" of every corpus table (no database)."""
    return {t.name: (t.columns, t.rows) for t in corpus.tables}


def sample_database(
    engine: Engine, manifest: Manifest, *, schema: str | None
) -> dict[str, TableSample]:
    """Sample every corpus table through the real read-only sampler."""
    sampler = create_sampler(engine)
    samples: dict[str, TableSample] = {}
    for table in manifest["tables"]:
        result = sampler.sample(table, schema=schema)
        samples[table] = (result.columns, result.rows)
    return samples


def _cell_predictions(
    table: str, columns: tuple[str, ...], rows: Sequence[Sequence[Cell]]
) -> tuple[dict[CellKey, bool], set[int]]:
    """``{(table, row_id, column, category): is_legacy}`` for accepted cells."""
    id_index = columns.index("id")
    predicted: dict[CellKey, bool] = {}
    row_ids: set[int] = set()
    for row in rows:
        row_id = int(row[id_index])  # type: ignore[arg-type]
        row_ids.add(row_id)
        for index, column in enumerate(columns):
            if index == id_index or row[index] is None:
                continue
            for finding in build_findings([(row[index],)], [column], keep_masked_sample=False):
                if finding.match_count:
                    legacy = finding.legacy_count == finding.occurrence_count
                    predicted[(table, row_id, column, finding.category)] = legacy
    return predicted, row_ids


def evaluate(
    manifest: Manifest,
    samples: Mapping[str, TableSample],
    *,
    source: str,
    scorer: Scorer = confidence_score,
) -> EvaluationResult:
    """Compare pipeline output on ``samples`` with ``manifest`` ground truth."""
    expected_rows = {t: int(info["row_count"]) for t, info in manifest["tables"].items()}
    sampled_rows: dict[str, int] = {}
    predicted: dict[CellKey, bool] = {}
    sampled_ids: dict[str, set[int]] = {}
    field_findings: dict[tuple[str, str, PIICategory], ColumnFinding] = {}

    for table in manifest["tables"]:
        columns, rows = samples.get(table, ((), []))
        sampled_rows[table] = len(rows)
        if not rows:
            sampled_ids[table] = set()
            continue
        table_predictions, ids = _cell_predictions(table, tuple(columns), rows)
        predicted.update(table_predictions)
        sampled_ids[table] = ids
        for f in build_findings(rows, columns, keep_masked_sample=False, scorer=scorer):
            field_findings[(table, f.column, f.category)] = f

    # Ground truth (positives only; everything else is negative), restricted to sampled rows.
    positives: dict[CellKey, str] = {}
    negatives_labelled: set[CellKey] = set()
    expected_fields: set[tuple[str, str, PIICategory]] = set()
    for entry in manifest["fields"]:
        table, column = entry["table"], entry["column"]
        category = PIICategory(entry["category"])
        if entry["expected_outcome"] == "detect":
            expected_fields.add((table, column, category))
        ids = sampled_ids.get(table, set())
        for status in ("valid", "legacy"):
            for row_id in entry[f"{status}_rows"]:
                if row_id in ids:
                    positives[(table, row_id, column, category)] = status
        for status in ("invalid", "lookalike"):
            for row_id in entry[f"{status}_rows"]:
                if row_id in ids:
                    negatives_labelled.add((table, row_id, column, category))

    cell = {c: [0, 0, 0] for c in PIICategory}  # tp, fp, fn
    fps: list[RowRef] = []
    fns: list[RowRef] = []
    for key in predicted:
        table, row_id, column, category = key
        if key in positives:
            cell[category][0] += 1
        else:
            cell[category][1] += 1
            fps.append(RowRef(table, column, category, row_id))
    for key in positives:
        if key not in predicted:
            table, row_id, column, category = key
            cell[category][2] += 1
            fns.append(RowRef(table, column, category, row_id))

    gstin = _gstin_breakdown(positives, negatives_labelled, predicted)
    outcomes, confirm, confirm_review = _field_level(field_findings, expected_fields)
    route_counts = Counter(f.route for f in field_findings.values())

    result = EvaluationResult(
        source=source,
        corpus_version=str(manifest["corpus_version"]),
        expected_rows=expected_rows,
        sampled_rows=sampled_rows,
        cell_counts={c: Counts(*v) for c, v in cell.items()},
        field_confirm=confirm,
        field_confirm_or_review=confirm_review,
        route_counts={r: route_counts.get(r, 0) for r in Route},
        field_outcomes=outcomes,
        false_positives=sorted(fps, key=_ref_key),
        false_negatives=sorted(fns, key=_ref_key),
        gstin=gstin,
    )
    result.coverage_warnings = _coverage_warnings(manifest, result)
    logger.info(
        "Evaluated %s: %d sampled row(s), %d FP cell(s), %d FN cell(s)",
        source,
        sum(sampled_rows.values()),
        len(fps),
        len(fns),
    )
    return result


def _ref_key(r: RowRef) -> tuple[str, str, str, int]:
    return (r.table, r.column, r.category.value, r.row_id)


def _gstin_breakdown(
    positives: Mapping[CellKey, str],
    negatives: set[CellKey],
    predicted: Mapping[CellKey, bool],
) -> GstinBreakdown:
    g = PIICategory.GSTIN
    counts: Counter[str] = Counter()
    for key, status in positives.items():
        if key[3] is not g:
            continue
        counts[f"expected_{'legacy' if status == 'legacy' else 'current'}"] += 1
        if key in predicted:
            got = "legacy" if predicted[key] else "current"
            want = "legacy" if status == "legacy" else "current"
            counts[f"{want}_as_{got}"] += 1
    counts["negatives_accepted"] = sum(1 for k in negatives if k[3] is g and k in predicted)
    return GstinBreakdown(**counts)


def _field_level(
    findings: Mapping[tuple[str, str, PIICategory], ColumnFinding],
    expected: set[tuple[str, str, PIICategory]],
) -> tuple[list[FieldOutcome], dict[PIICategory, Counts], dict[PIICategory, Counts]]:
    outcomes: list[FieldOutcome] = []
    strict = {c: [0, 0, 0] for c in PIICategory}
    loose = {c: [0, 0, 0] for c in PIICategory}
    for key in sorted(set(findings) | expected, key=lambda k: (k[0], k[1], k[2].value)):
        table, column, category = key
        f = findings.get(key)
        is_expected = key in expected
        r = f.route if f is not None else None
        outcomes.append(
            FieldOutcome(
                table,
                column,
                category,
                is_expected,
                r,
                f.confidence if f else 0.0,
                f.match_count if f else 0,
                f.candidate_count if f else 0,
                f.sample_size if f else 0,
            )
        )
        for bucket, positive in (
            (strict, r is Route.CONFIRM),
            (loose, r in (Route.CONFIRM, Route.REVIEW)),
        ):
            if positive and is_expected:
                bucket[category][0] += 1
            elif positive:
                bucket[category][1] += 1
            elif is_expected:
                bucket[category][2] += 1
    return (
        outcomes,
        {c: Counts(*v) for c, v in strict.items()},
        {c: Counts(*v) for c, v in loose.items()},
    )


def _coverage_warnings(manifest: Manifest, result: EvaluationResult) -> list[str]:
    warnings: list[str] = []
    for category in PIICategory:
        info = manifest["categories"][category.value]
        positives = int(info["expected_identifiers"])
        negatives = int(info["expected_invalid"]) + int(info["expected_lookalike"])
        fields = sum(
            1 for o in result.field_outcomes if o.category is category and o.expected_detect
        )
        if positives < MIN_POSITIVE_CELLS:
            warnings.append(
                f"{category.value}: only {positives} positive cell(s) (< {MIN_POSITIVE_CELLS})"
            )
        if negatives == 0:
            warnings.append(
                f"{category.value}: no invalid or look-alike examples, "
                "so false-positive behaviour is untested"
            )
        elif negatives < MIN_POSITIVE_CELLS:
            warnings.append(
                f"{category.value}: only {negatives} invalid/look-alike cell(s) "
                f"(< {MIN_POSITIVE_CELLS})"
            )
        if fields < MIN_POSITIVE_FIELDS:
            warnings.append(
                f"{category.value}: only {fields} positive field(s); field-level precision/recall "
                "is not statistically meaningful"
            )
    for table, expected in result.expected_rows.items():
        if result.sampled_rows.get(table, 0) != expected:
            warnings.append(
                f"{table}: sampled {result.sampled_rows.get(table, 0)} of {expected} row(s); "
                "metrics cover sampled rows only"
            )
    return warnings
