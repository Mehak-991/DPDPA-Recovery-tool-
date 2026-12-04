"""Turn sampled rows into safe, metadata-only findings.

Pipeline per cell: **detect** (regex candidates) → **validate** (checksum, where the
category has one) → **mask** (only for the one sample kept per finding). Each matched
value lives only in a local variable while that cell is processed. It is never logged,
stored in a result, or put into an exception.

Python cannot guarantee that a string is erased from memory once it is no longer
referenced: the interpreter frees it, but the bytes may remain until reused. The
guarantee here is narrower: no raw value is *retained* by or *emitted* from this module.

Counting rules (per column and category):

* ``candidate_count``: rows with at least one regex candidate.
* ``match_count``: rows with at least one *accepted* candidate. A candidate is accepted
  if it passes the checksum, or if the category has no checksum. Always <= sample_size.
* ``occurrence_count``: accepted candidates in total (a cell may hold several).
* ``rejected_count``: candidates that failed validation (for example, card-shaped
  numbers that fail Luhn).
* ``legacy_count``: accepted candidates that are valid but use a legacy code (GSTIN
  state codes 25 and 28). They are included in ``occurrence_count`` / ``match_count``
  because they are still real identifiers, and are counted here so they stay visible.

Confidence and routing (Day 5): each finding's ``confidence`` is computed by
:mod:`agent.classifier.scoring` from a :class:`FieldStats` built here (sample size,
candidate rows, accepted rows, column-name hint, rows with context keywords near an
accepted match, legacy-only rows). ``route`` is ``confirm`` / ``review`` / ``drop``
from the fixed thresholds. Rejected (invalid) candidates never count as ``valid``.
"""

import logging
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from agent.classifier.categories import PIICategory
from agent.classifier.context import has_context, has_name_hint
from agent.classifier.detectors import DEFAULT_DETECTORS, RegexDetector
from agent.classifier.masking import mask_value
from agent.classifier.match_counter import cell_to_text
from agent.classifier.scoring import FieldStats, Route, Scorer, confidence_score, route
from agent.classifier.validators import VALIDATION_METHODS, ValidationStatus, validate

logger = logging.getLogger(__name__)

DETECTOR_VERSION: Final = "regex-1"

PayloadValue = str | int | float | None


def detector_version_for(category: PIICategory) -> str:
    """E.g. ``"regex-1+verhoeff-1"`` for Aadhaar, ``"regex-1"`` for pattern-only."""
    method = VALIDATION_METHODS.get(category)
    return DETECTOR_VERSION if method is None else f"{DETECTOR_VERSION}+{method}-1"


@dataclass(frozen=True, slots=True)
class ColumnFinding:
    """Safe metadata about one (column, category). Never holds a raw value."""

    column: str
    category: PIICategory
    match_count: int
    occurrence_count: int
    candidate_count: int
    rejected_count: int
    sample_size: int
    confidence: float
    validation_method: str | None
    masked_sample: str | None = field(repr=False)  # defence in depth: not in tracebacks
    detector_version: str
    legacy_count: int = 0
    name_hint: bool = False
    context_hits: int = 0

    @property
    def is_reportable(self) -> bool:
        """True when at least one row had an accepted match."""
        return self.match_count > 0

    @property
    def validation_status(self) -> ValidationStatus:
        """Validation outcome for the column as a whole.

        ``LEGACY`` when every accepted candidate used a legacy code; ``VALID`` when at
        least one was valid and current; ``INVALID`` when nothing was accepted.
        """
        if self.validation_method is None:
            return ValidationStatus.NOT_APPLICABLE
        if not self.match_count:
            return ValidationStatus.INVALID
        if self.legacy_count and self.legacy_count == self.occurrence_count:
            return ValidationStatus.LEGACY
        return ValidationStatus.VALID

    @property
    def route(self) -> Route:
        """``confirm`` / ``review`` / ``drop`` from ``confidence`` (fixed thresholds)."""
        return route(self.confidence)

    def to_payload(self) -> dict[str, PayloadValue]:
        """Metadata the agent may send to the Core. Contains no raw values."""
        return {
            "column": self.column,
            "category": self.category.value,
            "match_count": self.match_count,
            "occurrence_count": self.occurrence_count,
            "candidate_count": self.candidate_count,
            "rejected_count": self.rejected_count,
            "legacy_count": self.legacy_count,
            "sample_size": self.sample_size,
            "confidence": self.confidence,
            "validation_method": self.validation_method,
            "validation_status": self.validation_status.value,
            "masked_sample": self.masked_sample,
            "detector_version": self.detector_version,
            "name_hint": self.name_hint,
            "context_hits": self.context_hits,
            "route": self.route.value,
        }


@dataclass
class _Tally:
    candidate_rows: int = 0
    accepted_rows: int = 0
    accepted: int = 0
    rejected: int = 0
    legacy: int = 0
    legacy_rows: int = 0
    context_rows: int = 0
    masked_sample: str | None = None


def _scan_cell(
    text: str, detector: RegexDetector, tally: _Tally, *, keep_masked_sample: bool
) -> None:
    """Detect, validate and (once) mask candidates in one cell, updating ``tally``."""
    had_candidate = had_accepted = had_current = had_context = False
    for match in detector.pattern.finditer(text):
        had_candidate = True
        candidate = match.group()
        status = validate(detector.category, candidate)
        if status is ValidationStatus.INVALID:
            tally.rejected += 1
            continue
        had_accepted = True
        tally.accepted += 1
        if status is ValidationStatus.LEGACY:
            tally.legacy += 1
        else:
            had_current = True
        if not had_context:
            had_context = has_context(text, match.start(), match.end(), detector.category)
        if keep_masked_sample and tally.masked_sample is None:
            tally.masked_sample = mask_value(detector.category, candidate)
    tally.candidate_rows += had_candidate
    tally.accepted_rows += had_accepted
    tally.legacy_rows += had_accepted and not had_current
    tally.context_rows += had_context


def _finding(
    column: str, category: PIICategory, t: _Tally, sample_size: int, scorer: Scorer
) -> ColumnFinding:
    hint = has_name_hint(column, category)
    stats = FieldStats(
        category=category,
        sample_size=sample_size,
        matches=t.candidate_rows,
        valid=t.accepted_rows,
        name_hint=hint,
        context_hits=t.context_rows,
        legacy=t.legacy_rows,
    )
    return ColumnFinding(
        column=column,
        category=category,
        match_count=t.accepted_rows,
        occurrence_count=t.accepted,
        candidate_count=t.candidate_rows,
        rejected_count=t.rejected,
        sample_size=sample_size,
        confidence=scorer(stats),
        validation_method=VALIDATION_METHODS.get(category),
        masked_sample=t.masked_sample,
        detector_version=detector_version_for(category),
        legacy_count=t.legacy,
        name_hint=hint,
        context_hits=t.context_rows,
    )


def build_findings(
    rows: Iterable[Sequence[Any]],
    columns: Sequence[str],
    *,
    detectors: Sequence[RegexDetector] = DEFAULT_DETECTORS,
    keep_masked_sample: bool = True,
    scorer: Scorer = confidence_score,
) -> list[ColumnFinding]:
    """Detect, validate and mask over sampled rows; return metadata-only findings.

    ``scorer`` turns each field's :class:`FieldStats` into ``confidence``; the default is
    the selected weighted formula. Passing another scorer is meant for evaluation.

    Returns one :class:`ColumnFinding` for every (column, category) with at least one
    regex candidate, including candidates that all failed validation
    (``is_reportable`` is False for those). Results are ordered by column, then by
    detector.

    Raises:
        ValueError: duplicate column names, or a row whose length differs from
            ``columns`` (the message gives the row index only, never values).
    """
    if len(set(columns)) != len(columns):
        raise ValueError("Column names must be unique")
    width = len(columns)
    tallies = [[_Tally() for _ in detectors] for _ in columns]
    sample_size = 0

    for row_index, row in enumerate(rows):
        if len(row) != width:
            raise ValueError(f"Row {row_index} has {len(row)} values, expected {width}")
        sample_size += 1
        for col_index, value in enumerate(row):
            text = cell_to_text(value)
            if text is None:
                continue
            for det_index, detector in enumerate(detectors):
                _scan_cell(
                    text,
                    detector,
                    tallies[col_index][det_index],
                    keep_masked_sample=keep_masked_sample,
                )

    findings = [
        _finding(column, detector.category, t, sample_size, scorer)
        for col_index, column in enumerate(columns)
        for det_index, detector in enumerate(detectors)
        if (t := tallies[col_index][det_index]).candidate_rows
    ]
    logger.debug(
        "Built %d finding(s) over %d row(s) x %d column(s); %d reportable",
        len(findings),
        sample_size,
        width,
        sum(f.is_reportable for f in findings),
    )
    return findings
