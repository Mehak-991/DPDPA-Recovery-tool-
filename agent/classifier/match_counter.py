"""Raw per-column match counts over sampled rows.

Runs the regex detectors over each sampled cell and returns **counts only**. No matched
or sampled value is stored in the result, logged, or persisted.

``match_count`` is the number of sampled rows whose cell matched the category at least
once. It is directly comparable with ``sample_size`` (and satisfies the
``findings.match_count <= sample_size`` rule). ``occurrence_count`` is the total number
of candidate matches, which can be larger when a cell holds several values.

Counts are *raw regex* counts: no checksum validation has been applied.
"""

import json
import logging
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Final

from agent.classifier.categories import PIICategory
from agent.classifier.detectors import DEFAULT_DETECTORS, RegexDetector

logger = logging.getLogger(__name__)

MAX_CELL_CHARS: Final = 100_000
"""Longer cell text is truncated before matching, to bound regex work per cell."""


@dataclass(frozen=True, slots=True)
class ColumnMatchCount:
    """Raw match statistics for one (column, category) pair. Contains no values."""

    column: str
    category: PIICategory
    match_count: int
    occurrence_count: int
    sample_size: int
    non_null_count: int

    @property
    def match_ratio(self) -> float:
        """``match_count / sample_size`` (0.0 for an empty sample)."""
        return self.match_count / self.sample_size if self.sample_size else 0.0


def cell_to_text(value: Any) -> str | None:
    """Text form of a sampled cell for matching, or ``None`` if it cannot hold PII text.

    Numbers are included because identifiers such as mobile or Aadhaar numbers are often
    stored in integer columns. ``bool``, dates and other types are skipped.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str):
        text = value
    elif isinstance(value, int | Decimal):
        text = str(value)
    elif isinstance(value, bytes | bytearray | memoryview):
        try:
            text = bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return None
    elif isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False, default=str)
    else:
        return None
    return text[:MAX_CELL_CHARS]


def count_matches(
    rows: Iterable[Sequence[Any]],
    columns: Sequence[str],
    *,
    detectors: Sequence[RegexDetector] = DEFAULT_DETECTORS,
    include_zero: bool = False,
) -> list[ColumnMatchCount]:
    """Count candidate matches per column and category.

    Args:
        rows: Sampled rows; each row's values are positional, aligned with ``columns``.
        columns: Column names, in row order.
        detectors: Detectors to run on every column (default: all seven).
        include_zero: Also return (column, category) pairs with no matches.

    Returns:
        One :class:`ColumnMatchCount` per (column, category), ordered by column then by
        detector order. Pairs with zero matches are omitted unless ``include_zero``.

    Raises:
        ValueError: duplicate column names, or a row whose length differs from
            ``columns`` (the message gives the row index only, never values).
    """
    if len(set(columns)) != len(columns):
        raise ValueError("Column names must be unique")
    width = len(columns)
    n_det = len(detectors)
    matched_rows = [[0] * n_det for _ in range(width)]
    occurrences = [[0] * n_det for _ in range(width)]
    non_null = [0] * width
    sample_size = 0

    for row_index, row in enumerate(rows):
        if len(row) != width:
            raise ValueError(f"Row {row_index} has {len(row)} values, expected {width}")
        sample_size += 1
        for col_index, value in enumerate(row):
            text = cell_to_text(value)
            if text is None:
                continue
            non_null[col_index] += 1
            for det_index, detector in enumerate(detectors):
                hits = detector.count(text)
                if hits:
                    matched_rows[col_index][det_index] += 1
                    occurrences[col_index][det_index] += hits

    results = [
        ColumnMatchCount(
            column=column,
            category=detector.category,
            match_count=matched_rows[c][d],
            occurrence_count=occurrences[c][d],
            sample_size=sample_size,
            non_null_count=non_null[c],
        )
        for c, column in enumerate(columns)
        for d, detector in enumerate(detectors)
        if include_zero or matched_rows[c][d]
    ]
    logger.debug(
        "Counted matches over %d row(s) x %d column(s): %d non-zero pair(s)",
        sample_size,
        width,
        sum(1 for r in results if r.match_count),
    )
    return results
