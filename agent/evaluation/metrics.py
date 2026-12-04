"""Precision / recall from true positives, false positives and false negatives.

    precision = TP / (TP + FP)
    recall    = TP / (TP + FN)

**Zero denominators:** when TP + FP == 0 (nothing predicted), precision is *undefined*,
and when TP + FN == 0 (nothing to find), recall is *undefined*. Both are returned as
``None`` and rendered as ``n/a``. They are never reported as 0.0 or 1.0, which would
overstate or understate performance on a category the data cannot measure.
"""

from dataclasses import dataclass


def precision(tp: int, fp: int) -> float | None:
    """``tp / (tp + fp)``, or ``None`` if nothing was predicted."""
    _check(tp, fp)
    return None if tp + fp == 0 else tp / (tp + fp)


def recall(tp: int, fn: int) -> float | None:
    """``tp / (tp + fn)``, or ``None`` if there was nothing to find."""
    _check(tp, fn)
    return None if tp + fn == 0 else tp / (tp + fn)


def _check(*counts: int) -> None:
    for c in counts:
        if isinstance(c, bool) or not isinstance(c, int) or c < 0:
            raise ValueError("counts must be non-negative ints")


def format_ratio(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


@dataclass(frozen=True, slots=True)
class Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    def __post_init__(self) -> None:
        _check(self.tp, self.fp, self.fn)

    @property
    def precision(self) -> float | None:
        return precision(self.tp, self.fp)

    @property
    def recall(self) -> float | None:
        return recall(self.tp, self.fn)

    @property
    def detected(self) -> int:
        """Predicted positives (TP + FP)."""
        return self.tp + self.fp

    @property
    def expected(self) -> int:
        """Ground-truth positives (TP + FN)."""
        return self.tp + self.fn
