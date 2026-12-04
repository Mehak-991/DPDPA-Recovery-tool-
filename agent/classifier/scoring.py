"""Field-level confidence scoring and confirm / review / drop routing.

Input is :class:`FieldStats`, one per (field, category), following the Developer
Guide's FieldStats concept: ``sample_size``, ``matches``, ``valid``, ``name_hint`` and
``context_hits`` (plus ``legacy``, for GSTIN legacy state codes).

Initial formula (deterministic and documented; **the weights are not calibrated**)::

    if sample_size == 0 or valid == 0:          score = 0.0
    validity   = (valid - 0.25 * legacy) / matches        # share of candidates accepted
    prevalence = min(1, (valid / sample_size) / 0.5)       # saturates at 50% of rows
    context    = context_hits / valid
    score = EVIDENCE_WEIGHT[category] * validity
          + 0.15 * prevalence
          + 0.20 * name_hint
          + 0.15 * context
    score = round(clamp(score, 0, 1), 4)

Rationale:

* **Evidence** is the strongest signal, and is weighted by how specific the category's
  check is. Checksum-validated Aadhaar and GSTIN, and the tightly structured email, get
  0.55; card (Luhn passes 1 in 10 random numbers) and IFSC 0.45; PAN 0.50; mobile
  (any 10 digits starting 6-9) 0.35. ``validity`` scales it down when most candidates
  fail validation, which is the typical shape of look-alikes (for example, 12-digit
  order numbers where ~10% pass Verhoeff by chance).
* **Prevalence** rewards fields where the category is common, but saturates at 50% so
  that sparse free-text columns are not punished more than necessary.
* **Name hint** and **context** are independent, non-value evidence.
* Legacy GSTINs count as valid, with a small discount (0.25 of a row) so the distinction
  is preserved without discarding them.

With no hint and no context, an all-valid Aadhaar, GSTIN or email field reaches exactly
0.70 (confirm); PAN 0.65, card and IFSC 0.60 (review); mobile 0.50 (review). A name
hint lifts each of these to confirm.

Routing thresholds come from the Developer Guide and are fixed here: >= 0.70 confirm,
>= 0.40 review, otherwise drop.
"""

import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from agent.classifier.categories import PIICategory

CONFIRM_THRESHOLD: Final = 0.70
REVIEW_THRESHOLD: Final = 0.40

EVIDENCE_WEIGHT: Final[Mapping[PIICategory, float]] = {
    PIICategory.AADHAAR: 0.55,
    PIICategory.GSTIN: 0.55,
    PIICategory.EMAIL: 0.55,
    PIICategory.PAN: 0.50,
    PIICategory.CARD_NUMBER: 0.45,
    PIICategory.IFSC: 0.45,
    PIICategory.INDIAN_MOBILE: 0.35,
}
DEFAULT_EVIDENCE_WEIGHT: Final = 0.35
PREVALENCE_WEIGHT: Final = 0.15
PREVALENCE_SATURATION: Final = 0.5
NAME_HINT_WEIGHT: Final = 0.20
CONTEXT_WEIGHT: Final = 0.15
LEGACY_DISCOUNT: Final = 0.25
SCORE_DECIMALS: Final = 4


class Route(StrEnum):
    CONFIRM = "confirm"
    REVIEW = "review"
    DROP = "drop"


def route(score: float) -> Route:
    """Route a confidence score: >= 0.70 confirm, >= 0.40 review, otherwise drop.

    Raises:
        ValueError: if ``score`` is not a finite number in [0, 1].
    """
    if isinstance(score, bool) or not isinstance(score, int | float) or math.isnan(score):
        raise ValueError("score must be a number in [0, 1]")
    if not 0.0 <= score <= 1.0:
        raise ValueError("score must be a number in [0, 1]")
    if score >= CONFIRM_THRESHOLD:
        return Route.CONFIRM
    if score >= REVIEW_THRESHOLD:
        return Route.REVIEW
    return Route.DROP


@dataclass(frozen=True, slots=True)
class FieldStats:
    """Field-level evidence for one category. Counts are rows of the sample.

    Missing signals default to "no evidence". Inconsistent counts raise ``ValueError``
    (the message names the field, never a data value).
    """

    category: PIICategory
    sample_size: int = 0
    matches: int = 0
    """Rows with at least one regex candidate."""
    valid: int = 0
    """Rows with at least one accepted candidate (validated, or pattern-only category)."""
    name_hint: bool = False
    context_hits: int = 0
    """Valid rows where a category keyword appeared near an accepted match."""
    legacy: int = 0
    """Valid rows whose accepted candidates were all legacy (GSTIN 25/28)."""

    def __post_init__(self) -> None:
        for name in ("sample_size", "matches", "valid", "context_hits", "legacy"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative int")
        if not isinstance(self.name_hint, bool):
            raise ValueError("name_hint must be a bool")
        if self.matches > self.sample_size:
            raise ValueError("matches must not exceed sample_size")
        if self.valid > self.matches:
            raise ValueError("valid must not exceed matches")
        if self.context_hits > self.valid:
            raise ValueError("context_hits must not exceed valid")
        if self.legacy > self.valid:
            raise ValueError("legacy must not exceed valid")


@dataclass(frozen=True, slots=True)
class ScoreBreakdown:
    evidence: float
    prevalence: float
    name_hint: float
    context: float
    score: float

    @property
    def route(self) -> Route:
        return route(self.score)


def score_breakdown(stats: FieldStats) -> ScoreBreakdown:
    """Return each weighted component and the final score for ``stats``."""
    if stats.sample_size == 0 or stats.valid == 0:
        return ScoreBreakdown(0.0, 0.0, 0.0, 0.0, 0.0)
    weight = EVIDENCE_WEIGHT.get(stats.category, DEFAULT_EVIDENCE_WEIGHT)
    validity = (stats.valid - LEGACY_DISCOUNT * stats.legacy) / stats.matches
    evidence = weight * validity
    prevalence = PREVALENCE_WEIGHT * min(
        1.0, (stats.valid / stats.sample_size) / PREVALENCE_SATURATION
    )
    hint = NAME_HINT_WEIGHT if stats.name_hint else 0.0
    context = CONTEXT_WEIGHT * (stats.context_hits / stats.valid)
    total = round(min(1.0, max(0.0, evidence + prevalence + hint + context)), SCORE_DECIMALS)
    return ScoreBreakdown(evidence, prevalence, hint, context, total)


def confidence_score(stats: FieldStats) -> float:
    """Normalised confidence in [0, 1] for ``stats`` (see module docstring)."""
    return score_breakdown(stats).score


# --------------------------------------------------------------------------- guide formula

GUIDE_HIT_RATE_THRESHOLD: Final = 0.05
GUIDE_VALIDATOR_RATE_THRESHOLD: Final = 0.8
GUIDE_HIT_WEIGHT: Final = 0.4
GUIDE_VALIDATOR_WEIGHT: Final = 0.3
GUIDE_NAME_HINT_WEIGHT: Final = 0.2
GUIDE_CONTEXT_WEIGHT: Final = 0.1


def guide_confidence_score(stats: FieldStats) -> float:
    """The Developer Guide's step formula, kept for comparison (not the default).

    Interpretation of the guide's signals with the same :class:`FieldStats`:

    * pattern hit rate = ``matches / sample_size``; +0.4 if > 0.05
    * validator rate   = ``valid / matches``; +0.3 if > 0.8 (categories without a
      checksum accept every candidate, so their rate is 1.0)
    * name hint        = +0.2
    * context hit      = +0.1 if ``context_hits > 0`` (at least one row)

    Empty samples and fields with no candidates score 0.0. The result is in [0, 1].
    """
    if stats.sample_size == 0 or stats.matches == 0:
        return 0.0
    score = 0.0
    if stats.matches / stats.sample_size > GUIDE_HIT_RATE_THRESHOLD:
        score += GUIDE_HIT_WEIGHT
    if stats.valid / stats.matches > GUIDE_VALIDATOR_RATE_THRESHOLD:
        score += GUIDE_VALIDATOR_WEIGHT
    if stats.name_hint:
        score += GUIDE_NAME_HINT_WEIGHT
    if stats.context_hits > 0:
        score += GUIDE_CONTEXT_WEIGHT
    return round(min(1.0, score), SCORE_DECIMALS)


Scorer = Callable[[FieldStats], float]

SCORERS: Final[Mapping[str, Scorer]] = {
    "weighted": confidence_score,
    "guide": guide_confidence_score,
}
"""``weighted`` is the selected default (see docs); ``guide`` is the Developer Guide's."""
