"""Confidence scoring, routing and context-signal tests. All values are SYNTHETIC."""

import math

import pytest

from agent.classifier.categories import PIICategory
from agent.classifier.context import has_context, has_name_hint
from agent.classifier.findings import build_findings
from agent.classifier.scoring import (
    CONFIRM_THRESHOLD,
    EVIDENCE_WEIGHT,
    REVIEW_THRESHOLD,
    SCORERS,
    FieldStats,
    Route,
    confidence_score,
    guide_confidence_score,
    route,
    score_breakdown,
)
from agent.classifier.validators import gstin_check_character, verhoeff_check_digit

A = PIICategory.AADHAAR

# --------------------------------------------------------------------------- routing


def test_thresholds_match_developer_guide() -> None:
    assert (CONFIRM_THRESHOLD, REVIEW_THRESHOLD) == (0.70, 0.40)


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (1.0, Route.CONFIRM),
        (0.70, Route.CONFIRM),
        (0.6999, Route.REVIEW),
        (0.55, Route.REVIEW),
        (0.40, Route.REVIEW),
        (0.3999, Route.DROP),
        (0.0, Route.DROP),
        (1, Route.CONFIRM),
        (0, Route.DROP),
    ],
)
def test_route_boundaries(score: float, expected: Route) -> None:
    assert route(score) is expected


@pytest.mark.parametrize("bad", [-0.01, 1.01, math.nan, math.inf, True, "0.8", None])
def test_route_rejects_out_of_range(bad: object) -> None:
    with pytest.raises(ValueError, match=r"\[0, 1\]"):
        route(bad)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- FieldStats


def test_empty_and_missing_signals_score_zero() -> None:
    assert confidence_score(FieldStats(A)) == 0.0
    assert confidence_score(FieldStats(A, sample_size=100)) == 0.0
    assert confidence_score(FieldStats(A, sample_size=100, matches=40)) == 0.0  # none valid
    assert route(confidence_score(FieldStats(A))) is Route.DROP


def test_name_hint_alone_is_not_evidence() -> None:
    assert confidence_score(FieldStats(A, sample_size=10, name_hint=True)) == 0.0


@pytest.mark.parametrize(
    ("kwargs", "field"),
    [
        ({"sample_size": -1}, "sample_size"),
        ({"sample_size": 5, "matches": 6}, "matches"),
        ({"sample_size": 5, "matches": 2, "valid": 3}, "valid"),
        ({"sample_size": 5, "matches": 3, "valid": 2, "context_hits": 3}, "context_hits"),
        ({"sample_size": 5, "matches": 3, "valid": 2, "legacy": 3}, "legacy"),
        ({"sample_size": True}, "sample_size"),
        ({"sample_size": 2.0}, "sample_size"),
        ({"name_hint": 1}, "name_hint"),
    ],
)
def test_inconsistent_stats_rejected(kwargs: dict[str, object], field: str) -> None:
    with pytest.raises(ValueError, match=field):
        FieldStats(A, **kwargs)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- formula


def test_formula_components() -> None:
    stats = FieldStats(
        A, sample_size=200, matches=50, valid=40, name_hint=True, context_hits=10, legacy=0
    )
    b = score_breakdown(stats)
    assert b.evidence == pytest.approx(0.55 * 40 / 50)
    assert b.prevalence == pytest.approx(0.15 * (40 / 200) / 0.5)
    assert b.name_hint == 0.20
    assert b.context == pytest.approx(0.15 * 10 / 40)
    assert b.score == round(0.44 + 0.06 + 0.20 + 0.0375, 4)
    assert b.route is Route.CONFIRM


@pytest.mark.parametrize(
    ("category", "expected_score", "expected_route"),
    [
        (PIICategory.AADHAAR, 0.70, Route.CONFIRM),
        (PIICategory.GSTIN, 0.70, Route.CONFIRM),
        (PIICategory.EMAIL, 0.70, Route.CONFIRM),
        (PIICategory.PAN, 0.65, Route.REVIEW),
        (PIICategory.CARD_NUMBER, 0.60, Route.REVIEW),
        (PIICategory.IFSC, 0.60, Route.REVIEW),
        (PIICategory.INDIAN_MOBILE, 0.50, Route.REVIEW),
    ],
)
def test_category_specific_scores_for_clean_unhinted_field(
    category: PIICategory, expected_score: float, expected_route: Route
) -> None:
    stats = FieldStats(category, sample_size=100, matches=100, valid=100)
    assert confidence_score(stats) == expected_score
    assert route(confidence_score(stats)) is expected_route


@pytest.mark.parametrize("category", list(PIICategory))
def test_name_hint_lifts_clean_field_to_confirm(category: PIICategory) -> None:
    stats = FieldStats(category, sample_size=100, matches=100, valid=100, name_hint=True)
    assert route(confidence_score(stats)) is Route.CONFIRM


def test_every_category_has_an_evidence_weight() -> None:
    assert set(EVIDENCE_WEIGHT) == set(PIICategory)


def test_chance_checksum_passes_are_dropped() -> None:
    # 12-digit order numbers: every row is a candidate, ~10% pass Verhoeff by chance.
    stats = FieldStats(A, sample_size=300, matches=300, valid=30)
    assert route(confidence_score(stats)) is Route.DROP


def test_sparse_mixed_column_with_context_confirms() -> None:
    without = FieldStats(A, sample_size=300, matches=30, valid=30)
    with_context = FieldStats(A, sample_size=300, matches=30, valid=30, context_hits=30)
    assert route(confidence_score(without)) is Route.REVIEW
    assert route(confidence_score(with_context)) is Route.CONFIRM


def test_score_is_monotonic_in_each_signal() -> None:
    base = {"sample_size": 100, "matches": 50, "valid": 20}
    s0 = confidence_score(FieldStats(A, **base))
    assert confidence_score(FieldStats(A, **{**base, "valid": 30})) > s0
    assert confidence_score(FieldStats(A, **{**base, "context_hits": 10})) > s0
    assert confidence_score(FieldStats(A, **base, name_hint=True)) > s0
    assert confidence_score(FieldStats(A, **{**base, "matches": 80})) < s0


def test_legacy_rows_discounted_but_not_dropped() -> None:
    g = PIICategory.GSTIN
    current = FieldStats(g, sample_size=10, matches=10, valid=10, name_hint=True)
    legacy = FieldStats(g, sample_size=10, matches=10, valid=10, name_hint=True, legacy=10)
    assert confidence_score(legacy) < confidence_score(current)
    assert route(confidence_score(legacy)) is Route.CONFIRM


def test_score_is_clamped_and_deterministic() -> None:
    stats = FieldStats(A, sample_size=10, matches=10, valid=10, name_hint=True, context_hits=10)
    assert confidence_score(stats) == 1.0
    assert all(confidence_score(stats) == 1.0 for _ in range(5))


# --------------------------------------------------------------------------- context


@pytest.mark.parametrize(
    ("column", "category", "expected"),
    [
        ("aadhaar_no", PIICategory.AADHAAR, True),
        ("AadhaarNumber", PIICategory.AADHAAR, True),
        ("customer_uid", PIICategory.AADHAAR, True),
        ("pan", PIICategory.PAN, True),
        ("pan_no", PIICategory.PAN, True),
        ("company", PIICategory.PAN, False),  # substring, not a token
        ("panorama", PIICategory.PAN, False),
        ("mobile_no", PIICategory.INDIAN_MOBILE, True),
        ("phone", PIICategory.INDIAN_MOBILE, True),
        ("email_address", PIICategory.EMAIL, True),
        ("emailid", PIICategory.EMAIL, True),
        ("ifsc_code", PIICategory.IFSC, True),
        ("gstin", PIICategory.GSTIN, True),
        ("gst_no", PIICategory.GSTIN, True),
        ("card_number", PIICategory.CARD_NUMBER, True),
        ("field_1", PIICategory.AADHAAR, False),
        ("order_number", PIICategory.AADHAAR, False),
        ("", PIICategory.EMAIL, False),
    ],
)
def test_name_hint(column: str, category: PIICategory, expected: bool) -> None:
    assert has_name_hint(column, category) is expected


def test_context_window_excludes_match_and_is_bounded() -> None:
    text = "Customer Aadhaar: 2345 6789 0123 verified"
    start = text.index("2345")
    end = start + len("2345 6789 0123")
    assert has_context(text, start, end, A)
    assert not has_context(text, start, end, PIICategory.PAN)

    far = "aadhaar " + "x" * 60 + " 2345 6789 0123"
    start = far.index("2345")
    assert not has_context(far, start, start + 14, A)


def test_findings_carry_name_hint_and_context_hits() -> None:
    aadhaar = "73918264051" + verhoeff_check_digit("73918264051")
    rows = [(f"Aadhaar {aadhaar} on file",), ("no identifiers here",), (f"ref {aadhaar}",)]
    [finding] = [f for f in build_findings(rows, ["remarks"]) if f.category is A]
    assert finding.match_count == 2
    assert finding.context_hits == 1
    assert not finding.name_hint
    payload = finding.to_payload()
    assert (payload["context_hits"], payload["name_hint"]) == (1, False)


def test_invalid_values_never_count_as_valid_in_scoring() -> None:
    good = "73918264051" + verhoeff_check_digit("73918264051")
    bad = good[:-1] + str((int(good[-1]) + 1) % 10)
    [finding] = [f for f in build_findings([(bad,)] * 5, ["aadhaar_no"]) if f.category is A]
    assert (finding.match_count, finding.rejected_count) == (0, 5)
    assert finding.confidence == 0.0
    assert finding.route is Route.DROP


def test_gstin_legacy_routing_preserved() -> None:
    legacy = "28ZQXPS7391K1Z" + gstin_check_character("28ZQXPS7391K1Z")
    current = "29ZQXPS7391K1Z" + gstin_check_character("29ZQXPS7391K1Z")
    [leg] = build_findings([(legacy,)] * 4, ["gstin"])
    [cur] = build_findings([(current,)] * 4, ["gstin"])
    assert leg.validation_status.value == "legacy"
    assert leg.legacy_count == 4
    assert leg.confidence < cur.confidence
    assert leg.route is Route.CONFIRM


# --------------------------------------------------------------------------- guide formula


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({}, 0.0),  # empty sample
        ({"sample_size": 100}, 0.0),  # no candidates
        ({"sample_size": 100, "matches": 100, "valid": 100}, 0.7),  # hit + validator
        ({"sample_size": 100, "matches": 100, "valid": 100, "name_hint": True}, 0.9),
        ({"sample_size": 100, "matches": 100, "valid": 100, "context_hits": 1}, 0.8),
        (
            {
                "sample_size": 100,
                "matches": 100,
                "valid": 100,
                "name_hint": True,
                "context_hits": 5,
            },
            1.0,
        ),
        ({"sample_size": 100, "matches": 100, "valid": 10}, 0.4),  # validation fails
        ({"sample_size": 100, "matches": 5, "valid": 5}, 0.3),  # hit rate exactly 0.05
        ({"sample_size": 100, "matches": 6, "valid": 6}, 0.7),  # hit rate 0.06
        ({"sample_size": 100, "matches": 10, "valid": 8}, 0.4),  # validator rate exactly 0.8
        ({"sample_size": 100, "matches": 10, "valid": 9}, 0.7),  # validator rate 0.9
    ],
)
def test_guide_formula_steps(kwargs: dict[str, object], expected: float) -> None:
    assert guide_confidence_score(FieldStats(A, **kwargs)) == expected  # type: ignore[arg-type]


def test_guide_formula_cannot_drop_frequent_failing_lookalikes() -> None:
    # Documented structural difference: >5% hits always earns 0.4 under the guide.
    order_numbers = FieldStats(A, sample_size=300, matches=300, valid=30)
    assert route(guide_confidence_score(order_numbers)) is Route.REVIEW
    assert route(confidence_score(order_numbers)) is Route.DROP


def test_guide_formula_is_category_agnostic() -> None:
    a = FieldStats(A, sample_size=100, matches=10, valid=10)
    m = FieldStats(PIICategory.INDIAN_MOBILE, sample_size=100, matches=10, valid=10)
    assert guide_confidence_score(a) == guide_confidence_score(m) == 0.7


def test_scorers_registry_and_default() -> None:
    assert SCORERS["weighted"] is confidence_score
    assert SCORERS["guide"] is guide_confidence_score
    rows = [("ABCPE1234F",)] * 10
    [default] = build_findings(rows, ["data_2"])
    [guide] = build_findings(rows, ["data_2"], scorer=guide_confidence_score)
    assert default.confidence == confidence_score(
        FieldStats(PIICategory.PAN, sample_size=10, matches=10, valid=10)
    )
    assert guide.confidence == 0.7
    assert (default.route, guide.route) == (Route.REVIEW, Route.CONFIRM)
