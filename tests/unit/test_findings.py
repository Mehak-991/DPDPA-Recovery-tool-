"""Detect → validate → mask pipeline tests. All values are SYNTHETIC."""

import pytest

from agent.classifier.categories import PIICategory
from agent.classifier.findings import (
    ColumnFinding,
    build_findings,
    detector_version_for,
)
from agent.classifier.scoring import FieldStats, Route, confidence_score
from agent.classifier.validators import (
    ValidationStatus,
    gstin_check_character,
    luhn_check_digit,
    verhoeff_check_digit,
)

AADHAAR = "73918264051" + verhoeff_check_digit("73918264051")
AADHAAR_BAD = AADHAAR[:-1] + str((int(AADHAAR[-1]) + 1) % 10)
CARD = "527391846205173" + luhn_check_digit("527391846205173")
CARD_BAD = CARD[:-1] + str((int(CARD[-1]) + 1) % 10)
GSTIN = "29ZQXPS7391K1Z" + gstin_check_character("29ZQXPS7391K1Z")


def by_key(findings: list[ColumnFinding]) -> dict[tuple[str, PIICategory], ColumnFinding]:
    return {(f.column, f.category): f for f in findings}


def test_checksum_categories_count_only_valid_matches() -> None:
    rows = [(AADHAAR, CARD), (AADHAAR_BAD, CARD_BAD), (AADHAAR, CARD_BAD), (None, None)]
    f = by_key(build_findings(rows, ["aadhaar_no", "card_no"]))

    aadhaar = f[("aadhaar_no", PIICategory.AADHAAR)]
    assert (aadhaar.candidate_count, aadhaar.match_count) == (3, 2)
    assert (aadhaar.occurrence_count, aadhaar.rejected_count) == (2, 1)
    assert aadhaar.sample_size == 4
    assert aadhaar.validation_method == "verhoeff"
    assert aadhaar.validation_status is ValidationStatus.VALID
    assert aadhaar.masked_sample == "XXXXXXXX" + AADHAAR[-4:]
    assert aadhaar.detector_version == "regex-1+verhoeff-1"
    # Scored from field statistics: 3 candidate rows, 2 valid, name hint "aadhaar".
    expected = confidence_score(
        FieldStats(PIICategory.AADHAAR, sample_size=4, matches=3, valid=2, name_hint=True)
    )
    assert aadhaar.confidence == expected
    assert aadhaar.name_hint
    assert aadhaar.route is Route.CONFIRM

    card = f[("card_no", PIICategory.CARD_NUMBER)]
    assert (card.candidate_count, card.match_count, card.rejected_count) == (3, 1, 2)
    assert card.masked_sample == "XXXXXXXXXXXX" + CARD[-4:]


def test_all_candidates_invalid_gives_non_reportable_finding() -> None:
    [finding] = [
        f
        for f in build_findings([(CARD_BAD,), (CARD_BAD,)], ["c"])
        if f.category.value == "card_number"
    ]
    assert not finding.is_reportable
    assert finding.match_count == 0
    assert finding.rejected_count == 2
    assert finding.confidence == 0.0
    assert finding.masked_sample is None  # rejected candidates are never masked or kept
    assert finding.validation_status is ValidationStatus.INVALID


def test_pattern_only_categories_accepted_without_checksum() -> None:
    rows = [("ABCPE1234F",), ("SBIN0001234",), ("test@example.com",)]
    f = by_key(build_findings(rows, ["v"]))
    for category in (PIICategory.PAN, PIICategory.IFSC, PIICategory.EMAIL):
        finding = f[("v", category)]
        assert finding.match_count == 1
        assert finding.validation_method is None
        assert finding.validation_status is ValidationStatus.NOT_APPLICABLE
        assert finding.detector_version == "regex-1"


def test_gstin_validated_and_masked() -> None:
    f = by_key(build_findings([(GSTIN,), (GSTIN[:-1] + "0",)], ["gst"]))
    gst = f[("gst", PIICategory.GSTIN)]
    assert (gst.match_count, gst.rejected_count) == (1, 1)
    assert gst.masked_sample == "29XXXXXXXXXX" + GSTIN[-3:]


def test_legacy_gstin_kept_and_counted_not_rejected() -> None:
    legacy = "28ZQXPS7391K1Z" + gstin_check_character("28ZQXPS7391K1Z")
    rows = [(GSTIN,), (legacy,), (legacy,)]
    gst = by_key(build_findings(rows, ["gst"]))[("gst", PIICategory.GSTIN)]
    assert (gst.match_count, gst.occurrence_count) == (3, 3)
    assert (gst.legacy_count, gst.rejected_count) == (2, 0)
    assert gst.validation_status is ValidationStatus.VALID  # one current GSTIN present
    assert gst.to_payload()["legacy_count"] == 2


def test_column_with_only_legacy_gstins_reports_legacy_status() -> None:
    legacy = "25ZQXPS7391K1Z" + gstin_check_character("25ZQXPS7391K1Z")
    [gst] = build_findings([(legacy,)], ["gst"])
    assert gst.is_reportable
    assert gst.legacy_count == 1
    assert gst.validation_status is ValidationStatus.LEGACY
    assert gst.to_payload()["validation_status"] == "legacy"
    assert gst.masked_sample == "25XXXXXXXXXX" + legacy[-3:]


def test_gstin_code_99_rejected_in_findings() -> None:
    code99 = "99ZQXPS7391K1Z" + gstin_check_character("99ZQXPS7391K1Z")
    [gst] = build_findings([(code99,)], ["gst"])
    assert (gst.match_count, gst.rejected_count, gst.legacy_count) == (0, 1, 0)
    assert gst.masked_sample is None
    assert gst.validation_status is ValidationStatus.INVALID


def test_card_shaped_aadhaar_overlap_reduced_by_checksums() -> None:
    # "4111 1111 1111 1111" has an Aadhaar-shaped prefix; Verhoeff rejects it.
    f = by_key(build_findings([("4111 1111 1111 1111",)], ["c"]))
    assert f[("c", PIICategory.CARD_NUMBER)].match_count == 1
    assert f[("c", PIICategory.AADHAAR)].match_count == 0


def test_occurrences_within_one_cell() -> None:
    cell = f"{CARD} and {CARD_BAD} and {CARD}"
    [card] = [f for f in build_findings([(cell,)], ["notes"]) if f.category.value == "card_number"]
    assert (card.match_count, card.occurrence_count, card.rejected_count) == (1, 2, 1)


def test_masked_sample_can_be_disabled() -> None:
    [finding] = build_findings([("test@example.com",)], ["e"], keep_masked_sample=False)
    assert finding.masked_sample is None
    assert finding.match_count == 1


def test_no_candidates_no_findings() -> None:
    assert build_findings([("hello",), (None,)], ["x"]) == []
    assert build_findings([], ["x"]) == []


def test_payload_contains_only_metadata() -> None:
    [finding] = build_findings([("test@example.com",)], ["email"])
    payload = finding.to_payload()
    assert set(payload) == {
        "column",
        "category",
        "match_count",
        "occurrence_count",
        "candidate_count",
        "rejected_count",
        "legacy_count",
        "sample_size",
        "confidence",
        "validation_method",
        "validation_status",
        "masked_sample",
        "detector_version",
        "name_hint",
        "context_hits",
        "route",
    }
    assert payload["masked_sample"] == "t***@e***.com"
    assert payload["validation_status"] == "not_applicable"


def test_row_width_mismatch_rejected() -> None:
    with pytest.raises(ValueError, match="Row 0 has 1 values, expected 2"):
        build_findings([("x",)], ["a", "b"])
    with pytest.raises(ValueError, match="unique"):
        build_findings([], ["a", "a"])


@pytest.mark.parametrize(
    ("category", "expected"),
    [
        (PIICategory.AADHAAR, "regex-1+verhoeff-1"),
        (PIICategory.CARD_NUMBER, "regex-1+luhn-1"),
        (PIICategory.GSTIN, "regex-1+gstin-mod36-1"),
        (PIICategory.EMAIL, "regex-1"),
    ],
)
def test_detector_version_records_validation(category: PIICategory, expected: str) -> None:
    assert detector_version_for(category) == expected
    assert len(expected) <= 50  # findings.detector_version is VARCHAR(50)


def test_confidence_is_scored_and_routed_for_every_finding() -> None:
    rows = [("ABCPE1234F test@example.com SBIN0001234 9876543210",), (None,)]
    for finding in build_findings(rows, ["blob"]):
        assert 0.0 <= finding.confidence <= 1.0
        assert finding.route.value == finding.to_payload()["route"]
