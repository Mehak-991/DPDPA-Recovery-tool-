"""Regex pattern detector tests. Every value here is SYNTHETIC test data.

Matches are candidates only: checksum validation (Verhoeff / Luhn / GSTIN check
character) is out of scope for these detectors, and some tests pin that down.
"""

import re

import pytest

from agent.classifier.categories import PIICategory
from agent.classifier.detectors import (
    AADHAAR_DETECTOR,
    CARD_NUMBER_DETECTOR,
    DEFAULT_DETECTORS,
    EMAIL_DETECTOR,
    GSTIN_DETECTOR,
    IFSC_DETECTOR,
    INDIAN_MOBILE_DETECTOR,
    PAN_DETECTOR,
    RegexDetector,
)


def values(detector: RegexDetector, text: str) -> list[str]:
    return [m.value for m in detector.find_all(text)]


def assert_exact(detector: RegexDetector, text: str) -> None:
    """``text`` is matched as a whole, exactly once."""
    assert values(detector, text) == [text]
    assert values(detector, f"ref: {text}.") == [text]


def assert_no_match(detector: RegexDetector, text: str) -> None:
    assert values(detector, text) == []
    assert not detector.search(text)


# --------------------------------------------------------------------------- registry


def test_default_registry_has_seven_distinct_categories() -> None:
    assert len(DEFAULT_DETECTORS) == 7
    assert {d.category for d in DEFAULT_DETECTORS} == set(PIICategory)


@pytest.mark.parametrize("detector", DEFAULT_DETECTORS, ids=lambda d: d.category.value)
def test_patterns_are_ascii_only(detector: RegexDetector) -> None:
    assert detector.pattern.flags & re.ASCII


def test_detector_rejects_non_ascii_pattern() -> None:
    with pytest.raises(ValueError, match=r"re\.ASCII"):
        RegexDetector(PIICategory.PAN, re.compile(r"\d+"), "bad")


def test_unicode_digits_are_not_matched() -> None:
    devanagari_mobile = "९८७६५४३२१०"  # Devanagari digits for a 10-digit number
    for detector in DEFAULT_DETECTORS:
        assert_no_match(detector, devanagari_mobile)


def test_match_positions_and_values_are_returned() -> None:
    text = "pan=ABCPE1234F; alt=AAAPZ9999Z"
    matches = PAN_DETECTOR.find_all(text)
    assert [m.span for m in matches] == [(4, 14), (20, 30)]
    assert PAN_DETECTOR.find_spans(text) == [(4, 14), (20, 30)]
    assert [text[s:e] for s, e in PAN_DETECTOR.find_spans(text)] == ["ABCPE1234F", "AAAPZ9999Z"]
    assert all(m.category is PIICategory.PAN for m in matches)
    assert PAN_DETECTOR.count(text) == 2


def test_match_repr_hides_value() -> None:
    match = EMAIL_DETECTOR.find_all("synthetic.user@example.com")[0]
    assert "synthetic.user" not in repr(match)
    assert "example.com" not in repr(match)


# --------------------------------------------------------------------------- Aadhaar


@pytest.mark.parametrize(
    "text",
    [
        "234567890123",
        "2345 6789 0123",
        "2345 67890123",
        "23456789 0123",
        "9999 8888 7777",  # boundary: highest leading digit
        "2000 0000 0000",  # boundary: lowest leading digit
    ],
)
def test_aadhaar_valid(text: str) -> None:
    assert_exact(AADHAAR_DETECTOR, text)


@pytest.mark.parametrize(
    "text",
    [
        "1234 5678 9012",  # leading 1 not allowed
        "0234 5678 9012",  # leading 0 not allowed
        "23456789012",  # 11 digits
        "2345678901234",  # 13 digits
        "2345-6789-0123",  # hyphens are not an Aadhaar separator in this pattern
        "2345  6789 0123",  # double space
        "A23456789012",  # glued to a letter
        "23456789012B",
    ],
)
def test_aadhaar_invalid(text: str) -> None:
    assert_no_match(AADHAAR_DETECTOR, text)


def test_aadhaar_tab_or_newline_separators_are_whitespace() -> None:
    assert values(AADHAAR_DETECTOR, "2345\t6789\n0123") == ["2345\t6789\n0123"]


def test_aadhaar_not_found_inside_longer_number() -> None:
    assert_no_match(AADHAAR_DETECTOR, "order 98234567890123")


def test_aadhaar_regex_does_not_validate_checksum() -> None:
    # Any 12-digit 2-9 leading number matches; Verhoeff validation is a later step.
    assert values(AADHAAR_DETECTOR, "999999999999") == ["999999999999"]


def test_aadhaar_shape_overlaps_spaced_card_prefix() -> None:
    # Known overlap of the Appendix A pattern: the first 12 digits of a space-grouped
    # card number have the Aadhaar shape. Checksums (Day 4) separate the two.
    assert values(AADHAAR_DETECTOR, "4111 1111 1111 1111") == ["4111 1111 1111"]


# --------------------------------------------------------------------------- PAN


@pytest.mark.parametrize("holder_type", list("ABCFGHLJPT"))
def test_pan_valid_for_every_holder_type(holder_type: str) -> None:
    assert_exact(PAN_DETECTOR, f"ABC{holder_type}E1234F")


@pytest.mark.parametrize(
    "text",
    [
        "ABCDE1234F",  # D is not a holder-type code
        "ABCZE1234F",  # Z is not a holder-type code
        "abcpe1234f",  # lower case
        "ABCPE1234",  # too short
        "ABCP1234F",  # too short
        "ABCPE12345",  # digit in last position
        "ABCPE1234FG",  # glued trailing letter
        "1ABCPE1234F",  # glued leading digit
        "ABC PE1234F",
    ],
)
def test_pan_invalid(text: str) -> None:
    assert_no_match(PAN_DETECTOR, text)


def test_pan_not_reported_inside_gstin() -> None:
    assert_no_match(PAN_DETECTOR, "27ABCPE1234F1Z5")


# --------------------------------------------------------------------------- Indian mobile


@pytest.mark.parametrize(
    "text",
    [
        "9876543210",
        "6000000000",  # boundary: lowest leading digit
        "9999999999",
        "+919876543210",
        "+91 9876543210",
        "+91-9876543210",
        "09876543210",
    ],
)
def test_mobile_valid(text: str) -> None:
    assert_exact(INDIAN_MOBILE_DETECTOR, text)


@pytest.mark.parametrize(
    "text",
    [
        "5876543210",  # leading 5 not allowed
        "0587654321",
        "987654321",  # 9 digits
        "98765432101",  # 11 digits
        "919876543210",  # 91 prefix without "+"
        "98765 43210",  # internal space is not supported
        "987654321098",  # inside an Aadhaar-length run
        "4111111111111111",  # card-length run
    ],
)
def test_mobile_invalid(text: str) -> None:
    assert_no_match(INDIAN_MOBILE_DETECTOR, text)


def test_mobile_multiple_in_text() -> None:
    text = "primary 9876543210, alternate +91 8765432109"
    assert values(INDIAN_MOBILE_DETECTOR, text) == ["9876543210", "+91 8765432109"]


# --------------------------------------------------------------------------- Email


@pytest.mark.parametrize(
    "text",
    [
        "user@example.com",
        "first.last+tag@sub.example.co.in",
        "o'brien@example.org",
        "user_name-1@ex-ample.in",
        "x@example.io",  # boundary: 1-char local, 2-letter TLD
        "UPPER.Case@Example.COM",
        "a!#$%&'*+/=?^_`{|}~-b@example.net",  # all RFC 5322 atext symbols
    ],
)
def test_email_valid(text: str) -> None:
    assert_exact(EMAIL_DETECTOR, text)


@pytest.mark.parametrize(
    "text",
    [
        "user@localhost",  # domain without a dot
        "user@example",
        "user@example.c",  # 1-letter TLD
        "user@example.123",  # numeric TLD
        "user.@example.com",  # trailing dot in local part
        ".user@example.com",  # leading dot in local part
        "user..name@example.com",  # consecutive dots
        "user@-example.com",  # label starts with hyphen
        "user@example-.com",  # label ends with hyphen
        "user@@example.com",
        "@example.com",
        "user example.com",
        f"{'a' * 65}@example.com",  # local part longer than 64
    ],
)
def test_email_invalid(text: str) -> None:
    assert_no_match(EMAIL_DETECTOR, text)


def test_email_local_part_boundary_64_chars() -> None:
    assert_exact(EMAIL_DETECTOR, f"{'a' * 64}@example.com")


def test_email_in_sentence_and_angle_brackets() -> None:
    text = "Contact <test.user@example.com>, or test2@example.org."
    assert values(EMAIL_DETECTOR, text) == ["test.user@example.com", "test2@example.org"]


def test_email_does_not_match_partial_tld_glued_to_digits() -> None:
    assert_no_match(EMAIL_DETECTOR, "user@example.com9")


# --------------------------------------------------------------------------- IFSC


@pytest.mark.parametrize("text", ["SBIN0001234", "HDFC0ABC123", "ABCD0000000", "ZZZZ0ZZZZZZ"])
def test_ifsc_valid(text: str) -> None:
    assert_exact(IFSC_DETECTOR, text)


@pytest.mark.parametrize(
    "text",
    [
        "SBIN1001234",  # 5th char must be 0
        "SBINO001234",  # letter O instead of zero
        "sbin0001234",
        "SBI0001234",  # 10 chars
        "SBIN00012345",  # 12 chars
        "SB1N0001234",  # digit in bank code
        "SBIN000123",
        "XSBIN0001234",
    ],
)
def test_ifsc_invalid(text: str) -> None:
    assert_no_match(IFSC_DETECTOR, text)


# --------------------------------------------------------------------------- GSTIN


@pytest.mark.parametrize(
    "text",
    ["27ABCPE1234F1Z5", "07AAACB1234C1ZV", "99ZZZZZ9999Z9ZZ", "01AAAAA0000AAZ0"],
)
def test_gstin_valid(text: str) -> None:
    assert_exact(GSTIN_DETECTOR, text)


@pytest.mark.parametrize(
    "text",
    [
        "27ABCPE1234F0Z5",  # 13th char 0 not allowed
        "27ABCPE1234F1Y5",  # 14th char must be Z
        "27abcpe1234f1z5",
        "2ABCPE1234F1Z5",  # 14 chars
        "27ABCPE1234F1Z5X",  # 16 chars
        "27ABCPE1234F1Z",
        "AAABCPE1234F1Z5",  # state code must be digits
        "27ABCPE1234F1Z-",
    ],
)
def test_gstin_invalid(text: str) -> None:
    assert_no_match(GSTIN_DETECTOR, text)


def test_gstin_regex_does_not_validate_check_character() -> None:
    assert values(GSTIN_DETECTOR, "27ABCPE1234F1ZZ") == ["27ABCPE1234F1ZZ"]


# --------------------------------------------------------------------------- Card number


@pytest.mark.parametrize(
    "text",
    [
        "4111111111111111",  # 16
        "4111 1111 1111 1111",
        "4111-1111-1111-1111",
        "378282246310005",  # 15 (Amex test number)
        "3782 822463 10005",  # Amex grouping
        "4222222222222",  # boundary: 13 digits
        "6011000990139424123",  # boundary: 19 digits
        "4111 1111-1111 1111",  # mixed separators
    ],
)
def test_card_valid(text: str) -> None:
    assert_exact(CARD_NUMBER_DETECTOR, text)


@pytest.mark.parametrize(
    "text",
    [
        "411111111111",  # 12 digits
        "41111111111111111111",  # 20 digits
        "4111  1111 1111 1111",  # double space splits the run
        "4111--1111-1111-1111",
        "4111 1111 1111 1111 2222 3333",  # 24-digit grouped run
        "card4111111111111111",  # glued to letters
        "4111111111111111abc",
        "4111.1111.1111.1111",  # dots are not separators
    ],
)
def test_card_invalid(text: str) -> None:
    assert_no_match(CARD_NUMBER_DETECTOR, text)


def test_card_does_not_extend_into_adjacent_digit_group() -> None:
    # "5 4111-..." is ambiguous; the detector refuses to guess rather than over-match.
    assert_no_match(CARD_NUMBER_DETECTOR, "1Z5 4111-1111-1111-1111")


def test_card_regex_does_not_apply_luhn() -> None:
    # Fails Luhn, still a regex candidate: Luhn validation is a later step.
    assert values(CARD_NUMBER_DETECTOR, "4111111111111112") == ["4111111111111112"]


def test_short_identifiers_are_not_cards() -> None:
    for text in ["9876543210", "+919876543210", "2345 6789 0123", "234567890123"]:
        assert_no_match(CARD_NUMBER_DETECTOR, text)


# --------------------------------------------------------------------------- cross-checks

MIXED = (
    "Name: Test User | Aadhaar 2345 6789 0123 | PAN ABCPE1234F | Mobile +91 9876543210 | "
    "Mail test.user@example.com | IFSC SBIN0001234 | GSTIN 27ABCPE1234F1Z5 | "
    "Card 4111-1111-1111-1111"
)


def test_each_detector_finds_only_its_value_in_mixed_text() -> None:
    assert values(AADHAAR_DETECTOR, MIXED) == ["2345 6789 0123"]
    assert values(PAN_DETECTOR, MIXED) == ["ABCPE1234F"]
    assert values(INDIAN_MOBILE_DETECTOR, MIXED) == ["+91 9876543210"]
    assert values(EMAIL_DETECTOR, MIXED) == ["test.user@example.com"]
    assert values(IFSC_DETECTOR, MIXED) == ["SBIN0001234"]
    assert values(GSTIN_DETECTOR, MIXED) == ["27ABCPE1234F1Z5"]
    assert values(CARD_NUMBER_DETECTOR, MIXED) == ["4111-1111-1111-1111"]


@pytest.mark.parametrize(
    "text",
    [
        "",
        "hello world",
        "2026-12-05 10:30:00",
        "Version 1.2.3.4",
        "INV-2026-000123",
        "lorem ipsum dolor sit amet",
        "192.168.1.100",
        "price 12,345.67",
    ],
)
def test_ordinary_text_matches_nothing(text: str) -> None:
    for detector in DEFAULT_DETECTORS:
        assert_no_match(detector, text)
