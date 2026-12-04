"""Masking tests. All values are SYNTHETIC."""

import pytest

from agent.classifier.categories import PIICategory
from agent.classifier.masking import REDACTED, mask_value
from backend.store.finding_repository import looks_masked

CASES: list[tuple[PIICategory, str, str]] = [
    (PIICategory.AADHAAR, "7391 8264 0512", "XXXXXXXX0512"),
    (PIICategory.AADHAAR, "739182640512", "XXXXXXXX0512"),
    (PIICategory.CARD_NUMBER, "4111 1111 1111 1111", "XXXXXXXXXXXX1111"),
    (PIICategory.CARD_NUMBER, "4111-1111-1111-1111", "XXXXXXXXXXXX1111"),
    (PIICategory.CARD_NUMBER, "378282246310005", "XXXXXXXXXXXX0005"),  # length hidden
    (PIICategory.CARD_NUMBER, "6011000990139424123", "XXXXXXXXXXXX4123"),
    (PIICategory.INDIAN_MOBILE, "9876543210", "XXXXXX3210"),
    (PIICategory.INDIAN_MOBILE, "+91 9876543210", "XXXXXX3210"),
    (PIICategory.INDIAN_MOBILE, "+91-9876543210", "XXXXXX3210"),
    (PIICategory.INDIAN_MOBILE, "09876543210", "XXXXXX3210"),
    (PIICategory.PAN, "ABCPE1234F", "XXXXXX234F"),
    (PIICategory.GSTIN, "27ABCPE1234F1Z5", "27XXXXXXXXXX1Z5"),
    (PIICategory.IFSC, "SBIN0001234", "SBIN0XXXXXX"),
    (PIICategory.EMAIL, "test.user@example.com", "t***@e***.com"),
    (PIICategory.EMAIL, "a+b@sub.example.co.in", "a***@s***.in"),
]


@pytest.mark.parametrize(("category", "raw", "expected"), CASES)
def test_mask_each_category(category: PIICategory, raw: str, expected: str) -> None:
    masked = mask_value(category, raw)
    assert masked == expected
    assert masked != raw
    assert looks_masked(expected)  # accepted by the Core's storage guard


@pytest.mark.parametrize("category", list(PIICategory))
def test_every_category_has_a_masker(category: PIICategory) -> None:
    raw = next(r for c, r, _ in CASES if c is category)
    assert mask_value(category, raw) not in (None, REDACTED)


@pytest.mark.parametrize("category", list(PIICategory))
@pytest.mark.parametrize("empty", [None, "", "   ", "\n"])
def test_null_and_empty_return_none(category: PIICategory, empty: str | None) -> None:
    assert mask_value(category, empty) is None


MALFORMED: list[tuple[PIICategory, str]] = [
    (PIICategory.AADHAAR, "1234 5678 9012"),  # leading 1
    (PIICategory.AADHAAR, "7391 8264 051"),
    (PIICategory.AADHAAR, "7391-8264-0512"),
    (PIICategory.CARD_NUMBER, "4111 1111 111"),  # 11 digits
    (PIICategory.CARD_NUMBER, "4111 1111 1111 111x"),
    (PIICategory.INDIAN_MOBILE, "5876543210"),
    (PIICategory.INDIAN_MOBILE, "98765 43210"),
    (PIICategory.PAN, "ABCDE1234F"),
    (PIICategory.PAN, "abcpe1234f"),
    (PIICategory.GSTIN, "27ABCPE1234F1Y5"),
    (PIICategory.IFSC, "SBIN1001234"),
    (PIICategory.EMAIL, "user@localhost"),
    (PIICategory.EMAIL, "not an email"),
]


@pytest.mark.parametrize(("category", "raw"), MALFORMED)
def test_malformed_values_fully_redacted(category: PIICategory, raw: str) -> None:
    assert mask_value(category, raw) == REDACTED


@pytest.mark.parametrize("raw", [12345678, 9876543210, b"ABCPE1234F", ["x"]])
def test_non_string_input_redacted(raw: object) -> None:
    for category in PIICategory:
        assert mask_value(category, raw) == REDACTED  # type: ignore[arg-type]


def test_unknown_category_redacted() -> None:
    assert mask_value("passport", "Z1234567") == REDACTED  # type: ignore[arg-type]


def test_masked_value_reveals_at_most_four_digits() -> None:
    for category, raw, _ in CASES:
        masked = mask_value(category, raw)
        assert masked is not None
        assert sum(ch.isdigit() for ch in masked) <= 4


def test_mask_output_length_is_fixed_per_category() -> None:
    lengths: dict[PIICategory, set[int]] = {}
    for category, raw, _ in CASES:
        if category is not PIICategory.EMAIL:
            lengths.setdefault(category, set()).add(len(mask_value(category, raw) or ""))
    assert all(len(v) == 1 for v in lengths.values())
