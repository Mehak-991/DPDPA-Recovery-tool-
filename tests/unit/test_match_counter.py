"""Per-column match counting tests. All values are SYNTHETIC test data."""

import logging
from decimal import Decimal

import pytest

from agent.classifier import ColumnMatchCount, PIICategory, count_matches, match_counter
from agent.classifier.detectors import EMAIL_DETECTOR, PAN_DETECTOR
from agent.classifier.match_counter import MAX_CELL_CHARS, cell_to_text

COLUMNS = ("id", "email", "phone", "notes")
ROWS = [
    (1, "test.one@example.com", "9876543210", "PAN ABCPE1234F"),
    (2, "test.two@example.org", "+91 8765432109", None),
    (3, "not-an-email", "12345", "mail test.a@example.com and test.b@example.com"),
    (4, None, 7654321098, "IFSC SBIN0001234"),
]
RAW_VALUES = [
    "test.one@example.com",
    "test.two@example.org",
    "9876543210",
    "8765432109",
    "7654321098",
    "ABCPE1234F",
    "SBIN0001234",
    "test.a@example.com",
]


def _by_key(results: list[ColumnMatchCount]) -> dict[tuple[str, PIICategory], ColumnMatchCount]:
    return {(r.column, r.category): r for r in results}


def test_counts_across_multiple_columns() -> None:
    results = _by_key(count_matches(ROWS, COLUMNS))

    email = results[("email", PIICategory.EMAIL)]
    assert (email.match_count, email.occurrence_count) == (2, 2)
    assert email.sample_size == 4
    assert email.non_null_count == 3

    phone = results[("phone", PIICategory.INDIAN_MOBILE)]
    assert phone.match_count == 3  # includes the integer-typed value in row 4
    assert phone.non_null_count == 4

    notes_email = results[("notes", PIICategory.EMAIL)]
    assert notes_email.match_count == 1  # one row ...
    assert notes_email.occurrence_count == 2  # ... holding two addresses
    assert results[("notes", PIICategory.PAN)].match_count == 1
    assert results[("notes", PIICategory.IFSC)].match_count == 1

    assert not any(column == "id" for column, _ in results)


def test_expected_output_fields() -> None:
    result = count_matches([("test@example.com",)], ["contact"])
    assert result == [
        ColumnMatchCount(
            column="contact",
            category=PIICategory.EMAIL,
            match_count=1,
            occurrence_count=1,
            sample_size=1,
            non_null_count=1,
        )
    ]
    assert result[0].match_ratio == 1.0


def test_results_are_ordered_by_column_then_detector() -> None:
    results = count_matches(ROWS, COLUMNS)
    order = [(r.column, r.category) for r in results]
    assert order == sorted(
        order, key=lambda k: (COLUMNS.index(k[0]), list(PIICategory).index(k[1]))
    )


def test_match_count_never_exceeds_sample_size() -> None:
    rows = [("a@example.com b@example.com c@example.com",)] * 5
    [result] = count_matches(rows, ["blob"])
    assert result.match_count == 5 == result.sample_size
    assert result.occurrence_count == 15


def test_include_zero_reports_every_pair() -> None:
    results = count_matches(ROWS, COLUMNS, include_zero=True)
    assert len(results) == len(COLUMNS) * 7
    assert _by_key(results)[("id", PIICategory.PAN)].match_count == 0


def test_custom_detector_subset() -> None:
    results = count_matches(ROWS, COLUMNS, detectors=[PAN_DETECTOR])
    assert [(r.column, r.category) for r in results] == [("notes", PIICategory.PAN)]


def test_empty_sample() -> None:
    assert count_matches([], COLUMNS) == []
    zeros = count_matches([], ["email"], detectors=[EMAIL_DETECTOR], include_zero=True)
    assert zeros[0].sample_size == 0
    assert zeros[0].match_ratio == 0.0


def test_accepts_any_iterable_of_rows() -> None:
    gen = (r for r in ROWS)
    assert count_matches(gen, COLUMNS) == count_matches(ROWS, COLUMNS)


def test_row_width_mismatch_raises_without_values() -> None:
    with pytest.raises(ValueError, match="Row 1 has 1 values, expected 2") as exc_info:
        count_matches([("a@example.com", "x"), ("secret.user@example.com",)], ["a", "b"])
    assert "secret.user" not in str(exc_info.value)


def test_duplicate_columns_rejected() -> None:
    with pytest.raises(ValueError, match="unique"):
        count_matches([], ["email", "email"])


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, None),
        (True, None),
        ("abc", "abc"),
        (9876543210, "9876543210"),
        (Decimal("9876543210"), "9876543210"),
        (b"test@example.com", "test@example.com"),
        (memoryview(b"abc"), "abc"),
        (b"\xff\xfe\x00", None),  # undecodable binary
        ({"email": "test@example.com"}, '{"email": "test@example.com"}'),
        (3.5, None),
    ],
)
def test_cell_to_text(value: object, expected: str | None) -> None:
    assert cell_to_text(value) == expected


def test_long_cells_are_truncated() -> None:
    text = cell_to_text("x" * (MAX_CELL_CHARS + 50))
    assert text is not None
    assert len(text) == MAX_CELL_CHARS


def test_results_and_logs_contain_no_raw_values(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Alembic's fileConfig (run by the integration fixtures) disables existing loggers.
    monkeypatch.setattr(match_counter.logger, "disabled", False)
    with caplog.at_level(logging.DEBUG):
        results = count_matches(ROWS, COLUMNS, include_zero=True)

    assert caplog.records, "expected the counter to log a summary"
    rendered = caplog.text + repr(results) + str(results)
    for raw in RAW_VALUES:
        assert raw not in rendered
