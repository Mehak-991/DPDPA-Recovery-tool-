"""S3 object parsing tests (CSV / JSON / JSON Lines / TXT). All content is SYNTHETIC."""

import json

import pytest

from agent.connectors.s3.formats import (
    format_for_extension,
    looks_like_value,
    parse_content,
)
from agent.connectors.s3.models import ObjectFormat, ParseStatus

CSV, JSON, JSONL, TXT = (
    ObjectFormat.CSV,
    ObjectFormat.JSON,
    ObjectFormat.JSON_LINES,
    ObjectFormat.TEXT,
)


def parse(fmt: ObjectFormat, text: str | bytes, *, cap_hit: bool = False, max_rows: int = 1000):  # type: ignore[no-untyped-def]
    data = text.encode("utf-8") if isinstance(text, str) else text
    return parse_content(fmt, data, cap_hit=cap_hit, max_rows=max_rows)


@pytest.mark.parametrize(
    ("ext", "fmt"),
    [
        ("csv", CSV),
        ("CSV", CSV),
        ("json", JSON),
        ("jsonl", JSONL),
        ("ndjson", JSONL),
        ("txt", TXT),
        ("parquet", ObjectFormat.UNSUPPORTED),
        ("pdf", ObjectFormat.UNSUPPORTED),
        ("", ObjectFormat.UNSUPPORTED),
    ],
)
def test_format_for_extension(ext: str, fmt: ObjectFormat) -> None:
    assert format_for_extension(ext) is fmt


def test_unsupported_format_is_not_parsed() -> None:
    assert parse(ObjectFormat.UNSUPPORTED, "anything").status is ParseStatus.UNSUPPORTED


# --------------------------------------------------------------------------- CSV


def test_csv_headers_and_rows() -> None:
    p = parse(CSV, "name,email,mobile\nTest A,a@example.com,9876543210\nTest B,b@example.com,\n")
    assert p.status is ParseStatus.OK
    assert p.columns == ("name", "email", "mobile")
    assert p.rows == [("Test A", "a@example.com", "9876543210"), ("Test B", "b@example.com", "")]


@pytest.mark.parametrize("delimiter", [";", "\t", "|"])
def test_csv_delimiter_sniffing(delimiter: str) -> None:
    text = delimiter.join(["id", "email"]) + "\n" + delimiter.join(["1", "a@example.com"]) + "\n"
    p = parse(CSV, text)
    assert p.columns == ("id", "email")
    assert p.rows == [("1", "a@example.com")]


def test_csv_bom_crlf_blank_and_duplicate_headers() -> None:
    p = parse(CSV, b"\xef\xbb\xbfname,,name\r\nx,y,z\r\n\r\n")
    assert p.columns == ("name", "column_2", "name_2")
    assert p.rows == [("x", "y", "z")]


def test_csv_without_header_row_never_uses_values_as_column_names() -> None:
    # First row is data (contains an email and a number): must not become headers.
    p = parse(CSV, "a@example.com,9876543210\nb@example.com,9123456780\n")
    assert p.columns == ("column_1", "column_2")
    assert len(p.rows) == 2
    assert any("no header row" in n for n in p.notes)
    assert not any("@" in c for c in p.columns)


def test_csv_ragged_rows_padded_and_reported() -> None:
    p = parse(CSV, "a,b,c\n1,2\n1,2,3,4\n")
    assert p.rows == [("1", "2", ""), ("1", "2", "3")]
    assert any("2 CSV row(s) had a different column count" in n for n in p.notes)


def test_csv_malformed_quotes() -> None:
    p = parse(CSV, 'a,b\n1,2\n"3,4\n5,6\n')
    assert p.status is ParseStatus.MALFORMED
    assert p.rows == [("1", "2")]


def test_csv_cap_hit_drops_partial_last_record() -> None:
    p = parse(CSV, "a,b\n1,2\n3,4\n5,", cap_hit=True)
    assert p.status is ParseStatus.PARTIAL
    assert p.rows == [("1", "2"), ("3", "4")]


def test_csv_cap_hit_inside_quoted_field() -> None:
    p = parse(CSV, 'a,b\n1,2\n"multi\nline', cap_hit=True)
    assert p.status is ParseStatus.PARTIAL
    assert p.rows == [("1", "2")]


def test_csv_row_cap() -> None:
    text = "a\n" + "".join(f"{i}x\n" for i in range(50))
    p = parse(CSV, text, max_rows=10)
    assert len(p.rows) == 10
    assert p.row_cap_hit


def test_csv_empty() -> None:
    assert parse(CSV, "").status is ParseStatus.EMPTY
    assert parse(CSV, "\n\n").status is ParseStatus.EMPTY


# --------------------------------------------------------------------------- JSON


def test_json_array_of_objects_with_nested_fields() -> None:
    doc = [
        {"id": 1, "customer": {"email": "a@example.com", "phones": ["9876543210", "9123456780"]}},
        {"id": 2, "customer": {"email": "b@example.com"}, "note": None},
    ]
    p = parse(JSON, json.dumps(doc))
    assert p.status is ParseStatus.OK
    assert p.columns == ("id", "customer.email", "customer.phones[]", "note")
    assert p.rows[0] == (1, "a@example.com", ["9876543210", "9123456780"], None)
    assert p.rows[1] == (2, "b@example.com", None, None)


def test_json_single_object_and_scalar_list() -> None:
    assert parse(JSON, '{"pan": "ABCPE1234F"}').columns == ("pan",)
    p = parse(JSON, '["a@example.com", "b@example.com"]')
    assert p.columns == ("value",)  # each scalar is one record
    assert p.rows == [("a@example.com",), ("b@example.com",)]


def test_json_keys_that_look_like_values_are_masked_in_paths() -> None:
    doc = {"9876543210": {"email": "a@example.com"}, "a@example.com": {"x": 1}}
    p = parse(JSON, json.dumps(doc))
    assert p.columns == ("*.email", "*.x")
    assert not any("987" in c or "@" in c for c in p.columns)


def test_json_lines() -> None:
    p = parse(JSONL, '{"email": "a@example.com"}\n\n{"email": "b@example.com", "id": 2}\n')
    assert p.status is ParseStatus.OK
    assert p.columns == ("email", "id")
    assert len(p.rows) == 2


def test_json_lines_in_json_file_detected() -> None:
    p = parse(JSON, '{"a": 1}\n{"a": 2}\n')
    assert p.status is ParseStatus.OK
    assert p.format is ObjectFormat.JSON_LINES
    assert len(p.rows) == 2


def test_json_lines_bad_lines_skipped_and_reported() -> None:
    p = parse(JSONL, '{"a": 1}\nnot json\n{"a": 3}\n')
    assert len(p.rows) == 2
    assert any("1 JSON line(s) could not be parsed" in n for n in p.notes)


def test_json_truncated_document_is_not_parsed() -> None:
    full = json.dumps([{"email": f"user{i}@example.com"} for i in range(100)])
    p = parse(JSON, full[: len(full) // 2], cap_hit=True)
    assert p.status is ParseStatus.TRUNCATED_UNPARSEABLE
    assert p.rows == [] and p.columns == ()
    assert any("not parsed" in n for n in p.notes)


def test_json_lines_truncated_keeps_complete_lines() -> None:
    text = '{"a": 1}\n{"a": 2}\n{"a": 3'
    p = parse(JSONL, text, cap_hit=True)
    assert p.status is ParseStatus.PARTIAL
    assert [r[0] for r in p.rows] == [1, 2]


def test_json_malformed() -> None:
    p = parse(JSON, '{"a": 1,, }')
    assert p.status is ParseStatus.MALFORMED
    assert p.rows == []


def test_json_row_cap_and_depth_limit() -> None:
    p = parse(JSON, json.dumps([{"a": i} for i in range(20)]), max_rows=5)
    assert len(p.rows) == 5 and p.row_cap_hit
    deep: dict[str, object] = {"v": 1}
    for _ in range(12):
        deep = {"n": deep}
    p = parse(JSON, json.dumps(deep))
    assert len(p.columns) == 1 and p.columns[0].count("n") == 8


# --------------------------------------------------------------------------- TXT


def test_text_lines() -> None:
    p = parse(TXT, "first line\n\nsecond line\r\nthird")
    assert p.status is ParseStatus.OK
    assert p.columns == ("line",)
    assert p.rows == [("first line",), ("second line",), ("third",)]


def test_text_partial_and_empty() -> None:
    p = parse(TXT, "one\ntwo\nthr", cap_hit=True)
    assert p.status is ParseStatus.PARTIAL
    assert p.rows == [("one",), ("two",)]
    assert parse(TXT, "   \n").status is ParseStatus.EMPTY


# --------------------------------------------------------------------------- decoding


def test_multibyte_character_cut_at_cap_is_dropped_not_replaced() -> None:
    data = "name\nप्रिया\n".encode()
    cut = data[: len(data) - 2]  # cuts inside the last multi-byte sequence
    p = parse_content(TXT, cut, cap_hit=True, max_rows=10)
    assert not p.decode_errors


def test_invalid_utf8_reported() -> None:
    p = parse_content(TXT, b"ok line\n\xff\xfe bad\n", cap_hit=False, max_rows=10)
    assert p.decode_errors
    assert any("not valid UTF-8" in n for n in p.notes)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("email", False),
        ("customer_name", False),
        ("a@example.com", True),
        ("9876543210", True),
        ("2026-01-05", True),
        ("ABCPE1234F", True),
        ("QZWDK4826J", True),  # invalid PAN structure, still a value
        ("ZQXB1S7N3TM", True),  # malformed IFSC-like code
        ("user@localhost", True),  # email-like without a dot
        ("revenue_2024", True),  # documented over-masking (4-digit run)
        ("address_line_2", False),
        ("customerId", False),
        ("", False),
    ],
)
def test_looks_like_value(name: str, expected: bool) -> None:
    assert looks_like_value(name) is expected
