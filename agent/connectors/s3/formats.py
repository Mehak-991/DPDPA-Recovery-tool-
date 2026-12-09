"""Parse bounded object content (CSV / JSON / JSON Lines / TXT) into columns and rows.

Pure functions: bytes in, :class:`ParsedContent` out. Nothing is logged, and no value
ever appears in ``columns`` or ``notes``:

* **CSV headers** are only used as column names if they look like names. If any header
  cell looks like a value (see :func:`looks_like_value`), the file is treated as
  headerless (``column_1`` …) and that first row is kept as data.
* **JSON field paths** replace any key segment that looks like a value with ``*`` (for
  example a document keyed by phone number gives ``*.email``).

When the byte limit cut the object (``cap_hit``):

* CSV / JSON Lines / TXT keep only the complete records before the last newline
  (status ``partial``);
* a single JSON document cannot be parsed safely from a prefix, so it gives no rows and
  status ``truncated_unparseable``. Incomplete JSON is never used as data.
"""

import codecs
import csv
import io
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any, Final

from agent.classifier.detectors import DEFAULT_DETECTORS
from agent.connectors.s3.models import ObjectFormat, ParseStatus

EXTENSION_FORMATS: Final[dict[str, ObjectFormat]] = {
    "csv": ObjectFormat.CSV,
    "json": ObjectFormat.JSON,
    "jsonl": ObjectFormat.JSON_LINES,
    "ndjson": ObjectFormat.JSON_LINES,
    "txt": ObjectFormat.TEXT,
}
MAX_COLUMNS: Final = 256
MAX_JSON_DEPTH: Final = 8
MAX_NAME_CHARS: Final = 128
SNIFF_CHARS: Final = 64 * 1024


def format_for_extension(extension: str) -> ObjectFormat:
    return EXTENSION_FORMATS.get(extension.lower(), ObjectFormat.UNSUPPORTED)


@dataclass(frozen=True, slots=True)
class ParsedContent:
    status: ParseStatus
    columns: tuple[str, ...] = ()
    rows: list[tuple[Any, ...]] = field(default_factory=list, repr=False)
    row_cap_hit: bool = False
    decode_errors: bool = False
    notes: tuple[str, ...] = ()
    format: ObjectFormat | None = None
    """Set when the parser detected a different format (e.g. JSON Lines in ``.json``)."""


# --------------------------------------------------------------------------- helpers


def decode(data: bytes, *, cap_hit: bool) -> tuple[str, bool]:
    """UTF-8 decode (BOM stripped). A multi-byte character cut by the byte limit is
    dropped rather than replaced. Returns ``(text, had_invalid_bytes)``."""
    decoder = codecs.getincrementaldecoder("utf-8-sig")(errors="replace")
    text = decoder.decode(data, final=not cap_hit)
    return text, "�" in text


def _complete_lines(text: str, cap_hit: bool) -> str:
    """Drop the trailing partial line when the content was cut."""
    if not cap_hit:
        return text
    cut = max(text.rfind("\n"), text.rfind("\r"))
    return text[: cut + 1] if cut >= 0 else ""


_DIGIT_RUN = re.compile(r"\d{4,}", re.ASCII)
_UPPER_CODE = re.compile(r"[A-Z0-9]{8,}", re.ASCII)


def looks_like_value(name: str) -> bool:
    """True if a would-be column name / key looks like data rather than a name.

    Deliberately broad, because a false "value" only renames a column (``column_3`` or
    ``*``), while a false "name" would put a value into schema output. Value-like if:
    at least half digits; contains ``@``; contains 4+ consecutive digits; is an
    upper-case letters-and-digits code of 8+ characters (PAN/IFSC-like, even when
    malformed); or matches any personal-data detector.
    """
    stripped = name.strip()
    if not stripped:
        return False
    digits = sum(ch.isdigit() for ch in stripped)
    if digits * 2 >= len(stripped) or "@" in stripped or _DIGIT_RUN.search(stripped):
        return True
    if digits and _UPPER_CODE.fullmatch(stripped):
        return True
    return any(d.search(stripped) for d in DEFAULT_DETECTORS)


def _safe_names(names: list[str]) -> tuple[str, ...]:
    """Trim, fill blanks and de-duplicate column names."""
    out: list[str] = []
    seen: dict[str, int] = {}
    for index, raw in enumerate(names, start=1):
        name = raw.strip()[:MAX_NAME_CHARS] or f"column_{index}"
        count = seen.get(name, 0) + 1
        seen[name] = count
        out.append(name if count == 1 else f"{name}_{count}")
    return tuple(out)


# --------------------------------------------------------------------------- CSV


def parse_csv(text: str, *, cap_hit: bool, max_rows: int) -> ParsedContent:
    body = _complete_lines(text, cap_hit)
    if not body.strip():
        status = ParseStatus.PARTIAL if cap_hit and text else ParseStatus.EMPTY
        return ParsedContent(
            status,
            notes=("no complete CSV record within the byte limit",)
            if status is ParseStatus.PARTIAL
            else (),
        )
    try:
        dialect: type[csv.Dialect] | csv.Dialect = csv.Sniffer().sniff(
            body[:SNIFF_CHARS], delimiters=",;\t|"
        )
    except csv.Error:
        dialect = csv.excel
    reader = csv.reader(io.StringIO(body, newline=""), dialect, strict=True)

    records: list[list[str]] = []
    notes: list[str] = []
    malformed = False
    try:
        for record in reader:
            if not record or all(not c.strip() for c in record):
                continue
            records.append(record)
            if len(records) > max_rows + 1:  # header + max_rows rows + one to detect the cap
                break
    except csv.Error:
        if cap_hit:
            notes.append("last CSV record was incomplete at the byte limit and was ignored")
        else:
            malformed = True
            notes.append("CSV could not be fully parsed; records before the error were kept")

    if not records:
        return ParsedContent(
            ParseStatus.MALFORMED if malformed else ParseStatus.EMPTY, notes=tuple(notes)
        )

    first = records[0]
    if len(first) > MAX_COLUMNS:
        notes.append(f"only the first {MAX_COLUMNS} columns were kept")
    if any(looks_like_value(cell) for cell in first):
        width = min(max(len(r) for r in records), MAX_COLUMNS)
        columns = tuple(f"column_{i}" for i in range(1, width + 1))
        data = records
        notes.append("no header row detected; columns are numbered")
    else:
        columns = _safe_names(first[:MAX_COLUMNS])
        data = records[1:]

    row_cap_hit = len(data) > max_rows
    data = data[:max_rows]
    width = len(columns)
    ragged = sum(1 for r in data if len(r) != width)
    if ragged:
        notes.append(f"{ragged} CSV row(s) had a different column count")
    rows = [tuple((r + [""] * width)[:width]) for r in data]

    if malformed:
        status = ParseStatus.MALFORMED
    elif cap_hit:
        status = ParseStatus.PARTIAL
    else:
        status = ParseStatus.OK
    return ParsedContent(status, columns, rows, row_cap_hit, notes=tuple(notes))


# --------------------------------------------------------------------------- JSON


def _flatten(value: Any, path: str, out: dict[str, Any], depth: int) -> None:
    if isinstance(value, dict):
        if depth >= MAX_JSON_DEPTH:
            _put(out, path or "value", json.dumps(value, ensure_ascii=False, default=str))
            return
        for raw_key, child in value.items():
            key = "*" if looks_like_value(str(raw_key)) else str(raw_key)[:MAX_NAME_CHARS]
            _flatten(child, f"{path}.{key}" if path else key, out, depth + 1)
    elif isinstance(value, list):
        if depth >= MAX_JSON_DEPTH:
            _put(out, path or "value", json.dumps(value, ensure_ascii=False, default=str))
            return
        for item in value:
            _flatten(item, f"{path}[]" if path else "[]", out, depth + 1)
    else:
        _put(out, path or "value", value)


def _put(out: dict[str, Any], path: str, value: Any) -> None:
    if path in out:
        existing = out[path]
        out[path] = [*existing, value] if isinstance(existing, list) else [existing, value]
    else:
        out[path] = value


def _records_to_rows(
    records: list[Any], max_rows: int
) -> tuple[tuple[str, ...], list[tuple[Any, ...]], bool, list[str]]:
    flat: list[dict[str, Any]] = []
    for record in records[:max_rows]:
        out: dict[str, Any] = {}
        _flatten(record, "", out, 0)
        flat.append(out)
    columns: list[str] = []
    seen: set[str] = set()
    for record in flat:
        for path in record:
            if path not in seen:
                seen.add(path)
                columns.append(path)
    notes: list[str] = []
    if len(columns) > MAX_COLUMNS:
        notes.append(f"only the first {MAX_COLUMNS} JSON field paths were kept")
        columns = columns[:MAX_COLUMNS]
    rows = [tuple(r.get(c) for c in columns) for r in flat]
    return tuple(columns), rows, len(records) > max_rows, notes


def _iter_json_lines(text: str) -> Iterator[tuple[bool, Any]]:
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            yield True, json.loads(line)
        except json.JSONDecodeError:
            yield False, None


def parse_json_lines(text: str, *, cap_hit: bool, max_rows: int) -> ParsedContent:
    body = _complete_lines(text, cap_hit)
    records: list[Any] = []
    bad = 0
    for ok, record in _iter_json_lines(body):
        if ok:
            records.append(record)
            if len(records) > max_rows:
                break
        else:
            bad += 1
    if not records:
        if bad:
            return ParsedContent(
                ParseStatus.MALFORMED, notes=(f"{bad} JSON line(s) could not be parsed",)
            )
        status = ParseStatus.PARTIAL if cap_hit and text.strip() else ParseStatus.EMPTY
        return ParsedContent(status, format=ObjectFormat.JSON_LINES)
    columns, rows, row_cap_hit, notes = _records_to_rows(records, max_rows)
    if bad:
        notes.append(f"{bad} JSON line(s) could not be parsed and were skipped")
    status = ParseStatus.PARTIAL if cap_hit else ParseStatus.OK
    return ParsedContent(
        status, columns, rows, row_cap_hit, notes=tuple(notes), format=ObjectFormat.JSON_LINES
    )


def parse_json(text: str, *, cap_hit: bool, max_rows: int) -> ParsedContent:
    if not text.strip():
        return ParsedContent(ParseStatus.EMPTY)
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        if cap_hit:
            # Could still be JSON Lines, where complete lines are safe to use.
            lines = parse_json_lines(text, cap_hit=True, max_rows=max_rows)
            if lines.rows and not any("could not be parsed" in n for n in lines.notes):
                return lines
            return ParsedContent(
                ParseStatus.TRUNCATED_UNPARSEABLE,
                notes=("JSON document exceeds the byte limit; a truncated document is not parsed",),
            )
        lines = parse_json_lines(text, cap_hit=False, max_rows=max_rows)
        if lines.rows and lines.status is ParseStatus.OK and not lines.notes:
            return lines
        return ParsedContent(ParseStatus.MALFORMED, notes=("content is not valid JSON",))
    records = document if isinstance(document, list) else [document]
    columns, rows, row_cap_hit, notes = _records_to_rows(records, max_rows)
    return ParsedContent(ParseStatus.OK, columns, rows, row_cap_hit, notes=tuple(notes))


# --------------------------------------------------------------------------- TXT


def parse_text(text: str, *, cap_hit: bool, max_rows: int) -> ParsedContent:
    body = _complete_lines(text, cap_hit)
    lines = [line for line in body.splitlines() if line.strip()]
    if not lines:
        status = ParseStatus.PARTIAL if cap_hit and text.strip() else ParseStatus.EMPTY
        return ParsedContent(status, ("line",))
    row_cap_hit = len(lines) > max_rows
    rows = [(line,) for line in lines[:max_rows]]
    return ParsedContent(
        ParseStatus.PARTIAL if cap_hit else ParseStatus.OK, ("line",), rows, row_cap_hit
    )


# --------------------------------------------------------------------------- dispatch


def parse_content(fmt: ObjectFormat, data: bytes, *, cap_hit: bool, max_rows: int) -> ParsedContent:
    """Parse ``data`` (already limited to the byte cap) in format ``fmt``."""
    if fmt is ObjectFormat.UNSUPPORTED:
        return ParsedContent(ParseStatus.UNSUPPORTED)
    text, decode_errors = decode(data, cap_hit=cap_hit)
    parser = {
        ObjectFormat.CSV: parse_csv,
        ObjectFormat.JSON: parse_json,
        ObjectFormat.JSON_LINES: parse_json_lines,
        ObjectFormat.TEXT: parse_text,
    }[fmt]
    parsed = parser(text, cap_hit=cap_hit, max_rows=max_rows)
    if decode_errors:
        return ParsedContent(
            parsed.status,
            parsed.columns,
            parsed.rows,
            parsed.row_cap_hit,
            True,
            (*parsed.notes, "some bytes were not valid UTF-8 and were replaced"),
            parsed.format,
        )
    return parsed
