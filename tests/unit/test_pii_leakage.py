"""Raw-PII leakage tests (no database). All identifiers are SYNTHETIC sentinels.

Every check reports a leak with ``assert_no_leak``, which names the sentinel and the
location but never prints the value, so a failing test cannot itself leak it.
"""

import dataclasses
import json
import logging
from collections.abc import Iterator

import pytest

from agent.classifier.detectors import DEFAULT_DETECTORS
from agent.classifier.findings import build_findings
from agent.classifier.masking import mask_value
from agent.classifier.match_counter import count_matches
from agent.classifier.validators import (
    gstin_check_character,
    luhn_check_digit,
    validate,
    verhoeff_check_digit,
)
from backend.store.finding_repository import FindingRecord, UnsafeFindingError
from tests.pii_sentinels import (
    INVALID_SENTINELS,
    SENTINELS,
    VALID_SENTINELS,
    Sentinel,
    assert_no_leak,
)

COLUMNS = ["id", "identifier", "notes"]


def sentinel_rows() -> list[tuple[object, ...]]:
    """One row per sentinel, plus a free-text column mixing every sentinel."""
    mixed = " | ".join(s.value for s in SENTINELS)
    return [(i, s.value, f"ref {s.value}; {mixed}") for i, s in enumerate(SENTINELS)]


@pytest.fixture(autouse=True)
def enabled_project_loggers() -> Iterator[None]:
    """Alembic's fileConfig (integration fixtures) disables existing loggers; undo that."""
    loggers = [
        logging.getLogger(name)
        for name in list(logging.root.manager.loggerDict)
        if name.startswith(("agent", "backend"))
    ]
    previous = [lg.disabled for lg in loggers]
    for lg in loggers:
        lg.disabled = False
    yield
    for lg, was in zip(loggers, previous, strict=True):
        lg.disabled = was


def test_sentinels_are_well_formed() -> None:
    # Guard the fixtures themselves: valid ones are detected and accepted, invalid ones
    # are either undetectable or fail validation.
    detectors = {d.category: d for d in DEFAULT_DETECTORS}
    for s in VALID_SENTINELS:
        assert detectors[s.category].search(s.value), s.name
        assert validate(s.category, s.value).value != "invalid", s.name
    for s in INVALID_SENTINELS:
        detected = detectors[s.category].search(s.value)
        assert not detected or validate(s.category, s.value).value == "invalid", s.name


def test_findings_serializations_and_logs_contain_no_raw_values(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.DEBUG):
        findings = build_findings(sentinel_rows(), COLUMNS)
        counts = count_matches(sentinel_rows(), COLUMNS, include_zero=True)

    assert findings and caplog.records
    assert_no_leak(caplog.text, "captured logs")
    for finding in findings:
        assert_no_leak(repr(finding), "repr(ColumnFinding)")
        assert_no_leak(str(finding), "str(ColumnFinding)")
        assert_no_leak(json.dumps(finding.to_payload()), "ColumnFinding payload JSON")
        assert_no_leak(json.dumps(dataclasses.asdict(finding), default=str), "asdict")
    assert_no_leak(repr(counts), "repr(ColumnMatchCount list)")


def test_every_valid_sentinel_produces_a_masked_reportable_finding() -> None:
    findings = build_findings(sentinel_rows(), COLUMNS)
    reported = {f.category for f in findings if f.column == "identifier" and f.is_reportable}
    assert {s.category for s in VALID_SENTINELS} <= reported
    for f in findings:
        if f.masked_sample is not None:
            assert sum(ch.isdigit() for ch in f.masked_sample) <= 4


def test_record_built_from_payloads_contains_no_raw_values() -> None:
    for finding in build_findings(sentinel_rows(), COLUMNS):
        if finding.is_reportable:
            record = FindingRecord.from_payload(finding.to_payload())
            assert_no_leak(repr(record), "repr(FindingRecord)")


def test_pattern_match_debug_repr_hides_values() -> None:
    text = " ".join(s.value for s in SENTINELS)
    for detector in DEFAULT_DETECTORS:
        assert_no_leak(repr(detector.find_all(text)), f"repr(PatternMatch) {detector.category}")


@pytest.mark.parametrize("sentinel", SENTINELS, ids=lambda s: s.name)
def test_masking_never_returns_raw_value(sentinel: Sentinel) -> None:
    masked = mask_value(sentinel.category, sentinel.value) or ""
    assert_no_leak(masked, "mask_value output", (sentinel,))


@pytest.mark.parametrize("sentinel", SENTINELS, ids=lambda s: s.name)
def test_storage_guard_rejects_raw_value_without_echoing(sentinel: Sentinel) -> None:
    with pytest.raises(UnsafeFindingError) as exc_info:
        FindingRecord(
            category=sentinel.category.value,
            match_count=1,
            sample_size=1,
            confidence=0.9,
            detector_version="regex-1",
            masked_sample=sentinel.value,
        )
    err = exc_info.value
    assert_no_leak(str(err), "UnsafeFindingError message")
    assert_no_leak(repr(err), "repr(UnsafeFindingError)")
    assert_no_leak(repr(err.args), "UnsafeFindingError args")


def test_exception_messages_from_pipeline_contain_no_raw_values() -> None:
    raw = SENTINELS[0].value
    messages: list[str] = []
    for call in (
        lambda: build_findings([(raw,)], ["a", "b"]),
        lambda: count_matches([(raw, raw, raw)], ["a"]),
        lambda: verhoeff_check_digit(raw),  # contains spaces → ValueError
        lambda: luhn_check_digit(SENTINELS[2].value),  # contains hyphens
        lambda: gstin_check_character(SENTINELS[4].value + "X"),  # wrong length
    ):
        with pytest.raises(ValueError) as exc_info:
            call()
        messages += [str(exc_info.value), repr(exc_info.value)]
    assert_no_leak("\n".join(messages), "exception messages")


@pytest.mark.parametrize("sentinel", INVALID_SENTINELS, ids=lambda s: s.name)
def test_invalid_identifiers_never_masked_into_findings(sentinel: Sentinel) -> None:
    findings = build_findings([(sentinel.value,)], ["v"])
    for f in findings:
        assert f.match_count == 0 or f.category is not sentinel.category
        assert_no_leak(json.dumps(f.to_payload()), "payload of invalid identifier", (sentinel,))


def test_leak_helper_fails_without_printing_value() -> None:
    sentinel = SENTINELS[0]
    with pytest.raises(pytest.fail.Exception) as exc_info:
        assert_no_leak(f"oops {sentinel.value}", "self-test", (sentinel,))
    message = str(exc_info.value)
    assert sentinel.name in message
    for fragment in sentinel.forbidden:
        assert fragment not in message
