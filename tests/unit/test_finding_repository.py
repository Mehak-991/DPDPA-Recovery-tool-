"""FindingRecord / masked-sample guard tests. No database required. Data is SYNTHETIC."""

from typing import Any

import pytest

from backend.store.finding_repository import FindingRecord, UnsafeFindingError, looks_masked


def payload(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "column": "email",
        "category": "email",
        "match_count": 9,
        "occurrence_count": 12,
        "sample_size": 10,
        "confidence": 0.9,
        "validation_status": "not_applicable",
        "masked_sample": "t***@e***.com",
        "detector_version": "regex-1",
    }
    base.update(overrides)
    return base


def test_from_payload_reads_allow_listed_fields_only() -> None:
    record = FindingRecord.from_payload(payload(raw_value="should-be-ignored"))
    assert record == FindingRecord(
        category="email",
        match_count=9,
        sample_size=10,
        confidence=0.9,
        detector_version="regex-1",
        masked_sample="t***@e***.com",
    )
    assert "should-be-ignored" not in repr(record)


def test_masked_sample_can_be_dropped() -> None:
    assert FindingRecord.from_payload(payload(), store_masked_sample=False).masked_sample is None


def test_missing_field() -> None:
    data = payload()
    del data["confidence"]
    with pytest.raises(UnsafeFindingError, match="missing field 'confidence'"):
        FindingRecord.from_payload(data)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"category": "Email"}, "category"),
        ({"category": "email; drop"}, "category"),
        ({"match_count": -1}, "match_count"),
        ({"match_count": True}, "match_count"),
        ({"sample_size": "10"}, "sample_size"),
        ({"match_count": 11}, "exceed"),
        ({"confidence": 1.5}, "confidence"),
        ({"confidence": "high"}, "confidence"),
        ({"detector_version": "x" * 51}, "detector_version"),
        ({"detector_version": "v1 <script>"}, "detector_version"),
    ],
)
def test_invalid_metadata_rejected(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(UnsafeFindingError, match=message):
        FindingRecord.from_payload(payload(**overrides))


@pytest.mark.parametrize(
    "sample",
    [
        "XXXXXXXX0512",
        "XXXXXXXXXXXX1111",
        "XXXXXX3210",
        "XXXXXX234F",
        "27XXXXXXXXXX1Z5",
        "SBIN0XXXXXX",
        "t***@e***.com",
    ],
)
def test_masked_samples_accepted(sample: str) -> None:
    assert looks_masked(sample)


@pytest.mark.parametrize(
    "sample",
    [
        "739182640512",  # raw Aadhaar
        "7391 8264 0512",
        "4111-1111-1111-1111",
        "+91 9876543210",
        "ABCPE1234F",  # raw PAN: no mask characters
        "27ABCPE1234F1Z5",
        "SBIN0001234",
        "test.user@example.com",
        "te***@e***.com",  # two visible local-part characters
        "XXX1234567",  # too many digits
        "",
        "X" * 65,
    ],
)
def test_unmasked_samples_rejected_without_echoing(sample: str) -> None:
    assert not looks_masked(sample)
    if not sample:
        return
    with pytest.raises(UnsafeFindingError) as exc_info:
        FindingRecord.from_payload(payload(masked_sample=sample))
    assert sample not in str(exc_info.value)
    assert sample not in repr(exc_info.value)
