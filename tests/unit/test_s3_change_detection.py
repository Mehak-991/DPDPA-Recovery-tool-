"""Incremental-scan decision tests (pure, no AWS)."""

from datetime import UTC, datetime, timedelta, timezone

import pytest

from agent.connectors.s3 import (
    ChangeDecision,
    ObjectVersion,
    S3ObjectAsset,
    decide,
    plan_incremental_scan,
    snapshot_from_dict,
    snapshot_of,
    snapshot_to_dict,
)
from agent.connectors.s3.change_detection import normalize_etag, normalize_timestamp

T0 = datetime(2026, 12, 1, 10, 30, 0, tzinfo=UTC)
IST = timezone(timedelta(hours=5, minutes=30))


def asset(key: str, etag: str | None = '"abc123"', ts: datetime | None = T0) -> S3ObjectAsset:
    return S3ObjectAsset("synthetic-bucket", key, 10, normalize_etag(etag), ts)


def v(etag: str | None = "abc123", ts: object = T0) -> ObjectVersion:
    return ObjectVersion.of(etag, ts)


def test_new_object_when_no_previous() -> None:
    assert decide(None, v()) is ChangeDecision.NEW


def test_missing_previous_metadata_treated_as_new() -> None:
    assert decide(ObjectVersion(None, None), v()) is ChangeDecision.NEW


def test_etag_change_triggers_rescan() -> None:
    assert decide(v("abc123"), v("def456")) is ChangeDecision.ETAG_CHANGED


def test_last_modified_change_triggers_rescan() -> None:
    later = T0 + timedelta(seconds=1)
    assert decide(v(ts=T0), v(ts=later)) is ChangeDecision.MODIFIED


def test_unchanged_is_skipped() -> None:
    d = decide(v(), v())
    assert d is ChangeDecision.UNCHANGED
    assert not d.needs_scan


def test_etag_compared_as_opaque_string() -> None:
    # Quotes and whitespace are formatting; multipart ETags ("...-3") are not MD5s.
    assert decide(v('"abc-3"'), v(" abc-3 ")) is ChangeDecision.UNCHANGED
    assert decide(v("abc-3"), v("abc-4")) is ChangeDecision.ETAG_CHANGED


def test_partial_previous_metadata_forces_rescan() -> None:
    assert decide(ObjectVersion("abc123", None), v()) is ChangeDecision.INCOMPLETE
    assert decide(ObjectVersion(None, T0), v()) is ChangeDecision.INCOMPLETE


def test_timestamps_are_normalised_to_utc_seconds() -> None:
    same_instant_ist = T0.astimezone(IST)
    with_micros = T0.replace(microsecond=987654)
    assert decide(v(ts=T0), v(ts=same_instant_ist)) is ChangeDecision.UNCHANGED
    assert decide(v(ts=T0), v(ts=with_micros)) is ChangeDecision.UNCHANGED
    assert decide(v(ts=T0), v(ts="2026-12-01T10:30:00Z")) is ChangeDecision.UNCHANGED
    assert decide(v(ts=T0), v(ts=T0.replace(tzinfo=None))) is ChangeDecision.UNCHANGED  # naive=UTC


@pytest.mark.parametrize("bad", ["not a date", 12345, None])
def test_unparseable_timestamp_is_missing(bad: object) -> None:
    assert normalize_timestamp(bad) is None


@pytest.mark.parametrize("bad", [None, "", '""', "  ", 42])
def test_empty_etag_is_missing(bad: object) -> None:
    assert normalize_etag(bad) is None


def test_normalized_timestamp_is_timezone_aware() -> None:
    ts = normalize_timestamp(datetime(2026, 1, 1, 0, 0, 0))
    assert ts is not None and ts.tzinfo is not None and ts.utcoffset() == timedelta(0)


def test_plan_incremental_scan() -> None:
    previous = {
        "same.csv": v(),
        "etag.csv": v("old"),
        "time.csv": v(ts=T0 - timedelta(days=1)),
        "gone.csv": v(),
        "broken.csv": ObjectVersion(None, None),
    }
    current = [
        asset("same.csv"),
        asset("etag.csv"),
        asset("time.csv"),
        asset("new.csv"),
        asset("broken.csv"),
    ]
    plan = plan_incremental_scan(previous, current)
    decisions = {a.key: d for a, d in plan.decisions}
    assert decisions == {
        "same.csv": ChangeDecision.UNCHANGED,
        "etag.csv": ChangeDecision.ETAG_CHANGED,
        "time.csv": ChangeDecision.MODIFIED,
        "new.csv": ChangeDecision.NEW,
        "broken.csv": ChangeDecision.NEW,
    }
    assert {a.key for a in plan.to_scan} == {"etag.csv", "time.csv", "new.csv", "broken.csv"}
    assert [a.key for a in plan.skipped] == ["same.csv"]
    assert plan.removed_keys == ["gone.csv"]
    assert plan.counts()["removed"] == 1 and plan.counts()["unchanged"] == 1
    assert "same.csv" not in repr(plan)


def test_first_scan_without_snapshot() -> None:
    plan = plan_incremental_scan(None, [asset("a.csv"), asset("b.csv")])
    assert len(plan.to_scan) == 2


def test_snapshot_round_trip_is_stable() -> None:
    assets = [asset("a.csv"), asset("b.json", etag='"x-2"', ts=T0.astimezone(IST))]
    snap = snapshot_of(assets)
    restored = snapshot_from_dict(snapshot_to_dict(snap))
    assert restored == snap
    # A second scan with identical metadata skips everything.
    assert plan_incremental_scan(restored, assets).to_scan == []


def test_malformed_snapshot_entries_rescan() -> None:
    restored = snapshot_from_dict({"a.csv": "garbage", "b.csv": {"etag": None}})
    plan = plan_incremental_scan(restored, [asset("a.csv"), asset("b.csv")])
    assert all(d is ChangeDecision.NEW for _, d in plan.decisions)
