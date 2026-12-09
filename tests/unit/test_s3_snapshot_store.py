"""Durable local snapshot store tests. SYNTHETIC keys only; files live in tmp_path."""

import json
import logging
import os
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest

from agent.connectors.s3 import (
    ChangeDecision,
    LocalSnapshotStore,
    S3ObjectAsset,
    SnapshotStoreError,
    default_snapshot_dir,
)
from agent.connectors.s3 import snapshot_store as store_mod
from tests.unit.s3_stubs import BUCKET, T0, obj, stubbed

PREFIX = "exports/"
SENTINEL_KEYS = [
    "exports/customers/9876543210/kyc-zq7sentinel.csv",
    "exports/aadhaar-7391-8264-0512.json",
    "exports/plain.txt",
]
FORBIDDEN = ("9876543210", "zq7sentinel", "7391-8264", "exports/", "customers", BUCKET)


@pytest.fixture(autouse=True)
def _enable_agent_loggers() -> Iterator[None]:
    for name in list(logging.root.manager.loggerDict):
        if name.startswith("agent"):
            logging.getLogger(name).disabled = False
    yield


def a(key: str, etag: str = "etag-1", ts: object = T0) -> S3ObjectAsset:
    return S3ObjectAsset(BUCKET, key, 10, etag, ts)  # type: ignore[arg-type]


def decisions(plan) -> dict[str, ChangeDecision]:  # type: ignore[no-untyped-def]
    return {asset.key: d for asset, d in plan.decisions}


def all_disk_text(directory: Path) -> str:
    return "\n".join(
        p.name + "\n" + p.read_text(encoding="utf-8", errors="replace")
        for p in directory.rglob("*")
        if p.is_file()
    )


def test_first_run_without_snapshot_scans_everything(tmp_path: Path) -> None:
    store = LocalSnapshotStore(tmp_path)
    assert store.load(BUCKET, PREFIX) is None
    plan = store.plan(BUCKET, PREFIX, [a(k) for k in SENTINEL_KEYS])
    assert set(decisions(plan).values()) == {ChangeDecision.NEW}


def test_incremental_state_survives_restart(tmp_path: Path) -> None:
    assets = [a(k) for k in SENTINEL_KEYS]
    assert LocalSnapshotStore(tmp_path).save(BUCKET, PREFIX, assets) == 3

    restarted = LocalSnapshotStore(tmp_path)  # new instance, same directory
    plan = restarted.plan(BUCKET, PREFIX, assets)
    assert set(decisions(plan).values()) == {ChangeDecision.UNCHANGED}
    assert plan.to_scan == []


def test_changes_after_restart(tmp_path: Path) -> None:
    LocalSnapshotStore(tmp_path).save(BUCKET, PREFIX, [a(k) for k in SENTINEL_KEYS])
    current = [
        a(SENTINEL_KEYS[0]),  # unchanged
        a(SENTINEL_KEYS[1], etag="etag-2"),  # ETag changed
        # SENTINEL_KEYS[2] removed
        a("exports/new.csv"),  # new
    ]
    plan = LocalSnapshotStore(tmp_path).plan(BUCKET, PREFIX, current)
    assert decisions(plan) == {
        SENTINEL_KEYS[0]: ChangeDecision.UNCHANGED,
        SENTINEL_KEYS[1]: ChangeDecision.ETAG_CHANGED,
        "exports/new.csv": ChangeDecision.NEW,
    }
    assert plan.removed_keys == [] and plan.removed_unnamed == 1  # keys are not stored
    assert plan.counts()["removed"] == 1


def test_last_modified_change_after_restart(tmp_path: Path) -> None:
    LocalSnapshotStore(tmp_path).save(BUCKET, PREFIX, [a("exports/x.csv")])
    later = T0 + timedelta(minutes=5)
    plan = LocalSnapshotStore(tmp_path).plan(BUCKET, PREFIX, [a("exports/x.csv", ts=later)])
    assert decisions(plan) == {"exports/x.csv": ChangeDecision.MODIFIED}


def test_disk_contains_no_keys_bucket_or_prefix(tmp_path: Path) -> None:
    LocalSnapshotStore(tmp_path).save(BUCKET, PREFIX, [a(k) for k in SENTINEL_KEYS])
    text = all_disk_text(tmp_path)
    for fragment in FORBIDDEN:
        if fragment in text:
            pytest.fail("snapshot store wrote an identifying fragment to disk", pytrace=False)
    [snapshot] = list(tmp_path.glob("s3-*.json"))
    data = json.loads(snapshot.read_text(encoding="utf-8"))
    assert data["format"] == "dpdpa-s3-snapshot" and data["format_version"] == 1
    assert data["object_count"] == 3
    entry = next(iter(data["objects"].values()))
    assert set(entry) == {"etag", "last_modified"}  # metadata only
    assert entry["last_modified"].endswith("+00:00")


def test_digests_are_keyed_by_a_per_store_secret(tmp_path: Path) -> None:
    one, two = tmp_path / "one", tmp_path / "two"
    LocalSnapshotStore(one).save(BUCKET, PREFIX, [a(SENTINEL_KEYS[0])])
    LocalSnapshotStore(two).save(BUCKET, PREFIX, [a(SENTINEL_KEYS[0])])
    key_one = (one / store_mod.HMAC_KEY_FILE).read_text(encoding="ascii")
    key_two = (two / store_mod.HMAC_KEY_FILE).read_text(encoding="ascii")
    assert key_one != key_two and len(bytes.fromhex(key_one)) == 32
    digests_one = set(json.loads(next(one.glob("s3-*.json")).read_text())["objects"])
    digests_two = set(json.loads(next(two.glob("s3-*.json")).read_text())["objects"])
    assert digests_one.isdisjoint(digests_two)  # not a plain, guessable hash


def test_lost_secret_means_full_rescan(tmp_path: Path) -> None:
    store = LocalSnapshotStore(tmp_path)
    store.save(BUCKET, PREFIX, [a(SENTINEL_KEYS[0])])
    (tmp_path / store_mod.HMAC_KEY_FILE).unlink()
    plan = LocalSnapshotStore(tmp_path).plan(BUCKET, PREFIX, [a(SENTINEL_KEYS[0])])
    assert decisions(plan) == {SENTINEL_KEYS[0]: ChangeDecision.NEW}


@pytest.mark.parametrize(
    "content",
    [
        "{not json",
        "[]",
        json.dumps({"format": "something-else", "format_version": 1}),
        json.dumps({"format": "dpdpa-s3-snapshot", "format_version": 99, "objects": {}}),
    ],
)
def test_corrupt_or_foreign_snapshot_is_ignored_safely(
    tmp_path: Path, content: str, caplog: pytest.LogCaptureFixture
) -> None:
    store = LocalSnapshotStore(tmp_path)
    store.save(BUCKET, PREFIX, [a(SENTINEL_KEYS[0])])
    [snapshot] = list(tmp_path.glob("s3-*.json"))
    snapshot.write_text(content, encoding="utf-8")
    with caplog.at_level(logging.WARNING):
        assert store.load(BUCKET, PREFIX) is None
        plan = store.plan(BUCKET, PREFIX, [a(SENTINEL_KEYS[0])])
    assert decisions(plan) == {SENTINEL_KEYS[0]: ChangeDecision.NEW}
    assert "rescanned" in caplog.text
    assert not any(f in caplog.text for f in FORBIDDEN)


def test_snapshot_for_another_scope_is_rejected(tmp_path: Path) -> None:
    store = LocalSnapshotStore(tmp_path)
    store.save(BUCKET, "other/", [a("other/x.csv")])
    store.save(BUCKET, PREFIX, [a(SENTINEL_KEYS[0])])
    files = sorted(tmp_path.glob("s3-*.json"))
    assert len(files) == 2  # bucket + prefix scopes are isolated
    # Swap the contents: each file now carries the other scope's id.
    texts = [f.read_text(encoding="utf-8") for f in files]
    files[0].write_text(texts[1], encoding="utf-8")
    files[1].write_text(texts[0], encoding="utf-8")
    assert store.load(BUCKET, PREFIX) is None
    assert store.load(BUCKET, "other/") is None


def test_write_is_atomic_and_leaves_no_temp_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = LocalSnapshotStore(tmp_path)
    store.save(BUCKET, PREFIX, [a(SENTINEL_KEYS[0])])
    [snapshot] = list(tmp_path.glob("s3-*.json"))
    before = snapshot.read_text(encoding="utf-8")

    def failing_dump(*args: object, **kwargs: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(store_mod.json, "dump", failing_dump)
    with pytest.raises(SnapshotStoreError) as exc_info:
        store.save(BUCKET, PREFIX, [a(SENTINEL_KEYS[1], etag="etag-9")])
    assert snapshot.read_text(encoding="utf-8") == before  # old snapshot intact
    assert not list(tmp_path.glob(".tmp-*"))
    assert not any(f in str(exc_info.value) for f in FORBIDDEN)


def test_file_permissions(tmp_path: Path) -> None:
    directory = tmp_path / "state"
    LocalSnapshotStore(directory).save(BUCKET, PREFIX, [a(SENTINEL_KEYS[0])])
    files = [directory / store_mod.HMAC_KEY_FILE, *directory.glob("s3-*.json")]
    assert all(f.is_file() for f in files)
    if os.name == "posix":
        assert directory.stat().st_mode & 0o777 == 0o700
        for f in files:
            assert f.stat().st_mode & 0o777 == 0o600
    else:
        # Windows: POSIX modes do not apply; the default location is the per-user
        # %LOCALAPPDATA% profile directory (see test_default_directory_*).
        assert os.name == "nt"


def test_logs_and_repr_contain_no_keys(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    store = LocalSnapshotStore(tmp_path)
    with caplog.at_level(logging.DEBUG):
        store.save(BUCKET, PREFIX, [a(k) for k in SENTINEL_KEYS])
        plan = store.plan(BUCKET, PREFIX, [a(k) for k in SENTINEL_KEYS])
    text = caplog.text + repr(store) + repr(plan) + json.dumps(plan.counts())
    keyish = [f for f in FORBIDDEN if f != BUCKET]
    assert not any(f in text for f in keyish)


def test_default_directory_respects_override_and_platform(tmp_path: Path) -> None:
    override = default_snapshot_dir({"DPDPA_AGENT_STATE_DIR": str(tmp_path)})
    assert override == tmp_path / "s3-snapshots"
    if os.name == "nt":
        local = default_snapshot_dir({"LOCALAPPDATA": str(tmp_path)})
        assert local == tmp_path / "dpdpa-agent" / "s3-snapshots"
    xdg = default_snapshot_dir({"XDG_STATE_HOME": str(tmp_path)})
    if os.name != "nt":
        assert xdg == tmp_path / "dpdpa-agent" / "s3-snapshots"


def test_connector_round_trip_across_restart(tmp_path: Path) -> None:
    listing = {"IsTruncated": False, "Contents": [obj("a.csv"), obj("b.csv")]}
    with stubbed() as (connector, stubber, _):
        stubber.add_response("list_objects_v2", listing)
        first = connector.plan_incremental_scan_from_store(LocalSnapshotStore(tmp_path))
        assert len(first.to_scan) == 2
        connector.save_snapshot(LocalSnapshotStore(tmp_path), first.to_scan)

    changed = {
        "IsTruncated": False,
        "Contents": [obj("a.csv"), obj("b.csv", etag='"etag-2"'), obj("c.csv")],
    }
    with stubbed() as (connector, stubber, _):  # "after restart"
        stubber.add_response("list_objects_v2", changed)
        second = connector.plan_incremental_scan_from_store(LocalSnapshotStore(tmp_path))
    assert decisions(second) == {
        "a.csv": ChangeDecision.UNCHANGED,
        "b.csv": ChangeDecision.ETAG_CHANGED,
        "c.csv": ChangeDecision.NEW,
    }
