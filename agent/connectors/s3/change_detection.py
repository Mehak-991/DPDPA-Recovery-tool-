"""Incremental-scan decisions from previous and current object metadata.

Rules (per object, compared by key):

1. No previous metadata at all → ``NEW`` (scan).
2. ETag differs → ``ETAG_CHANGED`` (rescan).
3. Last-modified differs → ``MODIFIED`` (rescan).
4. Previous metadata exists but lacks a value the current listing has → ``INCOMPLETE``
   (rescan: when in doubt, scan).
5. Both equal → ``UNCHANGED`` (skip).

The ETag is treated as an **opaque change identifier**: only equality is used. It is not
assumed to be an MD5 (multipart and SSE-KMS ETags are not). Quotes and surrounding
whitespace are stripped before comparing.

Timestamps are normalised to timezone-aware UTC and truncated to whole seconds, which
is S3's ``LastModified`` precision. That way a snapshot that round-trips through
JSON/ISO strings, or a store with different sub-second precision, does not trigger
false rescans. A naive datetime is interpreted as UTC.

Snapshots map object keys to versions. Keys are kept because they identify objects, so
snapshots stay inside the agent environment and must not be logged.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from agent.connectors.s3.models import S3ObjectAsset


class ChangeDecision(StrEnum):
    NEW = "new"
    ETAG_CHANGED = "etag_changed"
    MODIFIED = "modified"
    INCOMPLETE = "incomplete_previous_metadata"
    UNCHANGED = "unchanged"

    @property
    def needs_scan(self) -> bool:
        return self is not ChangeDecision.UNCHANGED


def normalize_etag(etag: object) -> str | None:
    """Strip quotes/whitespace; ``None`` for missing or empty values."""
    if not isinstance(etag, str):
        return None
    cleaned = etag.strip().strip('"').strip()
    return cleaned or None


def normalize_timestamp(value: object) -> datetime | None:
    """Timezone-aware UTC datetime truncated to seconds, or ``None``.

    Accepts ``datetime`` (naive → UTC) and ISO-8601 strings (``Z`` suffix allowed).
    Anything unparseable gives ``None`` (treated as missing, which forces a rescan).
    """
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).replace(microsecond=0)


@dataclass(frozen=True, slots=True)
class ObjectVersion:
    etag: str | None
    last_modified: datetime | None

    @classmethod
    def of(cls, etag: object, last_modified: object) -> "ObjectVersion":
        return cls(normalize_etag(etag), normalize_timestamp(last_modified))

    @classmethod
    def from_asset(cls, asset: S3ObjectAsset) -> "ObjectVersion":
        return cls.of(asset.etag, asset.last_modified)

    @property
    def is_empty(self) -> bool:
        return self.etag is None and self.last_modified is None


def decide(previous: ObjectVersion | None, current: ObjectVersion) -> ChangeDecision:
    """Decide whether an object must be (re)scanned. Pure and deterministic."""
    if previous is None or previous.is_empty:
        return ChangeDecision.NEW
    if previous.etag is not None and current.etag is not None and previous.etag != current.etag:
        return ChangeDecision.ETAG_CHANGED
    if (
        previous.last_modified is not None
        and current.last_modified is not None
        and previous.last_modified != current.last_modified
    ):
        return ChangeDecision.MODIFIED
    if (previous.etag is None and current.etag is not None) or (
        previous.last_modified is None and current.last_modified is not None
    ):
        return ChangeDecision.INCOMPLETE
    return ChangeDecision.UNCHANGED


Snapshot = dict[str, ObjectVersion]


@dataclass(frozen=True, slots=True)
class ScanPlan:
    """Which listed objects to scan, which to skip, and which disappeared."""

    decisions: list[tuple[S3ObjectAsset, ChangeDecision]] = field(repr=False)
    removed_keys: list[str] = field(repr=False)
    removed_unnamed: int = 0
    """Removed objects known only by digest (from a :class:`LocalSnapshotStore`)."""

    @property
    def to_scan(self) -> list[S3ObjectAsset]:
        return [a for a, d in self.decisions if d.needs_scan]

    @property
    def skipped(self) -> list[S3ObjectAsset]:
        return [a for a, d in self.decisions if not d.needs_scan]

    def counts(self) -> dict[str, int]:
        """Value-free summary, e.g. ``{"new": 3, "unchanged": 10, "removed": 1}``."""
        summary = {d.value: 0 for d in ChangeDecision}
        for _, d in self.decisions:
            summary[d.value] += 1
        summary["removed"] = len(self.removed_keys) + self.removed_unnamed
        return summary


def plan_incremental_scan(
    previous: Mapping[str, ObjectVersion] | None, current: Iterable[S3ObjectAsset]
) -> ScanPlan:
    """Compare a previous snapshot with the current listing."""
    prev = previous or {}
    decisions: list[tuple[S3ObjectAsset, ChangeDecision]] = []
    seen: set[str] = set()
    for asset in current:
        seen.add(asset.key)
        decisions.append((asset, decide(prev.get(asset.key), ObjectVersion.from_asset(asset))))
    removed = sorted(k for k in prev if k not in seen)
    return ScanPlan(decisions, removed)


def snapshot_of(assets: Iterable[S3ObjectAsset]) -> Snapshot:
    """Snapshot to store after a successful scan."""
    return {a.key: ObjectVersion.from_asset(a) for a in assets}


def snapshot_to_dict(snapshot: Mapping[str, ObjectVersion]) -> dict[str, dict[str, str | None]]:
    """JSON-serialisable form (ISO-8601 UTC timestamps)."""
    return {
        key: {
            "etag": v.etag,
            "last_modified": v.last_modified.isoformat() if v.last_modified else None,
        }
        for key, v in snapshot.items()
    }


def snapshot_from_dict(data: Mapping[str, Any]) -> Snapshot:
    """Inverse of :func:`snapshot_to_dict`. Malformed entries load as empty versions,
    which are then treated as NEW (safe default)."""
    snapshot: Snapshot = {}
    for key, entry in data.items():
        if isinstance(entry, Mapping):
            snapshot[str(key)] = ObjectVersion.of(entry.get("etag"), entry.get("last_modified"))
        else:
            snapshot[str(key)] = ObjectVersion(None, None)
    return snapshot
