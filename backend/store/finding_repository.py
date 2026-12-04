"""Metadata-only persistence of findings received from the Scanner Agent.

The Core never receives or stores raw personal data. A finding is persisted from an
allow-list of metadata fields (:class:`FindingRecord`). Anything else in the agent's
payload is ignored, so a stray raw value cannot reach a database column or SQL
parameter through this path.

``masked_sample`` is the only free-text field. It must already be masked by the agent;
:func:`looks_masked` is a defence-in-depth heuristic that rejects samples that clearly
are not. It cannot prove a value is masked. Agent-side masking and its tests remain the
primary control.

Error messages name the offending *field*, never its value.
"""

import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.store.models.finding import Finding

_CATEGORY_RE: Final = re.compile(r"[a-z][a-z0-9_]{0,99}", re.ASCII)
_DETECTOR_VERSION_RE: Final = re.compile(r"[A-Za-z0-9_.:+-]{1,50}", re.ASCII)
_MASK_CHARS: Final = frozenset("X*")
MAX_MASKED_SAMPLE_LEN: Final = 64
MAX_VISIBLE_DIGITS: Final = 4


class UnsafeFindingError(ValueError):
    """A finding failed validation. The message names the field, never its value."""


def looks_masked(sample: str) -> bool:
    """Heuristic: does ``sample`` look like the output of the agent's masking?

    Requires: at most 64 characters, at least 3 mask characters (``X`` or ``*``), at
    most 4 digits in total, and, for email-like samples, a local part of one visible
    character followed only by mask characters.
    """
    if not sample or len(sample) > MAX_MASKED_SAMPLE_LEN:
        return False
    if sum(ch in _MASK_CHARS for ch in sample) < 3:
        return False
    if sum(ch.isdigit() for ch in sample) > MAX_VISIBLE_DIGITS:
        return False
    if "@" in sample:
        local = sample.split("@", 1)[0]
        if len(local) < 2 or any(ch not in _MASK_CHARS for ch in local[1:]):
            return False
    return True


@dataclass(frozen=True, slots=True)
class FindingRecord:
    """The only finding data the Core persists. Validated on construction."""

    category: str
    match_count: int
    sample_size: int
    confidence: float
    detector_version: str
    # Excluded from repr(): until __post_init__ has checked it, this field is untrusted
    # input, and tracebacks / error reporters print reprs of local objects.
    masked_sample: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.category, str) or not _CATEGORY_RE.fullmatch(self.category):
            raise UnsafeFindingError("category must be a lower-case slug")
        for name in ("match_count", "sample_size"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise UnsafeFindingError(f"{name} must be a non-negative int")
        if self.match_count > self.sample_size:
            raise UnsafeFindingError("match_count must not exceed sample_size")
        if (
            isinstance(self.confidence, bool)
            or not isinstance(self.confidence, int | float)
            or not 0.0 <= self.confidence <= 1.0
        ):
            raise UnsafeFindingError("confidence must be a number between 0 and 1")
        if not isinstance(self.detector_version, str) or not _DETECTOR_VERSION_RE.fullmatch(
            self.detector_version
        ):
            raise UnsafeFindingError("detector_version has an invalid format")
        if self.masked_sample is not None and (
            not isinstance(self.masked_sample, str) or not looks_masked(self.masked_sample)
        ):
            raise UnsafeFindingError("masked_sample does not look masked; refusing to store it")

    @classmethod
    def from_payload(
        cls, payload: Mapping[str, object], *, store_masked_sample: bool = True
    ) -> "FindingRecord":
        """Build a record from an agent payload, reading allow-listed keys only."""
        try:
            return cls(
                category=payload["category"],  # type: ignore[arg-type]
                match_count=payload["match_count"],  # type: ignore[arg-type]
                sample_size=payload["sample_size"],  # type: ignore[arg-type]
                confidence=payload["confidence"],  # type: ignore[arg-type]
                detector_version=payload["detector_version"],  # type: ignore[arg-type]
                masked_sample=(
                    payload.get("masked_sample")  # type: ignore[arg-type]
                    if store_masked_sample
                    else None
                ),
            )
        except KeyError as exc:
            raise UnsafeFindingError(f"payload is missing field {exc.args[0]!r}") from None


def save_finding(
    session: Session,
    *,
    tenant_id: uuid.UUID,
    field_id: uuid.UUID,
    record: FindingRecord,
    scan_id: uuid.UUID | None = None,
) -> Finding:
    """Insert or update the finding for ``(field_id, record.category)`` and flush.

    Only the metadata in ``record`` is written. The caller owns the transaction.
    """
    finding = session.scalars(
        select(Finding).where(Finding.field_id == field_id, Finding.category == record.category)
    ).one_or_none()
    if finding is None:
        finding = Finding(tenant_id=tenant_id, field_id=field_id, category=record.category)
        session.add(finding)
    finding.match_count = record.match_count
    finding.sample_size = record.sample_size
    finding.confidence = float(record.confidence)
    finding.detector_version = record.detector_version
    finding.masked_sample = record.masked_sample
    finding.scan_id = scan_id
    session.flush()
    return finding
