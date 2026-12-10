"""Scan progress model and reporting (in-process; no message broker).

A :class:`ProgressTracker` validates every update and emits an immutable
:class:`ScanProgress` snapshot to an injectable sink (any callable). Invariants:

* every counter is a non-negative ``int``;
* ``assets_processed + assets_skipped <= total_assets`` whenever the total is known;
* ``percentage`` is ``None`` while the total is unknown (never fabricated). With
  ``total_assets == 0`` it is 100. Otherwise it is
  ``(processed + skipped) / total * 100``, rounded to 2 decimals, within [0, 100];
* **no regression**: counters and the stage never move backwards, and a known total can
  grow (more assets discovered) but never shrink. Starting over needs a new tracker,
  i.e. a new scan attempt;
* the ``status`` follows the scan state machine, and a terminal status freezes the
  progress.

The model holds only identifiers, enums, counts and a timestamp. There is no free-text
field, so a progress event cannot carry personal data, sampled values, credentials,
connection details or S3 object keys.
"""

import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import IntEnum
from typing import Any

from backend.orchestrator.errors import InvalidProgressUpdateError
from backend.orchestrator.state_machine import can_transition, is_terminal
from backend.store.models.enums import ScanStatus


class ScanStage(IntEnum):
    """Ordered scan stages; progress may only move forward through them."""

    INITIALIZING = 1
    DISCOVERING_ASSETS = 2
    PROCESSING_ASSETS = 3
    CLASSIFYING_FINDINGS = 4
    FINALIZING = 5

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True, slots=True)
class ScanProgress:
    scan_id: uuid.UUID
    stage: ScanStage
    status: ScanStatus
    total_assets: int | None
    assets_processed: int
    assets_skipped: int
    findings_count: int
    last_updated: datetime

    @property
    def percentage(self) -> float | None:
        if self.total_assets is None:
            return None
        if self.total_assets == 0:
            return 100.0
        done = self.assets_processed + self.assets_skipped
        return round(min(100.0, max(0.0, done / self.total_assets * 100)), 2)

    def to_dict(self) -> dict[str, Any]:
        """JSON-ready event payload (identifiers, enums, counts and a timestamp only)."""
        return {
            "scan_id": str(self.scan_id),
            "stage": self.stage.label,
            "status": self.status.value,
            "total_assets": self.total_assets,
            "assets_processed": self.assets_processed,
            "assets_skipped": self.assets_skipped,
            "findings_count": self.findings_count,
            "percentage": self.percentage,
            "last_updated": self.last_updated.isoformat(),
        }


ProgressSink = Callable[[ScanProgress], None]


class InMemoryProgressStore:
    """Thread-safe sink keeping the latest snapshot per scan (for status queries)."""

    def __init__(self) -> None:
        self._latest: dict[uuid.UUID, ScanProgress] = {}
        self._lock = threading.Lock()

    def __call__(self, progress: ScanProgress) -> None:
        with self._lock:
            self._latest[progress.scan_id] = progress

    def get(self, scan_id: uuid.UUID) -> ScanProgress | None:
        with self._lock:
            return self._latest.get(scan_id)


def _counter(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise InvalidProgressUpdateError(f"{name} must be an integer")
    if value < 0:
        raise InvalidProgressUpdateError(f"{name} must not be negative")
    return value


class ProgressTracker:
    """Validated, monotonic progress for one scan attempt."""

    def __init__(
        self,
        scan_id: uuid.UUID,
        sink: ProgressSink | None = None,
        *,
        status: ScanStatus = ScanStatus.RUNNING,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        if not isinstance(scan_id, uuid.UUID):
            raise InvalidProgressUpdateError("scan_id must be a UUID")
        self._sink = sink
        self._clock = clock
        self._lock = threading.Lock()
        self._current = ScanProgress(
            scan_id=scan_id,
            stage=ScanStage.INITIALIZING,
            status=status,
            total_assets=None,
            assets_processed=0,
            assets_skipped=0,
            findings_count=0,
            last_updated=clock(),
        )
        self._emit(self._current)

    @property
    def current(self) -> ScanProgress:
        return self._current

    def _emit(self, progress: ScanProgress) -> None:
        if self._sink is not None:
            self._sink(progress)

    def update(
        self,
        *,
        stage: ScanStage | None = None,
        status: ScanStatus | None = None,
        total_assets: int | None = None,
        assets_processed: int | None = None,
        assets_skipped: int | None = None,
        findings_count: int | None = None,
    ) -> ScanProgress:
        """Apply absolute values (omitted fields keep their value) and emit.

        Raises:
            InvalidProgressUpdateError: negative or non-integer counter, regression,
                processed + skipped above a known total, or an update after a
                terminal status.
        """
        with self._lock:
            cur = self._current
            if is_terminal(cur.status):
                raise InvalidProgressUpdateError("progress of a finished scan cannot change")
            new_stage = cur.stage if stage is None else stage
            if not isinstance(new_stage, ScanStage):
                raise InvalidProgressUpdateError("stage must be a ScanStage")
            if new_stage < cur.stage:
                raise InvalidProgressUpdateError("stage must not move backwards")

            new_total = cur.total_assets
            if total_assets is not None:
                new_total = _counter("total_assets", total_assets)
                if cur.total_assets is not None and new_total < cur.total_assets:
                    raise InvalidProgressUpdateError("total_assets must not decrease")

            values = {
                "assets_processed": cur.assets_processed,
                "assets_skipped": cur.assets_skipped,
                "findings_count": cur.findings_count,
            }
            for name, value in (
                ("assets_processed", assets_processed),
                ("assets_skipped", assets_skipped),
                ("findings_count", findings_count),
            ):
                if value is None:
                    continue
                checked = _counter(name, value)
                if checked < values[name]:
                    raise InvalidProgressUpdateError(f"{name} must not decrease")
                values[name] = checked

            if (
                new_total is not None
                and values["assets_processed"] + values["assets_skipped"] > new_total
            ):
                raise InvalidProgressUpdateError(
                    "assets_processed + assets_skipped must not exceed total_assets"
                )

            new_status = cur.status if status is None else status
            if not isinstance(new_status, ScanStatus):
                raise InvalidProgressUpdateError("status must be a ScanStatus")
            if new_status != cur.status and not can_transition(cur.status, new_status):
                raise InvalidProgressUpdateError(
                    f"status cannot move from {cur.status.value} to {new_status.value}"
                )

            self._current = replace(
                cur,
                stage=new_stage,
                status=new_status,
                total_assets=new_total,
                assets_processed=values["assets_processed"],
                assets_skipped=values["assets_skipped"],
                findings_count=values["findings_count"],
                last_updated=self._clock(),
            )
            snapshot = self._current
        self._emit(snapshot)
        return snapshot
