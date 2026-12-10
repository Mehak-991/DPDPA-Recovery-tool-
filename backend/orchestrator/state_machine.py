"""Scan lifecycle state machine. Pure, with no database access, so it is unit-testable.

Uses the existing :class:`ScanStatus` values (enforced by the ``scans.status`` CHECK
constraint). No new states are introduced.

::

    pending ──start──► running ──complete──► completed
       │                  ├────fail───────► failed
       └──cancel──┐       └────cancel─────► cancelled
                  └──────────────────────► cancelled

Rules:

* **Valid transitions:** ``pending → running``, ``pending → cancelled`` (a scan
  cancelled before it started), ``running → completed | failed | cancelled``.
* **Terminal states:** ``completed``, ``failed`` and ``cancelled`` have no outgoing
  transitions. A terminal scan is never restarted; a new scan must be created instead.
* **Failure:** only a *running* scan can fail. A pending scan that cannot run is
  cancelled.
* **Repeated terminal operation:** repeating the operation that produced the current
  terminal state (for example cancel on an already cancelled scan) is **idempotent**.
  It returns ``changed=False`` and is not audited again. Any *other* operation on a
  terminal scan is rejected.
* **Duplicate start:** ``start`` on a running scan raises
  :class:`ScanAlreadyRunningError` (not idempotent, to surface double dispatch).
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from backend.orchestrator.errors import (
    CancellationNotPermittedError,
    InvalidStateTransitionError,
    ScanAlreadyCompletedError,
    ScanAlreadyRunningError,
)
from backend.store.models.enums import ScanStatus


class ScanEvent(StrEnum):
    START = "start"
    COMPLETE = "complete"
    FAIL = "fail"
    CANCEL = "cancel"


TRANSITIONS: Final[dict[ScanStatus, frozenset[ScanStatus]]] = {
    ScanStatus.PENDING: frozenset({ScanStatus.RUNNING, ScanStatus.CANCELLED}),
    ScanStatus.RUNNING: frozenset({ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED}),
    ScanStatus.COMPLETED: frozenset(),
    ScanStatus.FAILED: frozenset(),
    ScanStatus.CANCELLED: frozenset(),
}
TERMINAL_STATES: Final = frozenset(s for s, targets in TRANSITIONS.items() if not targets)
INITIAL_STATE: Final = ScanStatus.PENDING
EVENT_TARGET: Final[dict[ScanEvent, ScanStatus]] = {
    ScanEvent.START: ScanStatus.RUNNING,
    ScanEvent.COMPLETE: ScanStatus.COMPLETED,
    ScanEvent.FAIL: ScanStatus.FAILED,
    ScanEvent.CANCEL: ScanStatus.CANCELLED,
}


def is_terminal(status: ScanStatus) -> bool:
    return status in TERMINAL_STATES


def can_transition(current: ScanStatus, target: ScanStatus) -> bool:
    return target in TRANSITIONS[current]


@dataclass(frozen=True, slots=True)
class Transition:
    event: ScanEvent
    current: ScanStatus
    target: ScanStatus
    changed: bool
    """False for an idempotent repeat of the terminal operation (no write, no audit)."""


def plan_transition(current: ScanStatus, event: ScanEvent) -> Transition:
    """Validate ``event`` from ``current`` and return the resulting transition.

    Raises:
        ScanAlreadyRunningError: start on a running scan.
        ScanAlreadyCompletedError: any other operation on a completed scan.
        CancellationNotPermittedError: cancel on a failed scan.
        InvalidStateTransitionError: any other disallowed transition.
    """
    target = EVENT_TARGET[event]
    if current == target and is_terminal(current):
        return Transition(event, current, target, changed=False)
    if can_transition(current, target):
        return Transition(event, current, target, changed=True)
    if current is ScanStatus.RUNNING and event is ScanEvent.START:
        raise ScanAlreadyRunningError(current, target, "Scan is already running")
    if current is ScanStatus.COMPLETED:
        raise ScanAlreadyCompletedError(
            current, target, f"Scan is already completed; cannot {event.value}"
        )
    if event is ScanEvent.CANCEL:
        raise CancellationNotPermittedError(
            current, target, f"A {current.value} scan cannot be cancelled"
        )
    raise InvalidStateTransitionError(current, target)
