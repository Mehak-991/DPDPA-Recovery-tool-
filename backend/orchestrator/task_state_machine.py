"""Scan-task lifecycle state machine (pure; no database access).

::

    pending ──claim──► claimed ──start──► running ──complete──► completed
       ▲                  │                  ├────fail───────► failed ──retry──► pending
       └────release───────┘                  └────cancel─────► cancelled
    pending / claimed ──cancel──► cancelled

Rules:

* **Transitions:** ``pending → claimed`` (an agent claims it), ``claimed → running``
  (the agent starts it; this counts one attempt), ``claimed → pending`` (the agent
  releases it), ``running → completed | failed | cancelled`` and ``failed → pending``
  (an explicit retry while attempts remain).
* **Early cancellation:** ``pending`` and ``claimed`` tasks may also be cancelled, so
  the outstanding tasks of a cancelled scan can be closed. This addition to the base
  transition list is documented.
* **Terminal:** ``completed`` and ``cancelled`` are final. ``failed`` is final except
  for an explicit retry.
* **Idempotent repeats:** repeating ``complete``, ``fail`` or ``cancel`` on a task
  already in that state is a no-op (``changed=False``).
* Agent ownership, attempt limits and retry times are enforced by the service, which
  has the task's data; this module only knows statuses.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from backend.orchestrator.errors import InvalidTaskTransitionError
from backend.store.models.enums import TaskStatus

T = TaskStatus


class TaskEvent(StrEnum):
    CLAIM = "claim"
    START = "start"
    COMPLETE = "complete"
    FAIL = "fail"
    CANCEL = "cancel"
    RELEASE = "release"
    RETRY = "retry"


TASK_TRANSITIONS: Final[dict[TaskStatus, frozenset[TaskStatus]]] = {
    T.PENDING: frozenset({T.CLAIMED, T.CANCELLED}),
    T.CLAIMED: frozenset({T.RUNNING, T.PENDING, T.CANCELLED}),
    T.RUNNING: frozenset({T.COMPLETED, T.FAILED, T.CANCELLED}),
    T.FAILED: frozenset({T.PENDING}),
    T.COMPLETED: frozenset(),
    T.CANCELLED: frozenset(),
}
FINAL_TASK_STATES: Final = frozenset({T.COMPLETED, T.CANCELLED})
CLOSED_TASK_STATES: Final = frozenset({T.COMPLETED, T.FAILED, T.CANCELLED})
"""States with ``completed_at`` set (the task stopped, successfully or not)."""

# (event, required current status) → target. CANCEL accepts several sources.
_EVENTS: Final[dict[TaskEvent, tuple[frozenset[TaskStatus], TaskStatus]]] = {
    TaskEvent.CLAIM: (frozenset({T.PENDING}), T.CLAIMED),
    TaskEvent.START: (frozenset({T.CLAIMED}), T.RUNNING),
    TaskEvent.RELEASE: (frozenset({T.CLAIMED}), T.PENDING),
    TaskEvent.COMPLETE: (frozenset({T.RUNNING}), T.COMPLETED),
    TaskEvent.FAIL: (frozenset({T.RUNNING}), T.FAILED),
    TaskEvent.CANCEL: (frozenset({T.PENDING, T.CLAIMED, T.RUNNING}), T.CANCELLED),
    TaskEvent.RETRY: (frozenset({T.FAILED}), T.PENDING),
}
_IDEMPOTENT: Final = frozenset({TaskEvent.COMPLETE, TaskEvent.FAIL, TaskEvent.CANCEL})


@dataclass(frozen=True, slots=True)
class TaskTransition:
    event: TaskEvent
    current: TaskStatus
    target: TaskStatus
    changed: bool


def plan_task_transition(current: TaskStatus, event: TaskEvent) -> TaskTransition:
    """Validate ``event`` from ``current``.

    Raises:
        InvalidTaskTransitionError: the event is not allowed from ``current``.
    """
    sources, target = _EVENTS[event]
    if event in _IDEMPOTENT and current is target:
        return TaskTransition(event, current, target, changed=False)
    if current not in sources or target not in TASK_TRANSITIONS[current]:
        raise InvalidTaskTransitionError(
            current.value,
            target.value,
            f"Task cannot {event.value} while {current.value}",
        )
    return TaskTransition(event, current, target, changed=True)
