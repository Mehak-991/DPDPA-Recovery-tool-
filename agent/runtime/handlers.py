"""Task handler registry: an explicit, closed mapping from task type to handler.

* Handlers are registered by direct reference (no entry points, plugin scanning,
  dynamic imports, ``eval`` or shell commands). Each handler is a fixed, reviewed piece
  of code for one task type.
* A task type can be registered once; a duplicate is rejected.
* The runtime claims only task types that have a handler, and refuses any other.
* Handlers validate their parameters against their own allow-list (defence in depth:
  the Core validated them already) before doing anything.
"""

import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, ClassVar, Protocol

from agent.runtime.core_client import AssetUpload, TaskInfo


class DuplicateHandlerError(ValueError):
    pass


class UnsupportedTaskTypeError(LookupError):
    pass


class CancelToken:
    """Cooperative cancellation: set when the lease is lost or the agent stops."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self.reason: str | None = None

    def cancel(self, reason: str) -> None:
        if not self._event.is_set():
            self.reason = reason
            self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()


class TaskCancelled(Exception):
    """Raised inside a handler when its :class:`CancelToken` was set."""


@dataclass(frozen=True, slots=True)
class TaskContext:
    task: TaskInfo
    cancel: CancelToken

    def check(self) -> None:
        """Stop at the next safe point once cancelled."""
        if self.cancel.cancelled:
            raise TaskCancelled(self.cancel.reason or "cancelled")


@dataclass(frozen=True, slots=True)
class Inventory:
    """Asset metadata for the Core: safe names, kinds and sizes only."""

    assets: tuple[AssetUpload, ...] = field(repr=False)
    truncated: bool


@dataclass(frozen=True, slots=True)
class TaskOutcome:
    """What a successful handler produced. ``summary`` holds counts only (safe to log);
    ``result`` stays on the agent; ``inventory`` is the only part sent to the Core."""

    summary: Mapping[str, int]
    result: Any = field(default=None, repr=False)
    inventory: Inventory | None = None


class TaskHandler(Protocol):
    task_type: ClassVar[str]

    def validate(self, parameters: Mapping[str, Any]) -> Mapping[str, Any]:
        """Clean parameters, or raise ``TaskFailure("configuration", ...)``."""
        ...

    def run(self, context: TaskContext, parameters: Mapping[str, Any]) -> TaskOutcome:
        """Execute; raise ``TaskFailure`` for predefined failures."""
        ...


class TaskHandlerRegistry:
    def __init__(self) -> None:
        self._handlers: dict[str, TaskHandler] = {}

    def register(self, handler: TaskHandler) -> None:
        task_type = getattr(handler, "task_type", None)
        if not isinstance(task_type, str) or not task_type:
            raise ValueError("handler must declare a task_type")
        if task_type in self._handlers:
            raise DuplicateHandlerError(f"a handler is already registered for {task_type!r}")
        self._handlers[task_type] = handler

    def get(self, task_type: str) -> TaskHandler:
        handler = self._handlers.get(task_type)
        if handler is None:
            raise UnsupportedTaskTypeError("no handler for this task type")
        return handler

    def task_types(self) -> list[str]:
        return sorted(self._handlers)
