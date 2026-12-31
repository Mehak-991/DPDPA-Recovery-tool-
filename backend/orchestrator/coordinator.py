"""Scan-to-task coordination: scan lifecycle changes and their tasks in ONE transaction.

The Scan Service (:class:`ScanLifecycleService`) and the Scan Task Service
(:class:`ScanTaskService`) each run one transaction per public call. Calling them one
after the other could commit a scan change without its tasks (or the reverse). This
coordinator instead runs their **session-aware internal operations** inside a single
transaction, so a scan change, its task changes and all their audit events commit
together or not at all.

Core-side only. Nothing here executes tasks, talks to agents, connects to client data
sources, or uses Celery or Redis.

Initial tasks
-------------
The architecture defines five task types but not which ones a new scan starts with.
Only ``discover_assets`` can be planned up front: ``extract_metadata``, ``sample_data``,
``classify_data`` and ``store_findings`` operate on ``asset_refs`` that exist only once
discovery has run. The smallest compatible design is therefore **one parameterless
``discover_assets`` task per scan** (:data:`INITIAL_TASK_PLAN`). Later stages will be
created by the (future) pipeline from discovery results. No new task types, stages or
parameters are introduced.

Operations
----------
* :meth:`ScanTaskCoordinator.create_scan`: create a ``pending`` scan with its initial
  tasks.
* :meth:`ScanTaskCoordinator.prepare_scan`: add the initial tasks to an existing open
  scan. **Idempotent**: a task type the scan already has, in any status, is never
  created again.
* :meth:`ScanTaskCoordinator.start_scan`: ``pending → running`` and make sure the
  initial tasks exist.
* :meth:`ScanTaskCoordinator.cancel_scan`: cancel the scan **and** its pending, claimed
  and running tasks. Completed, failed and cancelled tasks are not modified. Repeating
  it is safe: an already-cancelled scan is not changed again, but any open task left
  behind (for example by a scan-only cancel) is still closed.

Locking
-------
* Prepare and start lock the scan ``FOR UPDATE`` before reading its tasks. Concurrent
  prepares of one scan are serialised, so they cannot create duplicate tasks.
  ``create_task`` takes the scan ``FOR SHARE`` and waits too.
* Cancel follows the task service's lock order (**task, then scan**). It locks the
  scan's open tasks, then the scan, then sweeps the open tasks again. The second
  sweep catches tasks created between the two steps.
"""

import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from sqlalchemy.orm import Session

from backend.orchestrator import task_repository as repo
from backend.orchestrator.errors import (
    InvalidStateTransitionError,
    InvalidTaskConfigurationError,
)
from backend.orchestrator.progress import InMemoryProgressStore
from backend.orchestrator.service import (
    DEFAULT_LOCK_TIMEOUT_MS,
    ScanLifecycleService,
    ScanStatusView,
    SessionFactory,
    _require_actor,
    _require_uuid,
)
from backend.orchestrator.state_machine import ScanEvent, plan_transition
from backend.orchestrator.task_parameters import validate_parameters
from backend.orchestrator.task_service import ScanTaskService, TaskView
from backend.orchestrator.task_service import _view as _task_view
from backend.store.models import Scan, ScanStatus, TaskType
from backend.store.models.enums import TaskStatus
from backend.store.models.scan_task import MAX_ATTEMPTS_LIMIT, MAX_PRIORITY, MIN_PRIORITY


@dataclass(frozen=True, slots=True)
class InitialTaskSpec:
    """One task a scan starts with. Parameters must pass the allow-list."""

    task_type: TaskType
    priority: int = 50
    max_attempts: int = 3
    parameters: Mapping[str, Any] | None = None


INITIAL_TASK_PLAN: Final[tuple[InitialTaskSpec, ...]] = (InitialTaskSpec(TaskType.DISCOVER_ASSETS),)
"""Tasks created when a scan is prepared (see the module docstring for why only one)."""

OPEN_TASK_STATES: Final = frozenset({TaskStatus.PENDING, TaskStatus.CLAIMED, TaskStatus.RUNNING})

# Audit metadata (safe enumerated values only) marking coordinated task changes.
CAUSE_SCAN_PREPARED: Final = "scan_prepared"
CAUSE_SCAN_CANCELLED: Final = "scan_cancelled"
MAX_LOCK_ATTEMPTS: Final = 20


def missing_initial_tasks(
    plan: Sequence[InitialTaskSpec], existing_types: set[TaskType]
) -> list[InitialTaskSpec]:
    """Specs of ``plan`` whose task type the scan does not have yet (in any status)."""
    seen = set(existing_types)
    missing = []
    for spec in plan:
        if spec.task_type not in seen:
            missing.append(spec)
            seen.add(spec.task_type)
    return missing


def require_preparable(status: ScanStatus) -> None:
    """Only open scans (pending or running) get tasks.

    Raises:
        InvalidStateTransitionError: the scan is completed, failed or cancelled.
    """
    if status not in repo.OPEN_SCAN_STATES:
        raise InvalidStateTransitionError(
            status, status, f"Cannot prepare tasks for a {status.value} scan"
        )


@dataclass(frozen=True, slots=True)
class CoordinatedScanView:
    """Result of a coordinated operation: the scan and all its tasks afterwards."""

    scan: ScanStatusView
    tasks: tuple[TaskView, ...]
    created_task_ids: tuple[uuid.UUID, ...] = ()
    cancelled_task_ids: tuple[uuid.UUID, ...] = ()

    @property
    def changed(self) -> bool:
        """False when the call was an idempotent repeat (nothing written)."""
        return self.scan.changed or bool(self.created_task_ids or self.cancelled_task_ids)

    @property
    def open_tasks(self) -> tuple[TaskView, ...]:
        return tuple(t for t in self.tasks if t.status in OPEN_TASK_STATES)


class ScanTaskCoordinator:
    """Atomic scan + task operations built on the two existing services.

    Both services share this coordinator's session factory and clock. They are exposed
    as :attr:`scans` and :attr:`tasks` for operations that need no coordination (for
    example agent claims or status queries).
    """

    def __init__(
        self,
        session_factory: SessionFactory,
        *,
        progress_store: InMemoryProgressStore | None = None,
        clock: Callable[[], datetime] | None = None,
        lock_timeout_ms: int = DEFAULT_LOCK_TIMEOUT_MS,
        initial_tasks: Sequence[InitialTaskSpec] = INITIAL_TASK_PLAN,
    ) -> None:
        clock = clock or (lambda: datetime.now(UTC))
        self.scans = ScanLifecycleService(
            session_factory,
            progress_store=progress_store,
            clock=clock,
            lock_timeout_ms=lock_timeout_ms,
        )
        self.tasks = ScanTaskService(session_factory, clock=clock, lock_timeout_ms=lock_timeout_ms)
        # Validate the plan once, up front: bad parameters can never reach the database.
        self._plan = tuple(initial_tasks)
        for spec in self._plan:
            if not (MIN_PRIORITY <= spec.priority <= MAX_PRIORITY) or not (
                1 <= spec.max_attempts <= MAX_ATTEMPTS_LIMIT
            ):
                raise InvalidTaskConfigurationError(
                    "initial task priority or max_attempts is out of range"
                )
        self._clean_params = {
            spec.task_type: validate_parameters(spec.task_type, spec.parameters)
            for spec in self._plan
        }

    # ------------------------------------------------------------------ helpers

    def _ensure_initial_tasks(self, session: Session, scan: Scan, actor: str) -> list[uuid.UUID]:
        """Create the planned tasks the scan does not have yet. The scan must be locked
        ``FOR UPDATE`` by the caller, which makes the duplicate check race-free."""
        require_preparable(scan.status)
        # Defence in depth: the scan's source must still belong to the scan's tenant.
        self.scans._require_source(session, scan.tenant_id, scan.source_id)
        existing = {t.task_type for t in repo.list_for_scan(session, scan.id, scan.tenant_id)}
        created = []
        for spec in missing_initial_tasks(self._plan, existing):
            task = self.tasks._insert_task(
                session,
                scan,
                spec.task_type,
                actor,
                priority=spec.priority,
                max_attempts=spec.max_attempts,
                parameters=dict(self._clean_params[spec.task_type]),
                audit_extra={"cause": CAUSE_SCAN_PREPARED},
            )
            created.append(task.id)
        return created

    def _result(
        self,
        session: Session,
        scan: Scan,
        *,
        scan_changed: bool,
        created: Sequence[uuid.UUID] = (),
        cancelled: Sequence[uuid.UUID] = (),
    ) -> CoordinatedScanView:
        tasks = tuple(
            _task_view(t, changed=t.id in created or t.id in cancelled)
            for t in repo.list_for_scan(session, scan.id, scan.tenant_id)
        )
        return CoordinatedScanView(
            scan=self.scans._view(session, scan, changed=scan_changed),
            tasks=tasks,
            created_task_ids=tuple(created),
            cancelled_task_ids=tuple(cancelled),
        )

    @staticmethod
    def _ids(tenant_id: object, actor: object) -> tuple[uuid.UUID, str]:
        return _require_uuid("tenant_id", tenant_id), _require_actor(actor)

    # ------------------------------------------------------------------ operations

    def create_scan(
        self, *, tenant_id: uuid.UUID, source_id: uuid.UUID, actor: str
    ) -> CoordinatedScanView:
        """Create a ``pending`` scan together with its initial tasks.

        Raises:
            InvalidScanConfigurationError, TenantSourceMismatchError, SourceBusyError: as
                :meth:`ScanLifecycleService.create_scan`. Nothing is written.
        """
        tenant_id, actor = self._ids(tenant_id, actor)
        source_id = _require_uuid("source_id", source_id)
        with self.scans._transaction(tenant_id) as session:
            scan = self.scans._create_in(
                session, tenant_id=tenant_id, source_id=source_id, actor=actor
            )
            created = self._ensure_initial_tasks(session, scan, actor)
            return self._result(session, scan, scan_changed=True, created=created)

    def prepare_scan(
        self, scan_id: uuid.UUID, *, tenant_id: uuid.UUID, actor: str
    ) -> CoordinatedScanView:
        """Create the initial tasks of an open (pending or running) scan, if missing.

        Idempotent: repeating it creates nothing and returns ``changed=False``.

        Raises:
            ScanNotFoundError: no such scan for this tenant.
            InvalidStateTransitionError: the scan is completed, failed or cancelled.
            TenantSourceMismatchError: the scan's source belongs to another tenant.
        """
        tenant_id, actor = self._ids(tenant_id, actor)
        scan_id = _require_uuid("scan_id", scan_id)
        with self.scans._transaction(tenant_id) as session:
            scan = self.scans._load(session, scan_id, tenant_id, lock=True)
            created = self._ensure_initial_tasks(session, scan, actor)
            return self._result(session, scan, scan_changed=False, created=created)

    def start_scan(
        self, scan_id: uuid.UUID, *, tenant_id: uuid.UUID, actor: str
    ) -> CoordinatedScanView:
        """``pending → running`` with its initial tasks guaranteed to exist.

        Raises:
            ScanAlreadyRunningError: duplicate start (as
                :meth:`ScanLifecycleService.start_scan`); nothing is written.
            InvalidStateTransitionError: the scan is finished.
        """
        tenant_id, actor = self._ids(tenant_id, actor)
        scan_id = _require_uuid("scan_id", scan_id)
        with self.scans._transaction(tenant_id) as session:
            scan = self.scans._load(session, scan_id, tenant_id, lock=True)
            plan_transition(scan.status, ScanEvent.START)  # canonical error before any write
            created = self._ensure_initial_tasks(session, scan, actor)
            self.scans._apply_transition(session, scan, ScanEvent.START, actor)
            return self._result(session, scan, scan_changed=True, created=created)

    def cancel_scan(
        self, scan_id: uuid.UUID, *, tenant_id: uuid.UUID, actor: str
    ) -> CoordinatedScanView:
        """Cancel the scan and close its open (pending, claimed, running) tasks.

        Completed, failed and already-cancelled tasks are left unchanged. Repeating the
        cancel is safe: the scan is not changed or audited again, and only tasks that
        are somehow still open are cancelled.

        Raises:
            ScanNotFoundError: no such scan for this tenant.
            ScanAlreadyCompletedError / CancellationNotPermittedError: the scan finished
                otherwise; no task is touched.
        """
        tenant_id, actor = self._ids(tenant_id, actor)
        scan_id = _require_uuid("scan_id", scan_id)
        with self.scans._transaction(tenant_id) as session:
            scan = self._lock_tasks_then_scan(session, scan_id, tenant_id)
            scan_changed = self.scans._apply_transition(session, scan, ScanEvent.CANCEL, actor)
            cancelled = self.tasks._cancel_open_in(
                session,
                scan_id,
                tenant_id,
                actor,
                {"cause": CAUSE_SCAN_CANCELLED},
            )
            return self._result(
                session,
                scan,
                scan_changed=scan_changed,
                cancelled=[t.task_id for t in cancelled],
            )

    def _lock_tasks_then_scan(
        self, session: Session, scan_id: uuid.UUID, tenant_id: uuid.UUID
    ) -> Scan:
        """Lock the scan's open tasks and then the scan, and return the scan.

        Lock order task → scan (same as ScanTaskService), so an agent holding a task lock
        while waiting for the scan cannot deadlock with us. A task may be added before the
        scan is locked. Locking it afterwards would break that order, so all locks are
        given up (a savepoint does that) and taken again. Once the scan is locked, no task
        can be added.
        """
        attempt = 1
        while True:
            savepoint = session.begin_nested()
            locked = {t.id for t in repo.lock_open_tasks(session, scan_id, tenant_id)}
            scan = self.scans._load(session, scan_id, tenant_id, lock=True)
            open_now = repo.list_for_scan(session, scan_id, tenant_id, repo.OPEN_TASK_STATES)
            if {t.id for t in open_now} <= locked or attempt == MAX_LOCK_ATTEMPTS:
                savepoint.commit()  # keeps the locks
                return scan
            savepoint.rollback()
            # Others may change the rows while they are unlocked. The rollback refreshes only
            # objects changed in the savepoint, so forget what was read.
            session.expire_all()
            attempt += 1


__all__ = [
    "INITIAL_TASK_PLAN",
    "CoordinatedScanView",
    "InitialTaskSpec",
    "ScanTaskCoordinator",
    "missing_initial_tasks",
    "require_preparable",
]
