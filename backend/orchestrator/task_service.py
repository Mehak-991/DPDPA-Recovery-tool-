"""Scan-task service: create, assign, claim, start, complete, fail, cancel, release, retry.

Core-side coordination only: no task is executed here, nothing connects to a client
data source, and nothing is pushed to an agent. Agents *pull* work by claiming tasks
through the authenticated agent API (``backend.agent_gateway``, Day 13), which passes
the agent id it authenticated to this service.

Guarantees:

* **Tenant scope.** Every operation takes ``tenant_id``. Tasks and scans of other
  tenants are reported as not found.
* **One transaction per operation.** The task change and its audit event commit
  together or not at all. Database errors become :class:`ScanPersistenceError` without
  driver messages.
* **Row locks.** The task is locked ``FOR UPDATE``, its scan ``FOR SHARE``.
  ``claim_next_task`` uses ``SKIP LOCKED``. Correctness never relies on in-memory locks.
* **Ownership.** Only the agent holding a claim may start, complete, fail or release
  it. A task reserved for an agent (``assign_task``) can only be claimed by that agent.
* **Attempts.** ``start`` consumes one attempt (``attempt_count += 1``, never above
  ``max_attempts``). ``retry`` is allowed only for a failed task with attempts left,
  on a scan that is still open.
* **Leases (Day 14).** Claiming grants a lease (``lease_expires_at``); starting renews
  it and the holder may extend it. Once it has expired the holder may only release the
  task until lease recovery (``backend.agent_gateway.recovery``) takes it back; start,
  complete, fail, extend and repeat claims raise :class:`TaskLeaseExpiredError`. Expiry
  never marks a task completed. The lease is cleared whenever ownership ends.
* **Safe data only.** Failures are an enumerated :class:`FailureCategory` plus an
  optional short code. Parameters are allow-listed. Audit metadata contains ids,
  statuses, counts and categories only.
"""

import re
import uuid
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.orchestrator import task_repository as repo
from backend.orchestrator.errors import (
    InvalidTaskConfigurationError,
    InvalidTaskTransitionError,
    OrchestratorError,
    ScanNotFoundError,
    ScanPersistenceError,
    TaskAlreadyClaimedError,
    TaskLeaseExpiredError,
    TaskNotFoundError,
    TaskNotOwnedError,
    TaskNotReadyError,
    TaskRetryLimitReachedError,
    TaskRetryNotAllowedError,
)
from backend.orchestrator.pagination import DEFAULT_PAGE_SIZE, Page, check_page
from backend.orchestrator.service import _ACTOR_RE, _DETAIL_CODE_RE, DEFAULT_LOCK_TIMEOUT_MS
from backend.orchestrator.task_parameters import validate_parameters
from backend.orchestrator.task_state_machine import TaskEvent, plan_task_transition
from backend.store import tenancy
from backend.store.models import (
    AuditLog,
    FailureCategory,
    Scan,
    ScanStatus,
    ScanTask,
    TaskStatus,
    TaskType,
)
from backend.store.models.scan_task import MAX_ATTEMPTS_LIMIT, MAX_PRIORITY, MIN_PRIORITY

AUDIT_RESOURCE_TYPE: Final = "scan_task"
TASK_AUDIT_ACTIONS: Final[dict[str, str]] = {
    "create": "task.created",
    "assign": "task.assigned",
    TaskEvent.CLAIM: "task.claimed",
    TaskEvent.START: "task.started",
    TaskEvent.COMPLETE: "task.completed",
    TaskEvent.FAIL: "task.failed",
    TaskEvent.CANCEL: "task.cancelled",
    TaskEvent.RELEASE: "task.released",
    TaskEvent.RETRY: "task.retry_scheduled",
    "extend": "task.lease_extended",
}
MAX_RETRY_DELAY: Final = timedelta(days=30)
DEFAULT_LEASE: Final = timedelta(seconds=300)
MIN_LEASE: Final = timedelta(seconds=60)
MAX_LEASE: Final = timedelta(seconds=3600)
_OWNED_STATES: Final = (TaskStatus.CLAIMED, TaskStatus.RUNNING)
_AGENT_ID_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", re.ASCII)


def _require_uuid(name: str, value: object) -> uuid.UUID:
    if not isinstance(value, uuid.UUID):
        raise InvalidTaskConfigurationError(f"{name} must be a UUID")
    return value


def _require_actor(actor: object) -> str:
    """Same rule as scan operations, but raising the task error type."""
    if not isinstance(actor, str) or not _ACTOR_RE.fullmatch(actor):
        raise InvalidTaskConfigurationError(
            "actor must be 1-255 characters of letters, digits and . _ : @ + -"
        )
    return actor


def _require_agent_id(agent_id: object) -> str:
    if not isinstance(agent_id, str) or not _AGENT_ID_RE.fullmatch(agent_id):
        raise InvalidTaskConfigurationError(
            "agent_id must be 1-128 characters (letters, digits, . _ : -), starting with a "
            "letter or digit"
        )
    return agent_id


def check_lease_duration(duration: object) -> timedelta:
    """A lease length within ``MIN_LEASE``..``MAX_LEASE`` (seconds or ``timedelta``)."""
    if isinstance(duration, int) and not isinstance(duration, bool):
        duration = timedelta(seconds=duration)
    if not isinstance(duration, timedelta) or not (MIN_LEASE <= duration <= MAX_LEASE):
        raise InvalidTaskConfigurationError(
            f"lease duration must be between {int(MIN_LEASE.total_seconds())} and "
            f"{int(MAX_LEASE.total_seconds())} seconds"
        )
    return duration


def _task_types(task_types: Iterable[TaskType] | None) -> list[TaskType] | None:
    try:
        return [TaskType(t) for t in task_types] if task_types is not None else None
    except ValueError:
        raise InvalidTaskConfigurationError("task_types contains an unknown task type") from None


def _failure(
    category: FailureCategory | str, failure_code: str | None
) -> tuple[FailureCategory, str | None]:
    """Validate a reported failure: an enumerated category and an optional short code."""
    try:
        failure = FailureCategory(category)
    except ValueError:
        raise InvalidTaskConfigurationError(
            f"category must be one of: {', '.join(c.value for c in FailureCategory)}"
        ) from None
    if failure_code is not None and (
        not isinstance(failure_code, str) or not _DETAIL_CODE_RE.fullmatch(failure_code)
    ):
        raise InvalidTaskConfigurationError(
            "failure_code must be 1-64 characters of letters, digits and . _ : -"
        )
    return failure, failure_code


@dataclass(frozen=True, slots=True)
class TaskView:
    """Safe task snapshot (identifiers, enums, counts, timestamps, allow-listed params)."""

    task_id: uuid.UUID
    tenant_id: uuid.UUID
    scan_id: uuid.UUID
    task_type: TaskType
    status: TaskStatus
    priority: int
    assigned_agent_id: str | None
    attempt_count: int
    max_attempts: int
    created_at: datetime
    updated_at: datetime
    claimed_at: datetime | None
    started_at: datetime | None
    completed_at: datetime | None
    next_retry_at: datetime | None
    lease_expires_at: datetime | None
    failure_category: FailureCategory | None
    failure_code: str | None
    parameters: Mapping[str, Any] = field(default_factory=dict)
    changed: bool = True
    """False when the call was an idempotent repeat (nothing written)."""

    @property
    def retry_eligible(self) -> bool:
        return self.status is TaskStatus.FAILED and self.attempt_count < self.max_attempts


def _view(task: ScanTask, *, changed: bool = True) -> TaskView:
    return TaskView(
        task_id=task.id,
        tenant_id=task.tenant_id,
        scan_id=task.scan_id,
        task_type=task.task_type,
        status=task.status,
        priority=task.priority,
        assigned_agent_id=task.assigned_agent_id,
        attempt_count=task.attempt_count,
        max_attempts=task.max_attempts,
        created_at=task.created_at,
        updated_at=task.updated_at,
        claimed_at=task.claimed_at,
        started_at=task.started_at,
        completed_at=task.completed_at,
        next_retry_at=task.next_retry_at,
        lease_expires_at=task.lease_expires_at,
        failure_category=task.failure_category,
        failure_code=task.failure_code,
        parameters=dict(task.parameters or {}),
        changed=changed,
    )


SessionFactory = Callable[[], Session]


class ScanTaskService:
    def __init__(
        self,
        session_factory: SessionFactory,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        lock_timeout_ms: int = DEFAULT_LOCK_TIMEOUT_MS,
        lease_duration: timedelta = DEFAULT_LEASE,
    ) -> None:
        self._session_factory = session_factory
        self._clock = clock
        self._lock_timeout_ms = lock_timeout_ms
        self._lease = check_lease_duration(lease_duration)

    @property
    def lease_duration(self) -> timedelta:
        return self._lease

    # ------------------------------------------------------------------ plumbing

    @contextmanager
    def _transaction(self, tenant_id: uuid.UUID | None) -> Iterator[Session]:
        """One transaction that sees only ``tenant_id``'s rows (``None``: no rows)."""
        session = self._session_factory()
        try:
            with session.begin():
                tenancy.begin(session, tenant_id, lock_timeout_ms=self._lock_timeout_ms)
                yield session
        except OrchestratorError:
            raise
        except SQLAlchemyError as exc:
            cause = type(getattr(exc, "orig", None) or exc).__name__
            raise ScanPersistenceError(
                "Task operation could not be persisted; nothing was committed",
                cause_type=cause,
            ) from None
        finally:
            session.close()

    def _now(self) -> datetime:
        now = self._clock()
        return now if now.tzinfo else now.replace(tzinfo=UTC)

    @staticmethod
    def _locked_task(session: Session, task_id: uuid.UUID, tenant_id: uuid.UUID) -> ScanTask:
        task = repo.get_task(session, task_id, tenant_id, lock=True)
        if task is None:
            raise TaskNotFoundError(f"Task {task_id} not found")
        return task

    @staticmethod
    def _scan(session: Session, scan_id: uuid.UUID, tenant_id: uuid.UUID) -> Scan:
        scan = repo.get_scan(session, scan_id, tenant_id, share_lock=True)
        if scan is None:
            raise ScanNotFoundError(f"Scan {scan_id} not found")
        return scan

    @staticmethod
    def _audit(
        session: Session, task: ScanTask, action: str, actor: str, extra: Mapping[str, Any]
    ) -> None:
        metadata: dict[str, Any] = {
            "scan_id": str(task.scan_id),
            "task_type": task.task_type.value,
            "status": task.status.value,
            "attempt_count": task.attempt_count,
            "max_attempts": task.max_attempts,
        }
        metadata.update(extra)
        session.add(
            AuditLog(
                tenant_id=task.tenant_id,
                actor=actor,
                action=action,
                resource_type=AUDIT_RESOURCE_TYPE,
                resource_id=str(task.id),
                event_metadata=metadata,
            )
        )

    @staticmethod
    def _require_owner(task: ScanTask, agent_id: str) -> None:
        if task.assigned_agent_id != agent_id:
            raise TaskNotOwnedError(
                task.status.value, task.status.value, "Task is not claimed by this agent"
            )

    def _require_live_lease(self, task: ScanTask, target: TaskStatus) -> None:
        """Refuse holder actions on a claimed/running task whose lease has expired."""
        if (
            task.status in _OWNED_STATES
            and task.lease_expires_at is not None
            and task.lease_expires_at <= self._now()
        ):
            raise TaskLeaseExpiredError(
                task.status.value, target.value, "The task lease has expired; release the task"
            )

    def _apply(
        self,
        session: Session,
        task: ScanTask,
        event: TaskEvent,
        actor: str,
        extra: Mapping[str, Any] | None = None,
    ) -> TaskView:
        """Shared tail of every transition: plan, timestamp, audit, flush, view."""
        transition = plan_task_transition(task.status, event)
        if not transition.changed:
            return _view(task, changed=False)
        now = self._now()
        before = task.status
        lease_extra: dict[str, Any] = {}
        if event is TaskEvent.CLAIM:
            task.claimed_at = max(now, task.created_at)
            task.next_retry_at = None
            task.lease_expires_at = task.claimed_at + self._lease
        elif event is TaskEvent.START:
            task.started_at = max(now, task.claimed_at or task.created_at)
            task.attempt_count += 1
            # Renew, never shorten, the lease when work begins.
            renewed = task.started_at + self._lease
            if task.lease_expires_at is None or renewed > task.lease_expires_at:
                task.lease_expires_at = renewed
        elif event in (TaskEvent.COMPLETE, TaskEvent.FAIL, TaskEvent.CANCEL):
            floor = task.started_at or task.claimed_at or task.created_at
            task.completed_at = max(now, floor)
            task.lease_expires_at = None
        elif event in (TaskEvent.RELEASE, TaskEvent.RETRY):
            task.assigned_agent_id = None
            task.claimed_at = None
            task.started_at = None
            task.completed_at = None
            task.lease_expires_at = None
        if event in (TaskEvent.CLAIM, TaskEvent.START) and task.lease_expires_at is not None:
            lease_extra["lease_expires_at"] = task.lease_expires_at.isoformat()
        task.status = transition.target
        self._audit(
            session,
            task,
            TASK_AUDIT_ACTIONS[event],
            actor,
            {"from_status": before.value, **lease_extra, **(extra or {})},
        )
        session.flush()
        session.refresh(task)  # server-side updated_at
        return _view(task)

    # ------------------------------------------------------------------ operator operations

    def create_task(
        self,
        *,
        tenant_id: uuid.UUID,
        scan_id: uuid.UUID,
        task_type: TaskType | str,
        actor: str,
        priority: int = 50,
        max_attempts: int = 3,
        parameters: Mapping[str, Any] | None = None,
    ) -> TaskView:
        """Create a ``pending`` task for an open scan of ``tenant_id``.

        Raises:
            ScanNotFoundError: no such scan for this tenant.
            InvalidTaskConfigurationError: bad type, bounds, parameters or actor, or the
                scan is already finished.
        """
        tenant_id = _require_uuid("tenant_id", tenant_id)
        scan_id = _require_uuid("scan_id", scan_id)
        actor = _require_actor(actor)
        try:
            kind = TaskType(task_type)
        except ValueError:
            raise InvalidTaskConfigurationError(
                f"task_type must be one of: {', '.join(t.value for t in TaskType)}"
            ) from None
        if (
            isinstance(priority, bool)
            or not isinstance(priority, int)
            or not (MIN_PRIORITY <= priority <= MAX_PRIORITY)
        ):
            raise InvalidTaskConfigurationError(
                f"priority must be an integer between {MIN_PRIORITY} and {MAX_PRIORITY}"
            )
        if (
            isinstance(max_attempts, bool)
            or not isinstance(max_attempts, int)
            or not (1 <= max_attempts <= MAX_ATTEMPTS_LIMIT)
        ):
            raise InvalidTaskConfigurationError(
                f"max_attempts must be an integer between 1 and {MAX_ATTEMPTS_LIMIT}"
            )
        clean = validate_parameters(kind, parameters)
        with self._transaction(tenant_id) as session:
            scan = self._scan(session, scan_id, tenant_id)
            task = self._insert_task(
                session,
                scan,
                kind,
                actor,
                priority=priority,
                max_attempts=max_attempts,
                parameters=clean,
            )
            return _view(task)

    # Session-aware internals. They run inside a caller-owned transaction and never
    # commit, so a coordinator can combine them with scan changes atomically
    # (``backend.orchestrator.coordinator``). Inputs must already be validated.

    def _insert_task(
        self,
        session: Session,
        scan: Scan,
        kind: TaskType,
        actor: str,
        *,
        priority: int,
        max_attempts: int,
        parameters: dict[str, Any],
        audit_extra: Mapping[str, Any] | None = None,
    ) -> ScanTask:
        """Insert a ``pending`` task for ``scan`` (already loaded for the caller's tenant)
        with its ``task.created`` audit event. ``parameters`` must come from
        :func:`validate_parameters`."""
        if scan.status not in repo.OPEN_SCAN_STATES:
            raise InvalidTaskConfigurationError(f"Cannot add tasks to a {scan.status.value} scan")
        task = ScanTask(
            id=uuid.uuid4(),
            tenant_id=scan.tenant_id,
            scan_id=scan.id,
            task_type=kind,
            status=TaskStatus.PENDING,
            priority=priority,
            max_attempts=max_attempts,
            attempt_count=0,
            parameters=parameters,
        )
        session.add(task)
        session.flush()
        session.refresh(task)
        self._audit(
            session,
            task,
            TASK_AUDIT_ACTIONS["create"],
            actor,
            {"priority": priority, "parameter_keys": sorted(parameters), **(audit_extra or {})},
        )
        return task

    def _cancel_open_in(
        self,
        session: Session,
        scan_id: uuid.UUID,
        tenant_id: uuid.UUID,
        actor: str,
        audit_extra: Mapping[str, Any] | None = None,
    ) -> list[TaskView]:
        """Lock and cancel every pending/claimed/running task of a scan (no commit).
        Completed, failed and cancelled tasks are not touched."""
        return [
            self._apply(session, task, TaskEvent.CANCEL, actor, audit_extra)
            for task in repo.lock_open_tasks(session, scan_id, tenant_id)
        ]

    def assign_task(
        self, task_id: uuid.UUID, *, tenant_id: uuid.UUID, agent_id: str, actor: str
    ) -> TaskView:
        """Reserve a ``pending`` task for ``agent_id`` (only that agent may claim it)."""
        task_id = _require_uuid("task_id", task_id)
        tenant_id = _require_uuid("tenant_id", tenant_id)
        agent_id = _require_agent_id(agent_id)
        actor = _require_actor(actor)
        with self._transaction(tenant_id) as session:
            return self._assign_in(session, task_id, tenant_id, agent_id, actor)

    def _assign_in(
        self,
        session: Session,
        task_id: uuid.UUID,
        tenant_id: uuid.UUID,
        agent_id: str,
        actor: str,
    ) -> TaskView:
        """:meth:`assign_task` inside the caller's transaction (arguments validated)."""
        task = self._locked_task(session, task_id, tenant_id)
        if task.status is not TaskStatus.PENDING:
            raise InvalidTaskTransitionError(
                task.status.value, task.status.value, "Only pending tasks can be assigned"
            )
        if task.assigned_agent_id == agent_id:
            return _view(task, changed=False)
        previous = task.assigned_agent_id
        task.assigned_agent_id = agent_id
        self._audit(
            session,
            task,
            TASK_AUDIT_ACTIONS["assign"],
            actor,
            {"agent_id": agent_id, "previous_agent_id": previous},
        )
        session.flush()
        session.refresh(task)
        return _view(task)

    def cancel_task(self, task_id: uuid.UUID, *, tenant_id: uuid.UUID, actor: str) -> TaskView:
        """Cancel a pending, claimed or running task. Repeating it is idempotent."""
        task_id = _require_uuid("task_id", task_id)
        tenant_id = _require_uuid("tenant_id", tenant_id)
        actor = _require_actor(actor)
        with self._transaction(tenant_id) as session:
            task = self._locked_task(session, task_id, tenant_id)
            return self._apply(session, task, TaskEvent.CANCEL, actor)

    def cancel_open_tasks(
        self, scan_id: uuid.UUID, *, tenant_id: uuid.UUID, actor: str
    ) -> list[TaskView]:
        """Cancel every pending/claimed/running task of a scan (e.g. after the scan was
        cancelled), atomically. Returns the cancelled tasks."""
        scan_id = _require_uuid("scan_id", scan_id)
        tenant_id = _require_uuid("tenant_id", tenant_id)
        actor = _require_actor(actor)
        with self._transaction(tenant_id) as session:
            if repo.get_scan(session, scan_id, tenant_id) is None:
                raise ScanNotFoundError(f"Scan {scan_id} not found")
            return self._cancel_open_in(session, scan_id, tenant_id, actor)

    def retry_task(
        self,
        task_id: uuid.UUID,
        *,
        tenant_id: uuid.UUID,
        actor: str,
        retry_at: datetime | None = None,
    ) -> TaskView:
        """Schedule a failed task again: ``failed → pending``.

        ``retry_at`` (timezone-aware, at most 30 days ahead) delays eligibility for
        claiming; ``None`` means immediately. Keeps the last failure category and code;
        the full history is in the audit log.

        Raises:
            TaskRetryLimitReachedError: ``attempt_count`` has reached ``max_attempts``.
            TaskRetryNotAllowedError: the task is not failed, or its scan is finished.
        """
        task_id = _require_uuid("task_id", task_id)
        tenant_id = _require_uuid("tenant_id", tenant_id)
        actor = _require_actor(actor)
        if retry_at is not None and (not isinstance(retry_at, datetime) or retry_at.tzinfo is None):
            raise InvalidTaskConfigurationError("retry_at must be a timezone-aware datetime")
        with self._transaction(tenant_id) as session:
            task = self._locked_task(session, task_id, tenant_id)
            return self._retry_in(session, task, tenant_id, actor, retry_at)

    def _retry_in(
        self,
        session: Session,
        task: ScanTask,
        tenant_id: uuid.UUID,
        actor: str,
        retry_at: datetime | None,
        audit_extra: Mapping[str, Any] | None = None,
    ) -> TaskView:
        """:meth:`retry_task` on an already locked task (no commit). Lease recovery
        reuses it, so recovery obeys exactly the same retry limits."""
        if task.status is not TaskStatus.FAILED:
            raise TaskRetryNotAllowedError(
                task.status.value,
                TaskStatus.PENDING.value,
                f"Only failed tasks can be retried (task is {task.status.value})",
            )
        if task.attempt_count >= task.max_attempts:
            raise TaskRetryLimitReachedError(
                task.status.value,
                TaskStatus.PENDING.value,
                f"Task has used all {task.max_attempts} attempts",
            )
        scan = self._scan(session, task.scan_id, tenant_id)
        if scan.status not in repo.OPEN_SCAN_STATES:
            raise TaskRetryNotAllowedError(
                task.status.value,
                TaskStatus.PENDING.value,
                f"Cannot retry a task of a {scan.status.value} scan",
            )
        now = self._now()
        if retry_at is not None and retry_at > now + MAX_RETRY_DELAY:
            raise InvalidTaskConfigurationError("retry_at must be at most 30 days ahead")
        task.next_retry_at = retry_at.astimezone(UTC) if retry_at else None
        return self._apply(
            session,
            task,
            TaskEvent.RETRY,
            actor,
            {
                "next_retry_at": task.next_retry_at.isoformat() if task.next_retry_at else None,
                "failure_category": task.failure_category.value if task.failure_category else None,
                **(audit_extra or {}),
            },
        )

    # ------------------------------------------------------------------ agent operations
    #
    # Each public method validates its arguments and runs one transaction. The ``_*_in``
    # variants hold the logic and run inside a caller's transaction, so the agent API can
    # combine them with an agent-identity lock without duplicating any rule.

    def claim_task(self, task_id: uuid.UUID, *, tenant_id: uuid.UUID, agent_id: str) -> TaskView:
        """Claim a specific ``pending`` task for ``agent_id``.

        A repeat claim by the holder is idempotent.

        Raises:
            TaskAlreadyClaimedError: claimed by, or reserved for, another agent.
            TaskNotReadyError: its retry time is in the future.
            InvalidTaskTransitionError: the task is not pending, or its scan is finished.
        """
        task_id = _require_uuid("task_id", task_id)
        tenant_id = _require_uuid("tenant_id", tenant_id)
        agent_id = _require_agent_id(agent_id)
        with self._transaction(tenant_id) as session:
            return self._claim_in(session, task_id, tenant_id, agent_id)

    def _claim_in(
        self, session: Session, task_id: uuid.UUID, tenant_id: uuid.UUID, agent_id: str
    ) -> TaskView:
        task = self._locked_task(session, task_id, tenant_id)
        if task.status in (TaskStatus.CLAIMED, TaskStatus.RUNNING):
            if task.assigned_agent_id != agent_id:
                raise TaskAlreadyClaimedError(
                    task.status.value, TaskStatus.CLAIMED.value, "Task is held by another agent"
                )
            self._require_live_lease(task, TaskStatus.CLAIMED)
            if task.status is TaskStatus.CLAIMED:
                return _view(task, changed=False)
        if task.status is TaskStatus.PENDING:
            if task.assigned_agent_id not in (None, agent_id):
                raise TaskAlreadyClaimedError(
                    task.status.value,
                    TaskStatus.CLAIMED.value,
                    "Task is reserved for another agent",
                )
            if task.next_retry_at is not None and task.next_retry_at > self._now():
                raise TaskNotReadyError(
                    task.status.value, TaskStatus.CLAIMED.value, "Task retry time not reached"
                )
            scan = self._scan(session, task.scan_id, tenant_id)
            if scan.status not in repo.OPEN_SCAN_STATES:
                raise InvalidTaskTransitionError(
                    task.status.value,
                    TaskStatus.CLAIMED.value,
                    f"Cannot claim a task of a {scan.status.value} scan",
                )
            task.assigned_agent_id = agent_id
        return self._apply(
            session, task, TaskEvent.CLAIM, f"agent:{agent_id}", {"agent_id": agent_id}
        )

    def claim_next_task(
        self,
        *,
        tenant_id: uuid.UUID,
        agent_id: str,
        task_types: Iterable[TaskType] | None = None,
        scan_id: uuid.UUID | None = None,
    ) -> TaskView | None:
        """Atomically claim the highest-priority claimable task (``SKIP LOCKED``), or
        return ``None``. Concurrent agents never receive the same task."""
        tenant_id = _require_uuid("tenant_id", tenant_id)
        agent_id = _require_agent_id(agent_id)
        types = _task_types(task_types)
        if scan_id is not None:
            scan_id = _require_uuid("scan_id", scan_id)
        with self._transaction(tenant_id) as session:
            return self._claim_next_in(session, tenant_id, agent_id, types, scan_id)

    def _claim_next_in(
        self,
        session: Session,
        tenant_id: uuid.UUID,
        agent_id: str,
        task_types: list[TaskType] | None,
        scan_id: uuid.UUID | None,
    ) -> TaskView | None:
        task = repo.next_claimable(
            session,
            tenant_id=tenant_id,
            agent_id=agent_id,
            now=self._now(),
            task_types=task_types,
            scan_id=scan_id,
        )
        if task is None:
            return None
        task.assigned_agent_id = agent_id
        return self._apply(
            session, task, TaskEvent.CLAIM, f"agent:{agent_id}", {"agent_id": agent_id}
        )

    def start_task(self, task_id: uuid.UUID, *, tenant_id: uuid.UUID, agent_id: str) -> TaskView:
        """``claimed → running`` by the holder; consumes one attempt. The scan must be
        running."""
        task_id = _require_uuid("task_id", task_id)
        tenant_id = _require_uuid("tenant_id", tenant_id)
        agent_id = _require_agent_id(agent_id)
        with self._transaction(tenant_id) as session:
            return self._start_in(session, task_id, tenant_id, agent_id)

    def _start_in(
        self, session: Session, task_id: uuid.UUID, tenant_id: uuid.UUID, agent_id: str
    ) -> TaskView:
        task = self._locked_task(session, task_id, tenant_id)
        self._require_owner(task, agent_id)
        self._require_live_lease(task, TaskStatus.RUNNING)
        if task.status is TaskStatus.CLAIMED:
            scan = self._scan(session, task.scan_id, tenant_id)
            if scan.status is not ScanStatus.RUNNING:
                raise InvalidTaskTransitionError(
                    task.status.value,
                    TaskStatus.RUNNING.value,
                    f"Cannot start a task while its scan is {scan.status.value}",
                )
            if task.attempt_count >= task.max_attempts:
                raise TaskRetryLimitReachedError(
                    task.status.value, TaskStatus.RUNNING.value, "No attempts left"
                )
        return self._apply(
            session,
            task,
            TaskEvent.START,
            f"agent:{agent_id}",
            {"agent_id": agent_id, "attempt": task.attempt_count + 1},
        )

    def complete_task(self, task_id: uuid.UUID, *, tenant_id: uuid.UUID, agent_id: str) -> TaskView:
        """``running → completed`` by the holder. Repeating it is idempotent.

        The scan must still be running: a task cannot complete after its scan was
        cancelled (or otherwise finished)."""
        task_id = _require_uuid("task_id", task_id)
        tenant_id = _require_uuid("tenant_id", tenant_id)
        agent_id = _require_agent_id(agent_id)
        with self._transaction(tenant_id) as session:
            return self._complete_in(session, task_id, tenant_id, agent_id)

    def _complete_in(
        self, session: Session, task_id: uuid.UUID, tenant_id: uuid.UUID, agent_id: str
    ) -> TaskView:
        task = self._locked_task(session, task_id, tenant_id)
        self._require_owner(task, agent_id)
        self._require_live_lease(task, TaskStatus.COMPLETED)
        if task.status is TaskStatus.RUNNING:
            self._require_running_scan(session, task, tenant_id, TaskStatus.COMPLETED)
        return self._apply(
            session, task, TaskEvent.COMPLETE, f"agent:{agent_id}", {"agent_id": agent_id}
        )

    def _require_running_scan(
        self, session: Session, task: ScanTask, tenant_id: uuid.UUID, target: TaskStatus
    ) -> None:
        scan = self._scan(session, task.scan_id, tenant_id)
        if scan.status is not ScanStatus.RUNNING:
            verb = "complete" if target is TaskStatus.COMPLETED else "fail"
            raise InvalidTaskTransitionError(
                task.status.value,
                target.value,
                f"Cannot {verb} a task while its scan is {scan.status.value}",
            )

    def fail_task(
        self,
        task_id: uuid.UUID,
        *,
        tenant_id: uuid.UUID,
        agent_id: str,
        category: FailureCategory | str,
        failure_code: str | None = None,
    ) -> TaskView:
        """``running → failed`` by the holder, with a safe category and optional short code
        (free text and raw messages are rejected). Repeating it is idempotent.

        Like completion, the scan must still be running (Day 13): a task of a cancelled
        or finished scan cannot report a failure."""
        task_id = _require_uuid("task_id", task_id)
        tenant_id = _require_uuid("tenant_id", tenant_id)
        agent_id = _require_agent_id(agent_id)
        failure, failure_code = _failure(category, failure_code)
        with self._transaction(tenant_id) as session:
            return self._fail_in(session, task_id, tenant_id, agent_id, failure, failure_code)

    def _fail_in(
        self,
        session: Session,
        task_id: uuid.UUID,
        tenant_id: uuid.UUID,
        agent_id: str,
        failure: FailureCategory,
        failure_code: str | None,
    ) -> TaskView:
        task = self._locked_task(session, task_id, tenant_id)
        self._require_owner(task, agent_id)
        self._require_live_lease(task, TaskStatus.FAILED)
        if task.status is TaskStatus.RUNNING:
            self._require_running_scan(session, task, tenant_id, TaskStatus.FAILED)
            task.failure_category = failure
            task.failure_code = failure_code
        return self._apply(
            session,
            task,
            TaskEvent.FAIL,
            f"agent:{agent_id}",
            {
                "agent_id": agent_id,
                "failure_category": failure.value,
                "failure_code": failure_code,
                "retry_eligible": task.attempt_count < task.max_attempts,
            },
        )

    def release_task(self, task_id: uuid.UUID, *, tenant_id: uuid.UUID, agent_id: str) -> TaskView:
        """``claimed → pending`` by the holder (back to the pool; any reservation is
        cleared). Consumes no attempt."""
        task_id = _require_uuid("task_id", task_id)
        tenant_id = _require_uuid("tenant_id", tenant_id)
        agent_id = _require_agent_id(agent_id)
        with self._transaction(tenant_id) as session:
            return self._release_in(session, task_id, tenant_id, agent_id)

    def _release_in(
        self, session: Session, task_id: uuid.UUID, tenant_id: uuid.UUID, agent_id: str
    ) -> TaskView:
        task = self._locked_task(session, task_id, tenant_id)
        self._require_owner(task, agent_id)
        return self._apply(
            session, task, TaskEvent.RELEASE, f"agent:{agent_id}", {"agent_id": agent_id}
        )

    def extend_lease(
        self,
        task_id: uuid.UUID,
        *,
        tenant_id: uuid.UUID,
        agent_id: str,
        duration: timedelta | int | None = None,
    ) -> TaskView:
        """Extend the holder's lease on a claimed or running task to ``now + duration``
        (default: the service lease). The lease only ever moves forward.

        Raises:
            TaskNotOwnedError: another agent (or nobody) holds the task.
            TaskLeaseExpiredError: the lease already expired (release the task instead).
            InvalidTaskTransitionError: the task is not claimed or running.
        """
        task_id = _require_uuid("task_id", task_id)
        tenant_id = _require_uuid("tenant_id", tenant_id)
        agent_id = _require_agent_id(agent_id)
        length = self._lease if duration is None else check_lease_duration(duration)
        with self._transaction(tenant_id) as session:
            return self._extend_lease_in(session, task_id, tenant_id, agent_id, length)

    def _extend_lease_in(
        self,
        session: Session,
        task_id: uuid.UUID,
        tenant_id: uuid.UUID,
        agent_id: str,
        duration: timedelta,
    ) -> TaskView:
        task = self._locked_task(session, task_id, tenant_id)
        self._require_owner(task, agent_id)
        if task.status not in _OWNED_STATES:
            raise InvalidTaskTransitionError(
                task.status.value,
                task.status.value,
                f"Only claimed or running tasks have a lease (task is {task.status.value})",
            )
        self._require_live_lease(task, task.status)
        previous = task.lease_expires_at
        target = self._now() + duration
        if previous is not None and target <= previous:
            return _view(task, changed=False)
        task.lease_expires_at = target
        self._audit(
            session,
            task,
            TASK_AUDIT_ACTIONS["extend"],
            f"agent:{agent_id}",
            {
                "agent_id": agent_id,
                "lease_expires_at": target.isoformat(),
                "lease_seconds": int(duration.total_seconds()),
            },
        )
        session.flush()
        session.refresh(task)
        return _view(task)

    # ------------------------------------------------------------------ queries

    def get_task(self, task_id: uuid.UUID, *, tenant_id: uuid.UUID) -> TaskView:
        task_id = _require_uuid("task_id", task_id)
        tenant_id = _require_uuid("tenant_id", tenant_id)
        with self._transaction(tenant_id) as session:
            task = repo.get_task(session, task_id, tenant_id)
            if task is None:
                raise TaskNotFoundError(f"Task {task_id} not found")
            return _view(task, changed=False)

    def list_scan_tasks(
        self,
        scan_id: uuid.UUID,
        *,
        tenant_id: uuid.UUID,
        statuses: Iterable[TaskStatus] | None = None,
    ) -> list[TaskView]:
        """Tasks of a scan, highest priority first."""
        scan_id = _require_uuid("scan_id", scan_id)
        tenant_id = _require_uuid("tenant_id", tenant_id)
        with self._transaction(tenant_id) as session:
            if repo.get_scan(session, scan_id, tenant_id) is None:
                raise ScanNotFoundError(f"Scan {scan_id} not found")
            return [
                _view(t, changed=False)
                for t in repo.list_for_scan(session, scan_id, tenant_id, statuses)
            ]

    def page_scan_tasks(
        self,
        scan_id: uuid.UUID,
        *,
        tenant_id: uuid.UUID,
        statuses: Iterable[TaskStatus] | None = None,
        task_types: Iterable[TaskType] | None = None,
        limit: int = DEFAULT_PAGE_SIZE,
        offset: int = 0,
    ) -> Page[TaskView]:
        """One page of a scan's tasks (highest priority first, stable order), optionally
        filtered by status and type.

        Raises:
            ScanNotFoundError: no such scan for this tenant.
            InvalidTaskConfigurationError: unknown status or task type.
            InvalidPageError: ``limit`` 1-100 / ``offset`` 0-10000 violated.
        """
        scan_id = _require_uuid("scan_id", scan_id)
        tenant_id = _require_uuid("tenant_id", tenant_id)
        try:
            wanted_statuses = [TaskStatus(s) for s in statuses] if statuses is not None else None
            wanted_types = [TaskType(t) for t in task_types] if task_types is not None else None
        except ValueError:
            raise InvalidTaskConfigurationError(
                "statuses or task_types contains an unknown value"
            ) from None
        limit, offset = check_page(limit, offset)
        with self._transaction(tenant_id) as session:
            if repo.get_scan(session, scan_id, tenant_id) is None:
                raise ScanNotFoundError(f"Scan {scan_id} not found")
            rows, total = repo.page_for_scan(
                session,
                scan_id,
                tenant_id,
                statuses=wanted_statuses,
                task_types=wanted_types,
                limit=limit,
                offset=offset,
            )
            return Page(
                items=[_view(t, changed=False) for t in rows],
                total=total,
                limit=limit,
                offset=offset,
            )
