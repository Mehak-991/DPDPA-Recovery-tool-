"""Task lease recovery (Day 14).

Takes claimed or running tasks back from agents that can no longer finish them:

* the task's lease has expired (the agent stopped heartbeating and stopped extending,
  crashed, or lost connectivity), or
* the holding agent was revoked, deactivated, is no longer approved, or no longer exists
  (recovered immediately, even while the lease is still valid).

An agent that is merely *unhealthy* (late heartbeats) but still holds a valid lease
keeps its task: no task is reassigned while a valid lease is held by an agent that is
allowed to work.

What recovery does, per task, in one transaction with its audit events:

* ``claimed`` → ``pending`` (RELEASE). No attempt was consumed, none is refunded.
* ``running`` → ``failed`` (FAIL, category ``timeout`` for an expired lease, else
  ``agent_error``; the failure code names the reason), then ``failed → pending``
  (RETRY) through the same rule as an operator retry, *if* attempts remain. Without
  attempts left the task stays ``failed`` and ``task.recovery_exhausted`` is audited.
* a claimed or running task whose scan is already finished → ``cancelled``.

Completed, failed and cancelled tasks are never selected, attempt counts are never
reset, and every change goes through the task state machine.

Concurrency: the candidate task is locked ``FOR UPDATE SKIP LOCKED``, so two recovery
processes never pick the same task, and a holder's concurrent start/complete/extend
(which also locks the task) either commits first (the task is re-checked and skipped if
no longer eligible) or waits and then sees the recovered task. The holder's agent row is
locked ``FOR SHARE SKIP LOCKED``, so revocation or reactivation cannot change it during
the decision; an agent row busy with check-in, heartbeat or revocation makes the task
wait for the next pass rather than block. If anything fails (including the audit
insert), the transaction rolls back and the task is unchanged. Since Day 16 such a
failure is isolated: the task is skipped for the rest of the call and counted in
``RecoveryResult.failed``, and the other candidates are still recovered. Only a failure
to select a candidate at all (the database is unusable) is raised.
"""

import logging
import uuid
from collections.abc import Callable, Collection
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Final

from sqlalchemy import String, and_, cast, or_, select
from sqlalchemy.orm import Session

from backend.orchestrator import task_repository as repo
from backend.orchestrator.service import DEFAULT_LOCK_TIMEOUT_MS
from backend.orchestrator.task_service import ScanTaskService
from backend.orchestrator.task_state_machine import TaskEvent
from backend.store import tenancy
from backend.store.models import (
    Agent,
    AgentOperationalStatus,
    AgentRegistrationStatus,
    FailureCategory,
    ScanTask,
    TaskStatus,
)

RECOVERY_ACTOR: Final = "system:lease-recovery"
logger = logging.getLogger(__name__)

ACTION_RECOVERED: Final = "task.recovered"
ACTION_RECOVERY_EXHAUSTED: Final = "task.recovery_exhausted"
DEFAULT_BATCH_LIMIT: Final = 100
MAX_BATCH_LIMIT: Final = 1000


class RecoveryReason(StrEnum):
    LEASE_EXPIRED = "lease_expired"
    AGENT_REVOKED = "agent_revoked"
    AGENT_DEACTIVATED = "agent_deactivated"
    AGENT_NOT_APPROVED = "agent_not_approved"
    AGENT_MISSING = "agent_missing"


class RecoveryOutcome(StrEnum):
    RELEASED = "released"
    RETRY_SCHEDULED = "retry_scheduled"
    EXHAUSTED = "exhausted"
    CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True)
class RecoveredTask:
    task_id: uuid.UUID
    tenant_id: uuid.UUID
    previous_agent_id: str
    from_status: TaskStatus
    reason: RecoveryReason
    outcome: RecoveryOutcome


@dataclass(frozen=True, slots=True)
class RecoveryResult:
    recovered: tuple[RecoveredTask, ...]
    skipped: int
    """Candidates left for a later pass (agent row busy, or no longer eligible)."""
    failed: int = 0
    """Candidates whose recovery transaction failed and was rolled back (Day 16); they
    are skipped for the rest of the call and retried by a later pass."""
    failed_task_ids: tuple[uuid.UUID, ...] = ()
    """Their ids, so a caller draining several batches can ``exclude`` them."""


def _reason(agent: Agent | None, task: ScanTask, now: datetime) -> RecoveryReason | None:
    """Why ``task`` must be recovered now, or ``None`` if its holder keeps it.
    Agent problems take precedence over expiry so the audit names the root cause."""
    if agent is None:
        return RecoveryReason.AGENT_MISSING
    if agent.registration_status is AgentRegistrationStatus.REVOKED:
        return RecoveryReason.AGENT_REVOKED
    if agent.registration_status is not AgentRegistrationStatus.APPROVED:
        return RecoveryReason.AGENT_NOT_APPROVED
    if agent.operational_status is not AgentOperationalStatus.ACTIVE:
        return RecoveryReason.AGENT_DEACTIVATED
    if task.lease_expires_at is None or task.lease_expires_at <= now:
        return RecoveryReason.LEASE_EXPIRED
    return None


class LeaseRecoveryService:
    """Recovers tasks with expired leases or unusable holders. Callable directly (tests,
    a CLI, or any scheduler); it starts no threads and needs no worker or queue."""

    def __init__(
        self,
        session_factory: Callable[[], Session],
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        lock_timeout_ms: int = DEFAULT_LOCK_TIMEOUT_MS,
    ) -> None:
        self.tasks = ScanTaskService(session_factory, clock=clock, lock_timeout_ms=lock_timeout_ms)
        self._clock = clock

    def _now(self) -> datetime:
        now = self._clock()
        return now if now.tzinfo else now.replace(tzinfo=UTC)

    def recover(
        self,
        *,
        tenant_id: uuid.UUID | None = None,
        limit: int = DEFAULT_BATCH_LIMIT,
        exclude: Collection[uuid.UUID] = (),
    ) -> RecoveryResult:
        """Recover up to ``limit`` tasks of every tenant (or of one), one tenant at a time
        and one transaction per task, so one failure never undoes another task's recovery.
        Tasks in ``exclude`` are not considered (for example ones that already failed in
        this pass)."""
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not (1 <= limit <= MAX_BATCH_LIMIT)
        ):
            raise ValueError(f"limit must be an integer between 1 and {MAX_BATCH_LIMIT}")
        if tenant_id is not None and not isinstance(tenant_id, uuid.UUID):
            raise ValueError("tenant_id must be a UUID")
        recovered: list[RecoveredTask] = []
        passed: set[uuid.UUID] = set(exclude)
        failures: list[uuid.UUID] = []
        tenancy.for_each_tenant(
            tenancy.tenant_ids(self.tasks._transaction) if tenant_id is None else [tenant_id],
            lambda tenant: self._recover_tenant(tenant, limit, recovered, passed, failures),
        )
        return RecoveryResult(
            recovered=tuple(recovered),
            skipped=len(passed) - len(failures) - len(set(exclude)),
            failed=len(failures),
            failed_task_ids=tuple(failures),
        )

    def _recover_tenant(
        self,
        tenant_id: uuid.UUID,
        limit: int,
        recovered: list[RecoveredTask],
        passed: set[uuid.UUID],
        failures: list[uuid.UUID],
    ) -> None:
        """Recover one tenant's tasks until ``recovered`` holds ``limit`` entries. The
        collections are shared by all tenants of the pass."""
        while len(recovered) < limit:
            candidate: uuid.UUID | None = None
            try:
                with self.tasks._transaction(tenant_id) as session:
                    task = self._next_candidate(session, self._now(), tenant_id, passed)
                    if task is None:
                        break
                    candidate = task.id
                    result = self._recover_one(session, task)
            except Exception as exc:
                if candidate is None:
                    raise  # no candidate could even be selected: the database is unusable
                # Isolate the failure (Day 16): this task's transaction was rolled back
                # (nothing changed, no audit event); skip it and recover the others.
                passed.add(candidate)
                failures.append(candidate)
                logger.warning(
                    "Recovery of one task failed (%s); rolled back and skipped",
                    type(exc).__name__,
                )
                continue
            # Counted only after the transaction committed.
            if result is None:
                passed.add(candidate)
            else:
                recovered.append(result)

    @staticmethod
    def _next_candidate(
        session: Session,
        now: datetime,
        tenant_id: uuid.UUID,
        passed: set[uuid.UUID],
    ) -> ScanTask | None:
        holder = and_(
            cast(Agent.id, String) == ScanTask.assigned_agent_id,
            Agent.tenant_id == ScanTask.tenant_id,
        )
        stmt = (
            select(ScanTask)
            .outerjoin(Agent, holder)
            .where(
                ScanTask.tenant_id == tenant_id,
                ScanTask.status.in_((TaskStatus.CLAIMED, TaskStatus.RUNNING)),
                or_(
                    ScanTask.lease_expires_at <= now,
                    Agent.id.is_(None),
                    Agent.registration_status != AgentRegistrationStatus.APPROVED,
                    Agent.operational_status != AgentOperationalStatus.ACTIVE,
                ),
            )
            .order_by(ScanTask.lease_expires_at, ScanTask.id)
            .limit(1)
            .with_for_update(skip_locked=True, of=ScanTask)
        )
        if passed:
            stmt = stmt.where(ScanTask.id.notin_(passed))
        return session.scalars(stmt).one_or_none()

    def _lock_holder(self, session: Session, task: ScanTask) -> tuple[bool, Agent | None]:
        """(busy, agent). ``busy`` when the agent row exists but is locked exclusively."""
        try:
            agent_id = uuid.UUID(task.assigned_agent_id or "")
        except ValueError:
            return False, None  # not a registry id: no such agent
        exists = session.scalar(
            select(Agent.id).where(Agent.id == agent_id, Agent.tenant_id == task.tenant_id)
        )
        if exists is None:
            return False, None
        agent = session.scalars(
            select(Agent)
            .where(Agent.id == agent_id, Agent.tenant_id == task.tenant_id)
            .with_for_update(read=True, skip_locked=True)
        ).one_or_none()
        return agent is None, agent

    def _recover_one(self, session: Session, task: ScanTask) -> RecoveredTask | None:
        busy, agent = self._lock_holder(session, task)
        if busy:
            return None
        now = self._now()
        reason = _reason(agent, task, now)
        if reason is None:
            return None  # renewed or otherwise no longer eligible
        previous_agent = task.assigned_agent_id or ""
        from_status = task.status
        lease = task.lease_expires_at
        scan = self.tasks._scan(session, task.scan_id, task.tenant_id)
        extra = {"recovery_reason": reason.value, "previous_agent_id": previous_agent}

        if scan.status not in repo.OPEN_SCAN_STATES:
            self.tasks._apply(session, task, TaskEvent.CANCEL, RECOVERY_ACTOR, extra)
            outcome = RecoveryOutcome.CANCELLED
        elif task.status is TaskStatus.CLAIMED:
            self.tasks._apply(session, task, TaskEvent.RELEASE, RECOVERY_ACTOR, extra)
            outcome = RecoveryOutcome.RELEASED
        else:
            task.failure_category = (
                FailureCategory.TIMEOUT
                if reason is RecoveryReason.LEASE_EXPIRED
                else FailureCategory.AGENT_ERROR
            )
            task.failure_code = reason.value
            self.tasks._apply(
                session,
                task,
                TaskEvent.FAIL,
                RECOVERY_ACTOR,
                {
                    **extra,
                    "failure_category": task.failure_category.value,
                    "failure_code": task.failure_code,
                    "retry_eligible": task.attempt_count < task.max_attempts,
                },
            )
            if task.attempt_count < task.max_attempts:
                self.tasks._retry_in(session, task, task.tenant_id, RECOVERY_ACTOR, None, extra)
                outcome = RecoveryOutcome.RETRY_SCHEDULED
            else:
                outcome = RecoveryOutcome.EXHAUSTED

        action = (
            ACTION_RECOVERY_EXHAUSTED
            if outcome is RecoveryOutcome.EXHAUSTED
            else (ACTION_RECOVERED)
        )
        self.tasks._audit(
            session,
            task,
            action,
            RECOVERY_ACTOR,
            {
                **extra,
                "from_status": from_status.value,
                "outcome": outcome.value,
                "lease_expires_at": lease.isoformat() if lease else None,
            },
        )
        session.flush()
        return RecoveredTask(
            task_id=task.id,
            tenant_id=task.tenant_id,
            previous_agent_id=previous_agent,
            from_status=from_status,
            reason=reason,
            outcome=outcome,
        )
