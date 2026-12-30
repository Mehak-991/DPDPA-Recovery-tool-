"""Agent gateway: what an authenticated Scanner Agent may do with the Core.

Check-in, heartbeat, task retrieval, claiming, start confirmation, release, and
completion or failure reports. Every method takes the :class:`AgentPrincipal` produced
by certificate authentication. The agent id and tenant come from that principal (the
registry), never from request data.

Guarantees:

* **Identity re-checked inside the transaction.** Each operation locks the agent row
  (``FOR SHARE`` for task operations, ``FOR UPDATE`` for check-in and heartbeat) and
  re-checks that it is still approved and active, with the same fingerprint. Revoke and
  deactivate lock the same row ``FOR UPDATE``, so no task operation can commit after a
  revocation committed.
* **No second task model.** Task operations call the existing
  :class:`ScanTaskService` logic (its session-aware ``_*_in`` variants), with its state
  machine, ownership rules, scan-status checks, attempt limits, row locks and audit
  events.
* **Visibility.** An agent sees and acts on only its own tasks (reserved for it,
  claimed or run by it) and the tenant's claimable pool. Anything else, including
  another agent's task, is reported as not found.
* **Safe data.** Parameter values (already allow-listed) are returned only for tasks
  the agent holds (claimed or running). Data-source names, references and credentials
  are never returned.

* **Leases and health (Day 14).** Claims carry a lease the holder can extend
  (:meth:`AgentGatewayService.extend_lease`). Check-in and heartbeat record server time
  and mark the agent's stored health ``active`` (audited once per change).

Lock order: agent, then task, then scan. Scan cancellation locks tasks then the scan,
and revocation locks only the agent, so the orders are compatible.
"""

import uuid
from collections.abc import Callable, Iterable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.agent_gateway.health import HealthThresholds, assess, record_health
from backend.agent_registry.authentication import AgentPrincipal, agent_status_failure
from backend.agent_registry.errors import AgentAuthenticationError, AgentAuthFailure
from backend.agent_registry.service import AgentRegistryService
from backend.common.config import Settings
from backend.orchestrator import task_repository as repo
from backend.orchestrator.errors import TaskNotFoundError
from backend.orchestrator.pagination import DEFAULT_PAGE_SIZE, Page, check_page
from backend.orchestrator.service import DEFAULT_LOCK_TIMEOUT_MS
from backend.orchestrator.task_service import (
    DEFAULT_LEASE,
    ScanTaskService,
    TaskView,
    _failure,
    _task_types,
    _view,
    check_lease_duration,
)
from backend.store.models import (
    Agent,
    AgentOperationalStatus,
    AgentRegistrationStatus,
    AuditLog,
    FailureCategory,
    ScanTask,
    TaskStatus,
    TaskType,
)

ACTION_CHECKED_IN: Final = "agent.checked_in"
ACTION_HEARTBEAT: Final = "agent.heartbeat"
DEFAULT_HEARTBEAT_AUDIT_INTERVAL: Final = timedelta(minutes=15)
HEARTBEAT_INTERVAL_SECONDS: Final = 30
"""Default interval the Core asks agents to use between heartbeats (advisory; configured
by ``AGENT_HEARTBEAT_INTERVAL_SECONDS``)."""
HELD_STATES: Final = frozenset({TaskStatus.CLAIMED, TaskStatus.RUNNING})


@dataclass(frozen=True, slots=True)
class AgentStatusView:
    agent_id: uuid.UUID
    name: str
    registration_status: AgentRegistrationStatus
    operational_status: AgentOperationalStatus
    cert_not_after: datetime
    last_seen_at: datetime
    server_time: datetime
    heartbeat_interval_seconds: int = HEARTBEAT_INTERVAL_SECONDS


@dataclass(frozen=True, slots=True)
class HeartbeatView:
    server_time: datetime


@dataclass(frozen=True, slots=True)
class AgentTaskView:
    """A task as one agent may see it."""

    task: TaskView
    source_id: uuid.UUID
    source_type: str
    held: bool
    """Claimed or running by this agent."""
    reserved: bool
    """Pending and reserved for this agent by an operator."""

    @property
    def parameters(self) -> Mapping[str, Any] | None:
        """Allow-listed parameter values, only for tasks this agent holds."""
        return dict(self.task.parameters) if self.held else None


class AgentGatewayService:
    def __init__(
        self,
        session_factory: Callable[[], Session],
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        lock_timeout_ms: int = DEFAULT_LOCK_TIMEOUT_MS,
        heartbeat_audit_interval: timedelta = DEFAULT_HEARTBEAT_AUDIT_INTERVAL,
        lease_duration: timedelta = DEFAULT_LEASE,
        health_thresholds: HealthThresholds | None = None,
    ) -> None:
        self.tasks = ScanTaskService(
            session_factory,
            clock=clock,
            lock_timeout_ms=lock_timeout_ms,
            lease_duration=lease_duration,
        )
        self._clock = clock
        self._heartbeat_audit_interval = heartbeat_audit_interval
        self.health_thresholds = health_thresholds or HealthThresholds()

    @classmethod
    def from_settings(
        cls, session_factory: Callable[[], Session], settings: Settings
    ) -> "AgentGatewayService":
        return cls(
            session_factory,
            lease_duration=timedelta(seconds=settings.task_lease_seconds),
            health_thresholds=HealthThresholds.from_seconds(
                settings.agent_heartbeat_interval_seconds,
                settings.agent_inactive_after_seconds,
                settings.agent_unreachable_after_seconds,
            ),
        )

    def _now(self) -> datetime:
        now = self._clock()
        return now if now.tzinfo else now.replace(tzinfo=UTC)

    # ------------------------------------------------------------------ identity

    def _transaction(self, principal: AgentPrincipal) -> AbstractContextManager[Session]:
        """A transaction limited to the agent's own tenant."""
        if not isinstance(principal, AgentPrincipal):
            raise AgentAuthenticationError(AgentAuthFailure.UNKNOWN_AGENT)
        return self.tasks._transaction(principal.tenant_id)

    @staticmethod
    def _lock_agent(session: Session, principal: AgentPrincipal, *, exclusive: bool) -> Agent:
        """Lock the principal's agent row and re-check that it may still act."""
        if not isinstance(principal, AgentPrincipal):
            raise AgentAuthenticationError(AgentAuthFailure.UNKNOWN_AGENT)
        agent = session.scalars(
            select(Agent)
            .where(Agent.id == principal.agent_id, Agent.tenant_id == principal.tenant_id)
            .with_for_update(read=not exclusive)
        ).one_or_none()
        if agent is None:
            raise AgentAuthenticationError(AgentAuthFailure.UNKNOWN_AGENT)
        if agent.cert_fingerprint_sha256 != principal.cert_fingerprint_sha256:
            raise AgentAuthenticationError(AgentAuthFailure.CERTIFICATE_MISMATCH)
        failure = agent_status_failure(agent)
        if failure is not None:
            raise AgentAuthenticationError(failure)
        return agent

    def _touch(self, agent: Agent) -> datetime:
        """Record server time as last seen. Monotonic: never moves backwards, so
        concurrent or reordered requests cannot leave an older value."""
        now = self._now()
        if agent.last_seen_at is None or agent.last_seen_at < now:
            agent.last_seen_at = now
        return now

    def _record_presence(self, session: Session, agent: Agent, actor: str) -> datetime:
        """Touch ``last_seen_at`` and store the resulting health (``active`` for an agent
        that passed :meth:`_lock_agent`). Writes and audits health only on a change."""
        now = self._touch(agent)
        record_health(session, agent, assess(agent, now, self.health_thresholds), now, actor)
        return now

    # ------------------------------------------------------------------ presence

    def check_in(self, principal: AgentPrincipal) -> AgentStatusView:
        """Record the agent's presence and return its status. Always audited."""
        with self._transaction(principal) as session:
            agent = self._lock_agent(session, principal, exclusive=True)
            now = self._record_presence(session, agent, principal.actor)
            AgentRegistryService._audit(session, agent, ACTION_CHECKED_IN, principal.actor, {})
            session.flush()
            last_seen = agent.last_seen_at
            assert last_seen is not None  # noqa: S101 - set by _touch
            return AgentStatusView(
                agent_id=agent.id,
                name=agent.name,
                registration_status=agent.registration_status,
                operational_status=agent.operational_status,
                cert_not_after=agent.cert_not_after,
                last_seen_at=last_seen,
                server_time=now,
                heartbeat_interval_seconds=int(
                    self.health_thresholds.heartbeat_interval.total_seconds()
                ),
            )

    def heartbeat(self, principal: AgentPrincipal) -> HeartbeatView:
        """Update ``last_seen_at`` with server time. Audited at most once per
        ``heartbeat_audit_interval`` per agent (the agent row lock serialises concurrent
        heartbeats, so the throttle cannot be raced)."""
        with self._transaction(principal) as session:
            agent = self._lock_agent(session, principal, exclusive=True)
            now = self._record_presence(session, agent, principal.actor)
            last_audited = session.scalar(
                select(func.max(AuditLog.timestamp)).where(
                    AuditLog.resource_type == "agent",
                    AuditLog.resource_id == str(agent.id),
                    AuditLog.action == ACTION_HEARTBEAT,
                )
            )
            due = last_audited is None or bool(
                session.scalar(select(func.now() - self._heartbeat_audit_interval >= last_audited))
            )
            if due:
                AgentRegistryService._audit(session, agent, ACTION_HEARTBEAT, principal.actor, {})
            session.flush()
            return HeartbeatView(server_time=now)

    # ------------------------------------------------------------------ tasks: read

    def _agent_view(
        self, session: Session, view: TaskView, principal: AgentPrincipal
    ) -> AgentTaskView:
        source = repo.source_of_scan(session, view.scan_id, principal.tenant_id)
        if source is None:  # pragma: no cover - scan_id is a foreign key
            raise TaskNotFoundError(f"Task {view.task_id} not found")
        mine = view.assigned_agent_id == str(principal.agent_id)
        return AgentTaskView(
            task=view,
            source_id=source[0],
            source_type=source[1],
            held=mine and view.status in HELD_STATES,
            reserved=mine and view.status is TaskStatus.PENDING,
        )

    def list_tasks(
        self,
        principal: AgentPrincipal,
        *,
        statuses: Iterable[TaskStatus] | None = None,
        task_types: Iterable[TaskType] | None = None,
        include_available: bool = False,
        limit: int = DEFAULT_PAGE_SIZE,
        offset: int = 0,
    ) -> Page[AgentTaskView]:
        """The agent's own tasks (default: pending, claimed and running), plus the
        tenant's claimable pool when ``include_available``."""
        wanted = [TaskStatus(s) for s in statuses] if statuses else list(repo.OPEN_TASK_STATES)
        types = _task_types(task_types)
        limit, offset = check_page(limit, offset)
        agent_id = str(principal.agent_id)
        with self._transaction(principal) as session:
            self._lock_agent(session, principal, exclusive=False)
            rows, total = repo.page_for_agent(
                session,
                principal.tenant_id,
                agent_id,
                now=self._now(),
                statuses=wanted,
                task_types=types,
                include_available=include_available,
                limit=limit,
                offset=offset,
            )
            items = []
            for task, source_id, source_type in rows:
                mine = task.assigned_agent_id == agent_id
                items.append(
                    AgentTaskView(
                        task=_view(task, changed=False),
                        source_id=source_id,
                        source_type=source_type,
                        held=mine and task.status in HELD_STATES,
                        reserved=mine and task.status is TaskStatus.PENDING,
                    )
                )
            return Page(items=items, total=total, limit=limit, offset=offset)

    def _visible_task(
        self, session: Session, principal: AgentPrincipal, task_id: uuid.UUID, *, claimable: bool
    ) -> ScanTask:
        """Lock the task if the agent may see it; otherwise report it as not found."""
        if not isinstance(task_id, uuid.UUID):
            raise TaskNotFoundError("Task not found")
        task = repo.get_task(session, task_id, principal.tenant_id, lock=True)
        if task is not None:
            if task.assigned_agent_id == str(principal.agent_id):
                return task
            if claimable and repo.is_available_to_agents(session, task, self._now()):
                return task
        raise TaskNotFoundError(f"Task {task_id} not found")

    def get_task(self, principal: AgentPrincipal, task_id: uuid.UUID) -> AgentTaskView:
        with self._transaction(principal) as session:
            self._lock_agent(session, principal, exclusive=False)
            task = self._visible_task(session, principal, task_id, claimable=True)
            return self._agent_view(session, _view(task, changed=False), principal)

    # ------------------------------------------------------------------ tasks: write

    def claim_next(
        self,
        principal: AgentPrincipal,
        *,
        task_types: Iterable[TaskType] | None = None,
        scan_id: uuid.UUID | None = None,
    ) -> AgentTaskView | None:
        types = _task_types(task_types)
        with self._transaction(principal) as session:
            self._lock_agent(session, principal, exclusive=False)
            view = self.tasks._claim_next_in(
                session, principal.tenant_id, str(principal.agent_id), types, scan_id
            )
            return self._agent_view(session, view, principal) if view is not None else None

    def claim(self, principal: AgentPrincipal, task_id: uuid.UUID) -> AgentTaskView:
        """Claim (acknowledge) a task reserved for this agent or in the pool."""
        with self._transaction(principal) as session:
            self._lock_agent(session, principal, exclusive=False)
            self._visible_task(session, principal, task_id, claimable=True)
            view = self.tasks._claim_in(
                session, task_id, principal.tenant_id, str(principal.agent_id)
            )
            return self._agent_view(session, view, principal)

    def _own(
        self,
        principal: AgentPrincipal,
        task_id: uuid.UUID,
        operation: Callable[[Session, uuid.UUID, uuid.UUID, str], TaskView],
    ) -> AgentTaskView:
        with self._transaction(principal) as session:
            self._lock_agent(session, principal, exclusive=False)
            self._visible_task(session, principal, task_id, claimable=False)
            view = operation(session, task_id, principal.tenant_id, str(principal.agent_id))
            return self._agent_view(session, view, principal)

    def start(self, principal: AgentPrincipal, task_id: uuid.UUID) -> AgentTaskView:
        """Confirm the start of a claimed task (consumes one attempt)."""
        return self._own(principal, task_id, self.tasks._start_in)

    def release(self, principal: AgentPrincipal, task_id: uuid.UUID) -> AgentTaskView:
        return self._own(principal, task_id, self.tasks._release_in)

    def complete(self, principal: AgentPrincipal, task_id: uuid.UUID) -> AgentTaskView:
        return self._own(principal, task_id, self.tasks._complete_in)

    def fail(
        self,
        principal: AgentPrincipal,
        task_id: uuid.UUID,
        *,
        category: FailureCategory | str,
        failure_code: str | None = None,
    ) -> AgentTaskView:
        failure, code = _failure(category, failure_code)

        def operation(s: Session, t: uuid.UUID, tenant: uuid.UUID, agent: str) -> TaskView:
            return self.tasks._fail_in(s, t, tenant, agent, failure, code)

        return self._own(principal, task_id, operation)

    def extend_lease(
        self,
        principal: AgentPrincipal,
        task_id: uuid.UUID,
        *,
        duration: timedelta | int | None = None,
    ) -> AgentTaskView:
        """Extend this agent's unexpired lease on a task it holds (claimed or running).
        ``duration`` defaults to the configured lease and is bounded (60-3600 s)."""
        length = self.tasks.lease_duration if duration is None else check_lease_duration(duration)

        def operation(s: Session, t: uuid.UUID, tenant: uuid.UUID, agent: str) -> TaskView:
            return self.tasks._extend_lease_in(s, t, tenant, agent, length)

        return self._own(principal, task_id, operation)
