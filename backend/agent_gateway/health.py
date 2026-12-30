"""Scanner Agent operational health (Day 14).

Registration status (``pending``/``approved``/``revoked``) and operational status
(``active``/``inactive``) are decisions made by operators. *Health* is an observation:
whether an agent that is allowed to work is actually talking to the Core. It is derived
only from ``agents.last_seen_at``, which the Core sets from its own clock on check-in and
heartbeat. Client-supplied timestamps are never used.

States (see :func:`evaluate_health`):

* ``active``: approved, operationally active, and seen within ``inactive_after``.
* ``inactive``: approved and active but silent for longer than ``inactive_after``, or
  not allowed to work at all (pending, revoked, or deactivated). Never healthy.
* ``unreachable``: approved and active but silent for longer than ``unreachable_after``,
  or never seen.

The evaluated state is also stored (``agents.health_status``/``health_changed_at``) so
that a *change* can be detected and audited once (``agent.health_changed``). Repeated
evaluations without a change write nothing. API responses always compute health live
from ``last_seen_at``; the stored value is only as fresh as the last maintenance pass,
check-in or heartbeat.
"""

import uuid
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.agent_registry.service import AgentRegistryService
from backend.store import tenancy
from backend.store.models import (
    Agent,
    AgentHealth,
    AgentHealthReason,
    AgentOperationalStatus,
    AgentRegistrationStatus,
)

ACTION_HEALTH_CHANGED: Final = "agent.health_changed"
HEALTH_ACTOR: Final = "system:agent-health"
DEFAULT_HEARTBEAT_INTERVAL: Final = timedelta(seconds=30)
DEFAULT_INACTIVE_AFTER: Final = timedelta(seconds=90)
DEFAULT_UNREACHABLE_AFTER: Final = timedelta(seconds=600)


@dataclass(frozen=True, slots=True)
class HealthThresholds:
    """Heartbeat interval and silence thresholds. ``interval < inactive < unreachable``."""

    heartbeat_interval: timedelta = DEFAULT_HEARTBEAT_INTERVAL
    inactive_after: timedelta = DEFAULT_INACTIVE_AFTER
    unreachable_after: timedelta = DEFAULT_UNREACHABLE_AFTER

    def __post_init__(self) -> None:
        if not (
            timedelta(0) < self.heartbeat_interval < self.inactive_after < self.unreachable_after
        ):
            raise ValueError(
                "health thresholds must satisfy 0 < heartbeat_interval < inactive_after "
                "< unreachable_after"
            )

    @classmethod
    def from_seconds(cls, interval: int, inactive: int, unreachable: int) -> "HealthThresholds":
        return cls(
            timedelta(seconds=interval), timedelta(seconds=inactive), timedelta(seconds=unreachable)
        )


@dataclass(frozen=True, slots=True)
class HealthAssessment:
    health: AgentHealth
    reason: AgentHealthReason


def evaluate_health(
    registration_status: AgentRegistrationStatus,
    operational_status: AgentOperationalStatus,
    last_seen_at: datetime | None,
    now: datetime,
    thresholds: HealthThresholds,
) -> HealthAssessment:
    """Pure health rule. ``now`` is server time; ``last_seen_at`` was set by the server.

    Silence of exactly ``inactive_after`` is still ``active``; exactly
    ``unreachable_after`` is still ``inactive``. A ``last_seen_at`` in the future (clock
    differences between Core nodes) counts as just seen.
    """
    if registration_status is AgentRegistrationStatus.REVOKED:
        return HealthAssessment(AgentHealth.INACTIVE, AgentHealthReason.REVOKED)
    if registration_status is not AgentRegistrationStatus.APPROVED:
        return HealthAssessment(AgentHealth.INACTIVE, AgentHealthReason.NOT_APPROVED)
    if operational_status is not AgentOperationalStatus.ACTIVE:
        return HealthAssessment(AgentHealth.INACTIVE, AgentHealthReason.DEACTIVATED)
    if last_seen_at is None:
        return HealthAssessment(AgentHealth.UNREACHABLE, AgentHealthReason.NEVER_SEEN)
    silence = now - last_seen_at
    if silence <= thresholds.inactive_after:
        return HealthAssessment(AgentHealth.ACTIVE, AgentHealthReason.HEARTBEAT_OK)
    if silence <= thresholds.unreachable_after:
        return HealthAssessment(AgentHealth.INACTIVE, AgentHealthReason.HEARTBEAT_LATE)
    return HealthAssessment(AgentHealth.UNREACHABLE, AgentHealthReason.HEARTBEAT_MISSING)


def assess(agent: Agent, now: datetime, thresholds: HealthThresholds) -> HealthAssessment:
    return evaluate_health(
        agent.registration_status, agent.operational_status, agent.last_seen_at, now, thresholds
    )


def record_health(
    session: Session, agent: Agent, assessment: HealthAssessment, now: datetime, actor: str
) -> bool:
    """Store ``assessment`` on a row the caller has locked ``FOR UPDATE``, auditing the
    change. Returns False (and writes nothing) when the stored state already matches."""
    previous = agent.health_status
    if previous is assessment.health:
        return False
    agent.health_status = assessment.health
    agent.health_changed_at = now
    AgentRegistryService._audit(
        session,
        agent,
        ACTION_HEALTH_CHANGED,
        actor,
        {
            "from_health": previous.value if previous is not None else None,
            "health": assessment.health.value,
            "reason": assessment.reason.value,
        },
    )
    return True


@dataclass(frozen=True, slots=True)
class HealthPassResult:
    evaluated: int
    changed: int
    skipped_locked: int


class AgentHealthService:
    """Re-evaluates stored agent health; writes and audits only real changes."""

    def __init__(
        self,
        transaction: Callable[[uuid.UUID | None], AbstractContextManager[Session]],
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        thresholds: HealthThresholds | None = None,
    ) -> None:
        self._transaction = transaction
        self._clock = clock
        self.thresholds = thresholds or HealthThresholds()

    def _now(self) -> datetime:
        now = self._clock()
        return now if now.tzinfo else now.replace(tzinfo=UTC)

    def evaluate(self, *, tenant_id: uuid.UUID | None = None) -> HealthPassResult:
        """One pass over the agents of every tenant (or of one), one tenant at a time.

        Reads without locks first, so unchanged agents cost no write and no lock. Each
        agent whose state changed is then locked ``FOR UPDATE SKIP LOCKED`` (an agent
        busy with check-in, heartbeat or revocation is skipped; the next pass sees it),
        re-assessed under the lock, and updated with its audit event in one transaction.
        """
        now = self._now()
        results: list[HealthPassResult] = []
        tenancy.for_each_tenant(
            tenancy.tenant_ids(self._transaction) if tenant_id is None else [tenant_id],
            lambda tenant: results.append(self._evaluate_tenant(tenant, now)),
        )
        return HealthPassResult(
            evaluated=sum(r.evaluated for r in results),
            changed=sum(r.changed for r in results),
            skipped_locked=sum(r.skipped_locked for r in results),
        )

    def _evaluate_tenant(self, tenant_id: uuid.UUID, now: datetime) -> HealthPassResult:
        with self._transaction(tenant_id) as session:
            rows = session.execute(
                select(
                    Agent.id,
                    Agent.registration_status,
                    Agent.operational_status,
                    Agent.last_seen_at,
                    Agent.health_status,
                ).where(Agent.tenant_id == tenant_id)
            ).all()
        candidates = [
            row.id
            for row in rows
            if evaluate_health(
                row.registration_status,
                row.operational_status,
                row.last_seen_at,
                now,
                self.thresholds,
            ).health
            is not row.health_status
        ]
        changed = skipped = 0
        for agent_id in candidates:
            with self._transaction(tenant_id) as session:
                agent = session.scalars(
                    select(Agent)
                    .where(Agent.id == agent_id, Agent.tenant_id == tenant_id)
                    .with_for_update(skip_locked=True)
                ).one_or_none()
                if agent is None:  # locked by another writer, or deleted
                    skipped += 1
                    continue
                if record_health(
                    session, agent, assess(agent, now, self.thresholds), now, HEALTH_ACTOR
                ):
                    changed += 1
        return HealthPassResult(evaluated=len(rows), changed=changed, skipped_locked=skipped)
