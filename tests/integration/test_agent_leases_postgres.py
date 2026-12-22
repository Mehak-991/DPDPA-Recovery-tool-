"""Day 14: task leases, lease recovery and agent health against live PostgreSQL.

SYNTHETIC data only. Time is controlled with an explicit clock shared by the gateway,
recovery and health services, so expiry is tested without sleeping. Where the HTTP API
(real clock) is exercised, a lease is expired by moving ``lease_expires_at`` into the
past in the database.
"""

# The Day 13 fixtures (app, proxy, factory, org, other) are imported and requested by
# name, which ruff reports as redefinitions.
# ruff: noqa: F811

import uuid
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select, text, update
from sqlalchemy.engine import URL
from sqlalchemy.exc import OperationalError as SAOperationalError
from sqlalchemy.orm import Session, sessionmaker

from backend.agent_gateway import (
    AgentGatewayService,
    AgentHealthService,
    LeaseRecoveryService,
    RecoveryOutcome,
    RecoveryReason,
    maintenance,
)
from backend.agent_registry import AgentAuthenticator, AgentPrincipal
from backend.common.config import Settings
from backend.orchestrator.errors import (
    InvalidTaskTransitionError,
    TaskLeaseExpiredError,
    TaskNotFoundError,
    TaskNotOwnedError,
)
from backend.orchestrator.task_service import ScanTaskService
from backend.store.models import (
    Agent,
    AgentHealth,
    AuditLog,
    FailureCategory,
    ScanTask,
    TaskStatus,
    TaskType,
)
from tests.agent_certs import TestCert
from tests.integration.conftest import REPO_ROOT
from tests.integration.test_agent_channel_postgres import (  # noqa: F401 - fixtures used by name
    SENTINEL,
    Org,
    app,
    audit,
    bearer,
    factory,
    get,
    org,
    other,
    post,
    proxy,
    run_concurrently,
    task_row,
)

LEASE = timedelta(seconds=300)
AGENTS_READ = "agents:read"


class Clock:
    """Controllable server clock (timezone-aware)."""

    def __init__(self) -> None:
        self.now = datetime.now(UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: float) -> None:
        self.now += timedelta(**kwargs)


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def gateway(factory: sessionmaker[Session], clock: Clock) -> AgentGatewayService:
    return AgentGatewayService(factory, clock=clock, lease_duration=LEASE)


@pytest.fixture
def recovery(factory: sessionmaker[Session], clock: Clock) -> LeaseRecoveryService:
    return LeaseRecoveryService(factory, clock=clock)


def principal_for(factory: sessionmaker[Session], cert: TestCert) -> AgentPrincipal:
    return AgentAuthenticator(factory).authenticate(cert.der)


def actions(factory: sessionmaker[Session], task_id: uuid.UUID) -> list[str]:
    with factory() as s:
        return list(
            s.scalars(
                select(AuditLog.action)
                .where(AuditLog.resource_type == "scan_task", AuditLog.resource_id == str(task_id))
                .order_by(AuditLog.timestamp, AuditLog.id)
            )
        )


def expire_in_db(factory: sessionmaker[Session], task_id: uuid.UUID) -> None:
    """Move a lease into the past (it must stay after claimed_at, per the CHECK)."""
    with factory.begin() as s:
        s.execute(
            update(ScanTask)
            .where(ScanTask.id == task_id)
            .values(lease_expires_at=ScanTask.claimed_at + timedelta(microseconds=1))
        )


def stored_health(factory: sessionmaker[Session], agent_id: uuid.UUID) -> tuple[Any, Any]:
    with factory() as s:
        agent = s.get(Agent, agent_id)
        assert agent is not None
        return agent.health_status, agent.health_changed_at


def held(
    org: Org,
    gateway: AgentGatewayService,
    factory: sessionmaker[Session],
    *,
    start: bool = False,
    **task_kwargs: Any,
) -> tuple[uuid.UUID, AgentPrincipal, uuid.UUID]:
    """A task claimed (optionally started) by a fresh agent: (task, principal, agent)."""
    agent_id, cert = org.agent()
    principal = principal_for(factory, cert)
    task_id = org.task(org.scan(), **task_kwargs)
    clock = gateway._clock
    if isinstance(clock, Clock):
        # Claims never predate creation (database time); keep the test clock in step so
        # the lease is exactly clock + LEASE.
        clock.now = max(clock.now, task_row(factory, task_id).created_at)
    gateway.claim(principal, task_id)
    if start:
        gateway.start(principal, task_id)
    return task_id, principal, agent_id


# --------------------------------------------------------------------------- lease lifecycle


def test_claim_grants_and_start_renews_the_lease(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session]
) -> None:
    task_id, principal, _ = held(org, gateway, factory)
    claimed = task_row(factory, task_id)
    assert claimed.lease_expires_at is not None and claimed.claimed_at is not None
    assert claimed.lease_expires_at == claimed.claimed_at + LEASE
    assert claimed.lease_expires_at.tzinfo is not None
    clock.advance(seconds=100)
    view = gateway.start(principal, task_id)
    assert view.task.lease_expires_at == clock.now + LEASE
    events = [e for e in audit(factory, org.tenant_id) if e.resource_id == str(task_id)]
    by_action = {e.action: e.event_metadata for e in events}
    assert by_action["task.claimed"]["lease_expires_at"] == claimed.lease_expires_at.isoformat()
    assert by_action["task.started"]["lease_expires_at"] == (clock.now + LEASE).isoformat()


@pytest.mark.parametrize("ending", ["complete", "fail", "release", "cancel"])
def test_lease_is_cleared_when_ownership_ends(
    org: Org, gateway: AgentGatewayService, factory: sessionmaker[Session], ending: str
) -> None:
    task_id, principal, _ = held(org, gateway, factory, start=ending != "release")
    if ending == "complete":
        gateway.complete(principal, task_id)
    elif ending == "fail":
        gateway.fail(principal, task_id, category="timeout")
    elif ending == "release":
        gateway.release(principal, task_id)
    else:
        org.coord.tasks.cancel_task(task_id, tenant_id=org.tenant_id, actor="user:ops")
    assert task_row(factory, task_id).lease_expires_at is None


def test_holder_extends_the_lease_forward_only(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session]
) -> None:
    task_id, principal, _ = held(org, gateway, factory, start=True)
    clock.advance(seconds=200)
    view = gateway.extend_lease(principal, task_id, duration=1800)
    assert view.task.changed and view.task.lease_expires_at == clock.now + timedelta(seconds=1800)
    # A shorter request never moves the lease backwards and writes nothing.
    again = gateway.extend_lease(principal, task_id, duration=60)
    assert not again.task.changed
    assert again.task.lease_expires_at == view.task.lease_expires_at
    # Default duration is the configured lease.
    clock.advance(seconds=1700)
    default = gateway.extend_lease(principal, task_id)
    assert default.task.lease_expires_at == clock.now + LEASE
    extended = [
        e for e in audit(factory, org.tenant_id)
        if e.action == "task.lease_extended" and e.resource_id == str(task_id)
    ]  # fmt: skip
    assert len(extended) == 2
    assert extended[0].event_metadata["lease_seconds"] == 1800
    assert extended[0].actor == principal.actor
    assert task_row(factory, task_id).attempt_count == 1  # extension consumes nothing


def test_only_the_holder_can_extend(
    org: Org, gateway: AgentGatewayService, factory: sessionmaker[Session]
) -> None:
    task_id, _, holder_id = held(org, gateway, factory)
    intruder = principal_for(factory, org.agent()[1])
    with pytest.raises(TaskNotFoundError):
        gateway.extend_lease(intruder, task_id)
    # The task service enforces ownership on its own too.
    with pytest.raises(TaskNotOwnedError):
        ScanTaskService(factory).extend_lease(
            task_id, tenant_id=org.tenant_id, agent_id=str(uuid.uuid4())
        )
    assert task_row(factory, task_id).assigned_agent_id == str(holder_id)


def test_extend_requires_a_claimed_or_running_task(
    org: Org, gateway: AgentGatewayService, factory: sessionmaker[Session]
) -> None:
    task_id, principal, _ = held(org, gateway, factory, start=True)
    gateway.complete(principal, task_id)
    with pytest.raises(InvalidTaskTransitionError) as info:
        gateway.extend_lease(principal, task_id)
    assert info.value.code == "invalid_task_transition"
    with pytest.raises(ValueError, match="lease duration"):
        gateway.extend_lease(principal, task_id, duration=59)
    with pytest.raises(ValueError, match="lease duration"):
        gateway.extend_lease(principal, task_id, duration=3601)


@pytest.mark.parametrize("operation", ["start", "complete", "fail", "extend", "claim"])
def test_after_expiry_only_release_is_allowed(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    operation: str,
) -> None:  # fmt: skip
    task_id, principal, _ = held(org, gateway, factory, start=operation in ("complete", "fail"))
    clock.advance(seconds=301)
    calls = {
        "start": lambda: gateway.start(principal, task_id),
        "complete": lambda: gateway.complete(principal, task_id),
        "fail": lambda: gateway.fail(principal, task_id, category="timeout"),
        "extend": lambda: gateway.extend_lease(principal, task_id),
        "claim": lambda: gateway.claim(principal, task_id),
    }
    before = task_row(factory, task_id)
    with pytest.raises(TaskLeaseExpiredError) as info:
        calls[operation]()
    assert info.value.code == "task_lease_expired"
    after = task_row(factory, task_id)
    assert (after.status, after.lease_expires_at, after.attempt_count) == (
        before.status, before.lease_expires_at, before.attempt_count,
    )  # fmt: skip
    if before.status is TaskStatus.CLAIMED:
        released = gateway.release(principal, task_id)
        assert released.task.status is TaskStatus.PENDING
        assert released.task.lease_expires_at is None


def test_expiry_is_exact_at_the_boundary(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session]
) -> None:
    task_id, principal, _ = held(org, gateway, factory)
    lease = task_row(factory, task_id).lease_expires_at
    assert lease is not None
    clock.now = lease - timedelta(microseconds=1)
    gateway.extend_lease(principal, task_id, duration=60)  # still valid
    renewed = task_row(factory, task_id).lease_expires_at
    assert renewed is not None
    clock.now = renewed
    with pytest.raises(TaskLeaseExpiredError):
        gateway.start(principal, task_id)  # expires_at <= now is expired


def test_another_agent_cannot_take_an_unexpired_leased_task(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    recovery: LeaseRecoveryService,
) -> None:  # fmt: skip
    task_id, holder, _ = held(org, gateway, factory)
    rival = principal_for(factory, org.agent()[1])
    with pytest.raises(TaskNotFoundError):
        gateway.claim(rival, task_id)
    assert gateway.claim_next(rival, task_types=[TaskType.SAMPLE_DATA]) is None
    assert recovery.recover(tenant_id=org.tenant_id).recovered == ()
    # Even once expired, nobody else gets it until recovery has run.
    clock.advance(seconds=301)
    with pytest.raises(TaskNotFoundError):
        gateway.claim(rival, task_id)
    assert gateway.claim_next(rival, task_types=[TaskType.SAMPLE_DATA]) is None
    assert len(recovery.recover(tenant_id=org.tenant_id).recovered) == 1
    view = gateway.claim(rival, task_id)
    assert view.task.assigned_agent_id == str(rival.agent_id)
    with pytest.raises(TaskNotFoundError):
        gateway.start(holder, task_id)  # the previous holder no longer sees it


# --------------------------------------------------------------------------- HTTP


def test_lease_endpoint(proxy: TestClient, org: Org, factory: sessionmaker[Session]) -> None:
    agent_id, cert = org.agent()
    task_id = org.task(org.scan())
    claimed = post(proxy, cert, f"/tasks/{task_id}/claim").json()["task"]
    assert claimed["lease_expires_at"] is not None
    resp = post(proxy, cert, f"/tasks/{task_id}/lease", {"duration_seconds": 1200})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["changed"] is True
    lease = datetime.fromisoformat(body["task"]["lease_expires_at"])
    assert timedelta(seconds=1100) < lease - datetime.now(UTC) <= timedelta(seconds=1200)
    assert post(proxy, cert, f"/tasks/{task_id}/lease").status_code == 200  # default body
    for bad in ({"duration_seconds": 59}, {"duration_seconds": 3601},
                {"duration_seconds": 600, "agent_id": str(agent_id)},
                {"duration_seconds": "forever"}):  # fmt: skip
        assert post(proxy, cert, f"/tasks/{task_id}/lease", bad).status_code == 422, bad
    # Another agent: not visible.
    _, intruder = org.agent()
    assert post(proxy, intruder, f"/tasks/{task_id}/lease").status_code == 404
    # Expired: 409 task_lease_expired; release still works.
    expire_in_db(factory, task_id)
    for path, payload in ((f"/tasks/{task_id}/lease", None), (f"/tasks/{task_id}/start", None)):
        resp = post(proxy, cert, path, payload)
        assert resp.status_code == 409 and resp.json()["error"]["code"] == "task_lease_expired"
    released = post(proxy, cert, f"/tasks/{task_id}/release")
    assert released.status_code == 200 and released.json()["task"]["lease_expires_at"] is None


def test_lease_endpoint_requires_agent_authentication(proxy: TestClient, org: Org) -> None:
    task_id = org.task(org.scan())
    human = proxy.post(f"/api/v1/agent/tasks/{task_id}/lease", headers=bearer(org.tenant_id))
    assert human.status_code == 401
    assert human.json()["error"]["code"] == "agent_unauthenticated"


def test_operator_task_view_shows_the_lease(
    proxy: TestClient, org: Org, factory: sessionmaker[Session]
) -> None:
    _, cert = org.agent()
    scan_id = org.scan()
    task_id = org.task(scan_id)
    post(proxy, cert, f"/tasks/{task_id}/claim")
    resp = proxy.get(f"/api/v1/tasks/{task_id}", headers=bearer(org.tenant_id))
    assert resp.status_code == 200, resp.text
    assert (
        resp.json()["lease_expires_at"]
        == get(proxy, cert, f"/tasks/{task_id}").json()["lease_expires_at"]
    )


# --------------------------------------------------------------------------- recovery


def test_recovering_an_expired_claim_releases_it(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    recovery: LeaseRecoveryService,
) -> None:  # fmt: skip
    task_id, _, agent_id = held(org, gateway, factory)
    clock.advance(seconds=301)
    result = recovery.recover(tenant_id=org.tenant_id)
    [item] = result.recovered
    assert (item.task_id, item.reason, item.outcome, item.from_status) == (
        task_id, RecoveryReason.LEASE_EXPIRED, RecoveryOutcome.RELEASED, TaskStatus.CLAIMED,
    )  # fmt: skip
    assert item.previous_agent_id == str(agent_id)
    task = task_row(factory, task_id)
    assert task.status is TaskStatus.PENDING and task.assigned_agent_id is None
    assert task.lease_expires_at is None and task.attempt_count == 0
    # One transaction: both events share its timestamp, so compare as a set.
    assert set(actions(factory, task_id)[-2:]) == {"task.released", "task.recovered"}
    assert recovery.recover(tenant_id=org.tenant_id).recovered == ()  # idempotent


def test_recovering_an_expired_running_task_schedules_a_retry(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    recovery: LeaseRecoveryService,
) -> None:  # fmt: skip
    task_id, _, _ = held(org, gateway, factory, start=True, max_attempts=3)
    clock.advance(seconds=301)
    [item] = recovery.recover(tenant_id=org.tenant_id).recovered
    assert item.outcome is RecoveryOutcome.RETRY_SCHEDULED
    task = task_row(factory, task_id)
    assert task.status is TaskStatus.PENDING and task.assigned_agent_id is None
    assert task.attempt_count == 1  # the attempt used is kept, never reset
    assert (task.failure_category, task.failure_code) == (FailureCategory.TIMEOUT, "lease_expired")
    assert set(actions(factory, task_id)[-3:]) == {
        "task.failed", "task.retry_scheduled", "task.recovered",
    }  # fmt: skip


def test_recovery_respects_max_attempts(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    recovery: LeaseRecoveryService,
) -> None:  # fmt: skip
    task_id, _, _ = held(org, gateway, factory, start=True, max_attempts=1)
    clock.advance(seconds=301)
    [item] = recovery.recover(tenant_id=org.tenant_id).recovered
    assert item.outcome is RecoveryOutcome.EXHAUSTED
    task = task_row(factory, task_id)
    assert task.status is TaskStatus.FAILED and task.attempt_count == 1
    assert task.lease_expires_at is None
    assert set(actions(factory, task_id)[-2:]) == {"task.failed", "task.recovery_exhausted"}
    assert recovery.recover(tenant_id=org.tenant_id).recovered == ()


def test_a_retried_task_is_recovered_again_until_attempts_run_out(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    recovery: LeaseRecoveryService,
) -> None:  # fmt: skip
    task_id, principal, _ = held(org, gateway, factory, start=True, max_attempts=2)
    clock.advance(seconds=301)
    assert recovery.recover(tenant_id=org.tenant_id).recovered[0].outcome is (
        RecoveryOutcome.RETRY_SCHEDULED
    )
    gateway.claim(principal, task_id)
    gateway.start(principal, task_id)
    clock.advance(seconds=301)
    assert recovery.recover(tenant_id=org.tenant_id).recovered[0].outcome is (
        RecoveryOutcome.EXHAUSTED
    )
    assert task_row(factory, task_id).attempt_count == 2


@pytest.mark.parametrize("change", ["revoke", "deactivate", "disappear"])
def test_tasks_of_unusable_agents_are_recovered_immediately(
    org: Org, gateway: AgentGatewayService, factory: sessionmaker[Session],
    recovery: LeaseRecoveryService, change: str,
) -> None:  # fmt: skip
    running, principal, agent_id = held(org, gateway, factory, start=True)
    claimed = org.task(org.scan())
    gateway.claim(principal, claimed)
    if change == "revoke":
        org.registry.revoke_agent(
            agent_id, tenant_id=org.tenant_id, actor="user:ap", reason="key_compromise"
        )
        reason = RecoveryReason.AGENT_REVOKED
    elif change == "deactivate":
        org.registry.deactivate_agent(agent_id, tenant_id=org.tenant_id, actor="user:ap")
        reason = RecoveryReason.AGENT_DEACTIVATED
    else:  # the holder id no longer names any registered agent
        ghost = str(uuid.uuid4())
        with factory.begin() as s:
            s.execute(
                update(ScanTask)
                .where(ScanTask.id.in_([running, claimed]))
                .values(assigned_agent_id=ghost)
            )
        reason = RecoveryReason.AGENT_MISSING
    # The leases are still valid: no clock change is needed.
    result = recovery.recover(tenant_id=org.tenant_id)
    outcomes = {r.task_id: (r.reason, r.outcome) for r in result.recovered}
    assert outcomes == {
        running: (reason, RecoveryOutcome.RETRY_SCHEDULED),
        claimed: (reason, RecoveryOutcome.RELEASED),
    }
    task = task_row(factory, running)
    assert (task.failure_category, task.failure_code) == (FailureCategory.AGENT_ERROR, reason.value)


def test_a_silent_agent_keeps_a_valid_lease(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    recovery: LeaseRecoveryService,
) -> None:  # fmt: skip
    """Missing heartbeats alone do not take work away while the lease is valid; the
    lease (which the agent must extend) is what bounds a stopped agent."""
    task_id, principal, _ = held(org, gateway, factory, start=True)
    gateway.extend_lease(principal, task_id, duration=3600)
    clock.advance(seconds=1200)  # far past the inactive and unreachable thresholds
    assert recovery.recover(tenant_id=org.tenant_id).recovered == ()
    clock.advance(seconds=2401)
    assert len(recovery.recover(tenant_id=org.tenant_id).recovered) == 1


def test_finished_tasks_are_never_recovered(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    recovery: LeaseRecoveryService,
) -> None:  # fmt: skip
    done, p1, _ = held(org, gateway, factory, start=True)
    gateway.complete(p1, done)
    cancelled, _, _ = held(org, gateway, factory, start=True)
    org.coord.tasks.cancel_task(cancelled, tenant_id=org.tenant_id, actor="user:ops")
    failed, p3, _ = held(org, gateway, factory, start=True, max_attempts=3)
    gateway.fail(p3, failed, category="sampling")
    before = {t: actions(factory, t) for t in (done, cancelled, failed)}
    clock.advance(days=2)
    assert recovery.recover(tenant_id=org.tenant_id).recovered == ()
    assert {t: actions(factory, t) for t in before} == before  # nothing new
    assert task_row(factory, failed).status is TaskStatus.FAILED  # not silently retried


def test_tasks_of_finished_scans_are_cancelled(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    recovery: LeaseRecoveryService,
) -> None:  # fmt: skip
    task_id, _, _ = held(org, gateway, factory, start=True)
    scan_id = task_row(factory, task_id).scan_id
    org.coord.scans.complete_scan(scan_id, tenant_id=org.tenant_id, actor="user:ops")
    clock.advance(seconds=301)
    [item] = recovery.recover(tenant_id=org.tenant_id).recovered
    assert item.outcome is RecoveryOutcome.CANCELLED
    task = task_row(factory, task_id)
    assert task.status is TaskStatus.CANCELLED and task.attempt_count == 1


def test_recovery_is_tenant_scoped(
    org: Org, other: Org, gateway: AgentGatewayService, clock: Clock,
    factory: sessionmaker[Session], recovery: LeaseRecoveryService,
) -> None:  # fmt: skip
    mine, _, _ = held(org, gateway, factory)
    theirs, _, _ = held(other, gateway, factory)
    clock.advance(seconds=301)
    assert [r.task_id for r in recovery.recover(tenant_id=other.tenant_id).recovered] == [theirs]
    assert task_row(factory, mine).status is TaskStatus.CLAIMED
    recovered_events = [e for e in audit(factory, other.tenant_id) if e.action == "task.recovered"]
    assert all(e.tenant_id == other.tenant_id for e in recovered_events)
    assert not [e for e in audit(factory, org.tenant_id) if e.action == "task.recovered"]


def test_recovery_audit_is_safe(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    recovery: LeaseRecoveryService,
) -> None:  # fmt: skip
    task_id, _, _ = held(org, gateway, factory, start=True, max_attempts=1)
    clock.advance(seconds=301)
    recovery.recover(tenant_id=org.tenant_id)
    allowed = {
        "scan_id", "task_type", "status", "attempt_count", "max_attempts", "from_status",
        "recovery_reason", "previous_agent_id", "outcome", "lease_expires_at",
        "failure_category", "failure_code", "retry_eligible",
    }  # fmt: skip
    events = [
        e for e in audit(factory, org.tenant_id)
        if e.resource_id == str(task_id) and e.actor == "system:lease-recovery"
    ]  # fmt: skip
    assert {e.action for e in events} == {"task.failed", "task.recovery_exhausted"}
    for e in events:
        assert set(e.event_metadata) <= allowed, e.event_metadata
        assert SENTINEL not in str(e.event_metadata) and "vault" not in str(e.event_metadata)


def test_a_failed_audit_write_rolls_the_recovery_back(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    recovery: LeaseRecoveryService, monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    task_id, _, agent_id = held(org, gateway, factory, start=True)
    clock.advance(seconds=301)
    before = task_row(factory, task_id)
    audits_before = len(audit(factory, org.tenant_id))
    original = recovery.tasks._audit

    def failing(session: Session, task: ScanTask, action: str, *args: Any) -> None:
        if action == "task.recovered":
            session.execute(text("SELECT 1/0"))  # a real database error mid-transaction
        original(session, task, action, *args)

    monkeypatch.setattr(recovery.tasks, "_audit", failing)
    # Day 16: the failure is isolated (rolled back, counted, skipped), not raised.
    result = recovery.recover(tenant_id=org.tenant_id)
    assert (result.recovered, result.failed, result.skipped) == ((), 1, 0)
    after = task_row(factory, task_id)
    assert (after.status, after.assigned_agent_id, after.lease_expires_at, after.attempt_count) == (
        before.status, str(agent_id), before.lease_expires_at, before.attempt_count,
    )  # fmt: skip
    assert len(audit(factory, org.tenant_id)) == audits_before
    monkeypatch.setattr(recovery.tasks, "_audit", original)
    assert len(recovery.recover(tenant_id=org.tenant_id).recovered) == 1


def test_recovery_limit_is_bounded(recovery: LeaseRecoveryService) -> None:
    for bad in (0, 1001, True, "10"):
        with pytest.raises(ValueError, match="limit"):
            recovery.recover(limit=bad)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- concurrency


@pytest.mark.parametrize("round_", range(3))
def test_parallel_recovery_passes_never_recover_a_task_twice(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    round_: int,
) -> None:  # fmt: skip
    tasks = [held(org, gateway, factory, start=i % 2 == 0)[0] for i in range(6)]
    clock.advance(seconds=301)
    workers = [LeaseRecoveryService(factory, clock=clock) for _ in range(4)]
    results = run_concurrently(*[lambda w=w: w.recover(tenant_id=org.tenant_id) for w in workers])
    assert not [r for r in results if isinstance(r, Exception)], results
    recovered = [item.task_id for r in results for item in r.recovered]
    assert Counter(recovered) == Counter(tasks)  # each exactly once
    counts = Counter(
        e.resource_id for e in audit(factory, org.tenant_id) if e.action == "task.recovered"
    )
    assert counts == Counter(str(t) for t in tasks)


@pytest.mark.parametrize("round_", range(3))
def test_extension_racing_recovery_has_one_consistent_outcome(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    round_: int,
) -> None:  # fmt: skip
    task_id, principal, agent_id = held(org, gateway, factory, start=True)
    late = Clock()
    late.now = clock.now + LEASE + timedelta(seconds=1)  # recovery sees the lease expired
    recovery = LeaseRecoveryService(factory, clock=late)
    extend, recovered = run_concurrently(
        lambda: gateway.extend_lease(principal, task_id, duration=3600),
        lambda: recovery.recover(tenant_id=org.tenant_id),
    )
    task = task_row(factory, task_id)
    if isinstance(extend, Exception):  # recovery won: the holder lost the task
        assert isinstance(extend, TaskNotFoundError), extend
        assert len(recovered.recovered) == 1
        assert task.status is TaskStatus.PENDING and task.assigned_agent_id is None
    else:  # extension won: recovery re-checked under the lock and kept its hands off
        assert recovered.recovered == ()
        assert task.status is TaskStatus.RUNNING and task.assigned_agent_id == str(agent_id)
        assert task.lease_expires_at == clock.now + timedelta(seconds=3600)


@pytest.mark.parametrize("round_", range(3))
def test_completion_racing_recovery_never_double_finishes(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    round_: int,
) -> None:  # fmt: skip
    task_id, principal, _ = held(org, gateway, factory, start=True)
    late = Clock()
    late.now = clock.now + LEASE + timedelta(seconds=1)
    recovery = LeaseRecoveryService(factory, clock=late)
    done, recovered = run_concurrently(
        lambda: gateway.complete(principal, task_id),
        lambda: recovery.recover(tenant_id=org.tenant_id),
    )
    task = task_row(factory, task_id)
    if isinstance(done, Exception):
        assert isinstance(done, TaskNotFoundError), done
        assert task.status is TaskStatus.PENDING and len(recovered.recovered) == 1
    else:
        assert task.status is TaskStatus.COMPLETED and recovered.recovered == ()
    assert (
        actions(factory, task_id).count("task.completed")
        + actions(factory, task_id).count("task.recovered")
        == 1
    )


def test_heartbeat_during_recovery_is_consistent(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    recovery: LeaseRecoveryService,
) -> None:  # fmt: skip
    task_id, principal, agent_id = held(org, gateway, factory)
    clock.advance(seconds=301)
    results = run_concurrently(
        *[lambda: gateway.heartbeat(principal) for _ in range(4)],
        lambda: recovery.recover(tenant_id=org.tenant_id),
    )
    assert not [r for r in results if isinstance(r, Exception)], results
    # A heartbeat proves presence but does not renew a lease: the task is recovered,
    # now or (if the agent row was busy) on the next pass.
    if not results[-1].recovered:
        assert len(recovery.recover(tenant_id=org.tenant_id).recovered) == 1
    assert task_row(factory, task_id).status is TaskStatus.PENDING
    assert stored_health(factory, agent_id)[0] is AgentHealth.ACTIVE


@pytest.mark.parametrize("round_", range(3))
def test_revocation_racing_recovery_is_safe(
    org: Org, gateway: AgentGatewayService, factory: sessionmaker[Session],
    recovery: LeaseRecoveryService, round_: int,
) -> None:  # fmt: skip
    task_id, _, agent_id = held(org, gateway, factory, start=True)
    revoke, first = run_concurrently(
        lambda: org.registry.revoke_agent(
            agent_id, tenant_id=org.tenant_id, actor="user:ap", reason="key_compromise"
        ),
        lambda: recovery.recover(tenant_id=org.tenant_id),
    )
    assert not isinstance(revoke, Exception) and not isinstance(first, Exception)
    second = recovery.recover(tenant_id=org.tenant_id)
    assert len(first.recovered) + len(second.recovered) == 1
    assert task_row(factory, task_id).assigned_agent_id is None
    assert actions(factory, task_id).count("task.recovered") == 1


@pytest.mark.parametrize("round_", range(3))
def test_claims_racing_recovery_never_produce_two_owners(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    recovery: LeaseRecoveryService, round_: int,
) -> None:  # fmt: skip
    task_id, _, _ = held(org, gateway, factory)
    clock.advance(seconds=301)
    rivals = [principal_for(factory, org.agent()[1]) for _ in range(3)]
    results = run_concurrently(
        lambda: recovery.recover(tenant_id=org.tenant_id),
        *[lambda p=p: gateway.claim_next(p, task_types=[TaskType.SAMPLE_DATA]) for p in rivals],
    )
    assert not [r for r in results if isinstance(r, Exception)], results
    winners = [r for r in results[1:] if r is not None]
    assert len(winners) <= 1
    task = task_row(factory, task_id)
    if winners:
        assert task.status is TaskStatus.CLAIMED
        assert task.assigned_agent_id == winners[0].task.assigned_agent_id
    claims = [a for a in actions(factory, task_id) if a == "task.claimed"]
    assert len(claims) == 1 + len(winners)


# --------------------------------------------------------------------------- health


def health_events(factory: sessionmaker[Session], tenant_id: uuid.UUID) -> list[AuditLog]:
    return [e for e in audit(factory, tenant_id) if e.action == "agent.health_changed"]


def test_presence_marks_the_agent_active_once(
    org: Org, gateway: AgentGatewayService, factory: sessionmaker[Session]
) -> None:
    agent_id, cert = org.agent()
    assert stored_health(factory, agent_id) == (AgentHealth.UNREACHABLE, None)
    principal = principal_for(factory, cert)
    gateway.check_in(principal)
    for _ in range(5):
        gateway.heartbeat(principal)
    health, changed_at = stored_health(factory, agent_id)
    assert health is AgentHealth.ACTIVE and changed_at is not None
    [event] = health_events(factory, org.tenant_id)
    assert event.event_metadata["from_health"] == "unreachable"
    assert event.event_metadata["health"] == "active"
    assert event.event_metadata["reason"] == "heartbeat_ok"


def test_health_pass_tracks_silence_and_writes_only_changes(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session]
) -> None:
    agent_id, cert = org.agent()
    principal = principal_for(factory, cert)
    health = AgentHealthService(gateway.tasks._transaction, clock=clock)
    gateway.heartbeat(principal)
    assert health.evaluate(tenant_id=org.tenant_id).changed == 0

    clock.advance(seconds=90)  # exactly the inactive threshold: still active
    assert health.evaluate(tenant_id=org.tenant_id).changed == 0
    clock.advance(seconds=1)
    assert health.evaluate(tenant_id=org.tenant_id).changed == 1
    first = stored_health(factory, agent_id)
    assert first[0] is AgentHealth.INACTIVE
    assert health.evaluate(tenant_id=org.tenant_id).changed == 0  # no repeated writes
    assert stored_health(factory, agent_id) == first

    clock.advance(seconds=600)
    health.evaluate(tenant_id=org.tenant_id)
    assert stored_health(factory, agent_id)[0] is AgentHealth.UNREACHABLE

    gateway.heartbeat(principal)  # back
    assert stored_health(factory, agent_id)[0] is AgentHealth.ACTIVE
    reasons = [e.event_metadata["reason"] for e in health_events(factory, org.tenant_id)]
    assert reasons == ["heartbeat_ok", "heartbeat_late", "heartbeat_missing", "heartbeat_ok"]
    actors = {e.actor for e in health_events(factory, org.tenant_id)}
    assert actors == {principal.actor, "system:agent-health"}


@pytest.mark.parametrize("change", ["revoke", "deactivate"])
def test_revoked_and_deactivated_agents_are_never_healthy(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    change: str,
) -> None:  # fmt: skip
    agent_id, cert = org.agent()
    gateway.heartbeat(principal_for(factory, cert))
    if change == "revoke":
        org.registry.revoke_agent(
            agent_id, tenant_id=org.tenant_id, actor="user:ap", reason="decommissioned"
        )
    else:
        org.registry.deactivate_agent(agent_id, tenant_id=org.tenant_id, actor="user:ap")
    health = AgentHealthService(gateway.tasks._transaction, clock=clock)
    assert health.evaluate(tenant_id=org.tenant_id).changed == 1  # seen a moment ago
    assert stored_health(factory, agent_id)[0] is AgentHealth.INACTIVE
    expected = "revoked" if change == "revoke" else "deactivated"
    assert health_events(factory, org.tenant_id)[-1].event_metadata["reason"] == expected


def test_health_pass_is_tenant_scoped_and_skips_busy_agents(
    org: Org, other: Org, gateway: AgentGatewayService, clock: Clock,
    factory: sessionmaker[Session],
) -> None:  # fmt: skip
    mine, my_cert = org.agent()
    theirs, their_cert = other.agent()
    gateway.heartbeat(principal_for(factory, my_cert))
    gateway.heartbeat(principal_for(factory, their_cert))
    clock.advance(seconds=200)
    health = AgentHealthService(gateway.tasks._transaction, clock=clock)
    with factory() as blocker, blocker.begin():
        blocker.execute(select(Agent).where(Agent.id == mine).with_for_update())
        busy = health.evaluate(tenant_id=org.tenant_id)
    assert (busy.changed, busy.skipped_locked) == (0, 1)
    assert stored_health(factory, theirs)[0] is AgentHealth.ACTIVE  # other tenant untouched
    assert health.evaluate(tenant_id=org.tenant_id).changed == 1


def test_admin_api_reports_live_health(
    proxy: TestClient, org: Org, factory: sessionmaker[Session]
) -> None:
    agent_id, cert = org.agent()
    headers = bearer(org.tenant_id, AGENTS_READ)
    before = proxy.get(f"/api/v1/agents/{agent_id}", headers=headers).json()
    assert (before["health"], before["health_reason"]) == ("unreachable", "never_seen")
    post(proxy, cert, "/check-in")
    after = proxy.get(f"/api/v1/agents/{agent_id}", headers=headers).json()
    assert (after["health"], after["health_reason"]) == ("active", "heartbeat_ok")
    listed = proxy.get("/api/v1/agents", headers=headers).json()["items"]
    assert {i["health"] for i in listed if i["id"] == str(agent_id)} == {"active"}


def test_heartbeat_does_not_accept_client_health_or_time(
    proxy: TestClient, org: Org, factory: sessionmaker[Session]
) -> None:
    agent_id, cert = org.agent()
    resp = post(proxy, cert, "/heartbeat", {"health": "active", "last_seen_at": "2099-01-01"})
    assert resp.status_code == 200
    with factory() as s:
        seen = s.get(Agent, agent_id)
        assert seen is not None and seen.last_seen_at is not None
        assert seen.last_seen_at <= datetime.now(UTC)
        assert seen.health_status is AgentHealth.ACTIVE  # computed by the server


# --------------------------------------------------------------------------- maintenance


def test_maintenance_pass_runs_health_then_recovery(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session]
) -> None:
    task_id, principal, agent_id = held(org, gateway, factory)
    gateway.heartbeat(principal)
    clock.advance(seconds=700)
    result = maintenance.run_maintenance_pass(
        factory, settings=Settings(_env_file=None), clock=clock, tenant_id=org.tenant_id
    )
    assert result.health.changed == 1
    assert [r.task_id for r in result.recovery.recovered] == [task_id]
    assert stored_health(factory, agent_id)[0] is AgentHealth.UNREACHABLE
    again = maintenance.run_maintenance_pass(
        factory, settings=Settings(_env_file=None), clock=clock, tenant_id=org.tenant_id
    )
    assert (again.health.changed, again.recovery.recovered) == (0, ())


def test_maintenance_cli_prints_counts_only(
    org: Org, factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    import backend.store.database as database

    monkeypatch.setattr(database, "get_session_factory", lambda: factory)
    assert maintenance.main(["--once"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("health: evaluated=") and "recovery: recovered=" in out
    assert SENTINEL not in out and str(org.tenant_id) not in out


def test_maintenance_cli_reports_database_failure_safely(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import backend.store.database as database

    class Broken:
        """A session whose every statement fails like an unreachable database."""

        def begin(self) -> Any:
            raise SAOperationalError("SELECT 1", {}, Exception("password=hunter2"))

        def close(self) -> None:
            pass

    monkeypatch.setattr(database, "get_session_factory", lambda: Broken)
    assert maintenance.main(["--once"]) == 2
    out = capsys.readouterr().out
    assert "database unavailable" in out and "hunter2" not in out


# --------------------------------------------------------------------------- migration

DAY12 = "82cfbcd04bad"
DAY14 = "9b6be5e34db2"


@pytest.fixture
def lease_migration_db(test_db_url: URL) -> Iterator[URL]:
    url = test_db_url.set(database="discovery_lease_migration_test")
    admin = create_engine(test_db_url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'DROP DATABASE IF EXISTS "{url.database}" WITH (FORCE)'))
        c.execute(text(f'CREATE DATABASE "{url.database}"'))
    yield url
    with admin.connect() as c:
        c.execute(text(f'DROP DATABASE IF EXISTS "{url.database}" WITH (FORCE)'))
    admin.dispose()


def test_lease_migration_backfills_upgrades_and_downgrades(lease_migration_db: URL) -> None:
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.attributes["database_url"] = lease_migration_db.render_as_string(hide_password=False)
    eng = create_engine(lease_migration_db)
    try:
        command.upgrade(cfg, DAY12)
        tenant, source, scan, claimed, done = (uuid.uuid4() for _ in range(5))
        with eng.begin() as c:
            c.execute(text("INSERT INTO tenants (id, name) VALUES (:t, 'Mig Org')"), {"t": tenant})
            c.execute(
                text(
                    "INSERT INTO data_sources (id, tenant_id, name, type, vault_ref) "
                    "VALUES (:s, :t, 'src', 'postgresql', 'vault://x')"
                ),
                {"s": source, "t": tenant},
            )
            c.execute(
                text(
                    "INSERT INTO scans (id, tenant_id, source_id, status) "
                    "VALUES (:id, :t, :s, 'running')"
                ),
                {"id": scan, "t": tenant, "s": source},
            )
            c.execute(
                text(
                    "INSERT INTO scan_tasks (id, tenant_id, scan_id, task_type, status, "
                    "assigned_agent_id, claimed_at) VALUES "
                    "(:id, :t, :scan, 'sample_data', 'claimed', 'agent-1', now())"
                ),
                {"id": claimed, "t": tenant, "scan": scan},
            )
            c.execute(
                text(
                    "INSERT INTO scan_tasks (id, tenant_id, scan_id, task_type, status) "
                    "VALUES (:id, :t, :scan, 'sample_data', 'pending')"
                ),
                {"id": done, "t": tenant, "scan": scan},
            )

        command.upgrade(cfg, DAY14)
        insp = inspect(eng)
        assert {"lease_expires_at"} <= {c["name"] for c in insp.get_columns("scan_tasks")}
        assert {"health_status", "health_changed_at"} <= {
            c["name"] for c in insp.get_columns("agents")
        }
        checks = {c["name"] for c in insp.get_check_constraints("scan_tasks")}
        assert {"ck_scan_tasks_lease_matches_ownership", "ck_scan_tasks_lease_after_claim"} <= (
            checks
        )
        assert "ck_agents_agent_health" in {c["name"] for c in insp.get_check_constraints("agents")}
        with eng.connect() as c:
            rows: dict[uuid.UUID, timedelta | None] = dict(
                c.execute(text("SELECT id, lease_expires_at - claimed_at FROM scan_tasks")).all()
            )
        assert rows[done] is None
        backfilled = rows[claimed]
        assert backfilled is not None
        assert timedelta(seconds=299) <= backfilled <= timedelta(seconds=301)
        with pytest.raises(Exception, match="lease_matches_ownership"), eng.begin() as c:
            c.execute(
                text("UPDATE scan_tasks SET lease_expires_at = NULL WHERE id = :id"),
                {"id": claimed},
            )
        with pytest.raises(Exception, match="agent_health"), eng.begin() as c:
            c.execute(
                text(
                    "INSERT INTO agents (id, tenant_id, name, registration_status, "
                    "operational_status, cert_fingerprint_sha256, cert_serial, "
                    "cert_not_before, cert_not_after, registered_by, registered_at, "
                    "health_status) VALUES (:id, :t, 'a', 'pending', 'inactive', :fp, '01', "
                    "now(), now() + interval '1 day', 'user:x', now(), 'great')"
                ),
                {"id": uuid.uuid4(), "t": tenant, "fp": "ab" * 32},
            )

        command.downgrade(cfg, DAY12)
        insp = inspect(eng)
        assert "lease_expires_at" not in {c["name"] for c in insp.get_columns("scan_tasks")}
        assert "health_status" not in {c["name"] for c in insp.get_columns("agents")}
        assert "ix_scan_tasks_open_lease_expires_at" not in {
            i["name"] for i in insp.get_indexes("scan_tasks")
        }
        command.upgrade(cfg, "head")
        assert "lease_expires_at" in {c["name"] for c in inspect(eng).get_columns("scan_tasks")}
    finally:
        eng.dispose()
