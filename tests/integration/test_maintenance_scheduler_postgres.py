"""Day 16: the maintenance scheduler against live PostgreSQL. SYNTHETIC data only.

The scheduler calls the real Day 14 health and recovery services. A controllable
clock expires leases without sleeping. Most tests scope the services to the test's
tenant (other tests share the database); the isolation and lock tests run unscoped.
"""

# ruff: noqa: F811 - pytest fixtures imported from the agent tests

import logging
import uuid
from collections import Counter
from typing import Any

import pytest
from sqlalchemy import create_engine, func, select, text, update
from sqlalchemy.orm import Session, sessionmaker

from backend.agent_gateway import AgentGatewayService
from backend.agent_gateway.recovery import LeaseRecoveryService, RecoveryResult
from backend.agent_gateway.scheduler import (
    MaintenanceScheduler,
    NoClusterLock,
    PassLock,
    PostgresAdvisoryLock,
    build_services,
)
from backend.common.config import Settings
from backend.store.models import AuditLog, Scan, ScanStatus, ScanTask, TaskStatus
from tests.integration.test_agent_channel_postgres import (  # noqa: F401 - fixtures used by name
    SENTINEL,
    Org,
    audit,
    factory,
    org,
    other,
    run_concurrently,
    task_row,
)
from tests.integration.test_agent_leases_postgres import (  # noqa: F401 - fixtures used by name
    Clock,
    actions,
    clock,
    gateway,
    held,
)

EXPIRE = 301  # seconds past the 300 s test lease


@pytest.fixture(autouse=True)
def _enabled_loggers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Alembic's fileConfig (integration fixtures) disables loggers that already exist."""
    for name in ("backend.agent_gateway.scheduler", "backend.agent_gateway.recovery"):
        monkeypatch.setattr(logging.getLogger(name), "disabled", False)


class Scoped:
    """The real services, limited to one tenant (the database is shared by tests)."""

    def __init__(self, service: Any, tenant_id: uuid.UUID) -> None:
        self.service = service
        self.tenant_id = tenant_id

    def evaluate(self, **_: Any) -> Any:
        return self.service.evaluate(tenant_id=self.tenant_id)

    def recover(self, *, limit: int, exclude: Any = (), **_: Any) -> RecoveryResult:
        result: RecoveryResult = self.service.recover(
            tenant_id=self.tenant_id, limit=limit, exclude=exclude
        )
        return result


def config(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "maintenance_recovery_batch_limit": 2,
        "maintenance_max_batches_per_pass": 5,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def scheduler(
    factory: sessionmaker[Session],
    clock: Clock,
    tenant_id: uuid.UUID | None,
    *,
    lock: PassLock | None = None,
    recovery: LeaseRecoveryService | None = None,
    **overrides: Any,
) -> MaintenanceScheduler:
    settings = config(**overrides)
    health, default_recovery = build_services(factory, settings, clock=clock)
    service = recovery or default_recovery
    return MaintenanceScheduler(
        factory,
        settings=settings,
        clock=clock,
        lock=lock or NoClusterLock(),
        health=Scoped(health, tenant_id) if tenant_id else health,
        recovery=Scoped(service, tenant_id) if tenant_id else service,
    )


def audit_count(factory: sessionmaker[Session], tenant_id: uuid.UUID) -> int:
    with factory() as s:
        return int(
            s.scalar(
                select(func.count()).select_from(AuditLog).where(AuditLog.tenant_id == tenant_id)
            )
            or 0
        )


# --------------------------------------------------------------------------- recovery


def test_a_pass_recovers_expired_leases_within_retry_limits(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session]
) -> None:
    retried, _, _ = held(org, gateway, factory, start=True, max_attempts=3)
    exhausted, _, _ = held(org, gateway, factory, start=True, max_attempts=1)
    released, _, _ = held(org, gateway, factory)  # claimed, never started
    clock.advance(seconds=EXPIRE)

    report = scheduler(factory, clock, org.tenant_id).run_pass()

    assert report.ran and report.ok
    assert report.batches == 2  # one full batch of 2, then a partial one
    assert report.outcomes == {"retry_scheduled": 1, "exhausted": 1, "released": 1}
    assert report.health is not None and report.health.changed >= 1  # silent agents
    assert task_row(factory, retried).status is TaskStatus.PENDING
    assert task_row(factory, retried).attempt_count == 1
    assert task_row(factory, exhausted).status is TaskStatus.FAILED
    assert task_row(factory, released).status is TaskStatus.PENDING
    # Events of one transaction share a timestamp: compare as sets.
    assert set(actions(factory, exhausted)[-2:]) == {"task.failed", "task.recovery_exhausted"}
    assert set(actions(factory, retried)[-3:]) == {
        "task.failed", "task.retry_scheduled", "task.recovered",
    }  # fmt: skip


def test_tasks_of_finished_scans_are_cancelled_not_retried(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session]
) -> None:
    task_id, _, _ = held(org, gateway, factory, start=True, max_attempts=3)
    with factory.begin() as s:
        scan_id = s.scalar(select(ScanTask.scan_id).where(ScanTask.id == task_id))
        s.execute(update(Scan).where(Scan.id == scan_id).values(status=ScanStatus.FAILED))
    clock.advance(seconds=EXPIRE)

    report = scheduler(factory, clock, org.tenant_id).run_pass()

    assert report.outcomes == {"cancelled": 1}
    row = task_row(factory, task_id)
    assert row.status is TaskStatus.CANCELLED and row.attempt_count == 1


def test_repeated_passes_are_idempotent(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session]
) -> None:
    held(org, gateway, factory, start=True)
    clock.advance(seconds=EXPIRE)
    sched = scheduler(factory, clock, org.tenant_id)
    assert sched.run_pass().recovered == 1
    events = audit_count(factory, org.tenant_id)

    again = sched.run_pass()

    assert (again.recovered, again.batches, again.ok) == (0, 1, True)
    assert again.health is not None and again.health.changed == 0
    new = [(e.action, e.resource_type) for e in audit(factory, org.tenant_id)][events:]
    assert new == []  # no new audit events


def test_unscoped_pass_keeps_tenants_apart(
    org: Org, other: Org, gateway: AgentGatewayService, clock: Clock,
    factory: sessionmaker[Session],
) -> None:  # fmt: skip
    expired, _, _ = held(org, gateway, factory, start=True)
    clock.advance(seconds=EXPIRE)
    valid, _, _ = held(other, gateway, factory, start=True)  # lease from "now"
    before = task_row(factory, valid)
    other_task_events = actions(factory, valid)

    report = scheduler(factory, clock, None, maintenance_max_batches_per_pass=50).run_pass()

    assert report.ok
    assert task_row(factory, expired).status is TaskStatus.PENDING
    after = task_row(factory, valid)
    assert (after.status, after.assigned_agent_id, after.lease_expires_at) == (
        before.status, before.assigned_agent_id, before.lease_expires_at,
    )  # fmt: skip
    assert actions(factory, valid) == other_task_events  # its task was not touched
    # Health is evaluated for every tenant, each agent's event in its own tenant.
    assert {e.tenant_id for e in audit(factory, other.tenant_id)} == {other.tenant_id}
    recovered_events = [e for e in audit(factory, org.tenant_id) if e.action == "task.recovered"]
    assert [e.resource_id for e in recovered_events] == [str(expired)]


# --------------------------------------------------------------------------- failures


def test_one_failing_task_does_not_block_the_others(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    tasks = [held(org, gateway, factory, start=True)[0] for _ in range(3)]
    poison = tasks[1]
    clock.advance(seconds=EXPIRE)
    recovery = LeaseRecoveryService(factory, clock=clock)
    original = recovery._recover_one

    def failing(session: Session, task: ScanTask) -> Any:
        if task.id == poison:
            session.execute(text("SELECT 1/0"))  # a real database error mid-transaction
        return original(session, task)

    monkeypatch.setattr(recovery, "_recover_one", failing)
    before = task_row(factory, poison)
    poison_events = actions(factory, poison)
    sched = scheduler(factory, clock, org.tenant_id, recovery=recovery)

    report = sched.run_pass()

    assert report.ok and (report.recovered, report.recovery_failed) == (2, 1)
    after = task_row(factory, poison)
    assert (after.status, after.assigned_agent_id, after.lease_expires_at) == (
        before.status, before.assigned_agent_id, before.lease_expires_at,
    )  # fmt: skip
    assert actions(factory, poison) == poison_events  # rolled back: no audit event
    monkeypatch.setattr(recovery, "_recover_one", original)
    assert sched.run_pass().recovered == 1  # retried by the next pass


def test_database_failures_are_reported_and_change_nothing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret = f"pw-{SENTINEL}"
    engine = create_engine(
        f"postgresql+psycopg://nobody:{secret}@127.0.0.1:1/none",
        connect_args={"connect_timeout": 2},
    )
    broken = sessionmaker(bind=engine)
    try:
        with_lock = MaintenanceScheduler(
            broken, settings=config(), lock=PostgresAdvisoryLock(engine)
        )
        assert with_lock.run_pass().errors == ("lock:OperationalError",)

        sched = MaintenanceScheduler(broken, settings=config(), lock=NoClusterLock())
        waits: list[float] = []

        def fake_wait(timeout: float | None = None) -> bool:
            waits.append(timeout or 0)
            if len(waits) == 2:
                sched.request_stop()
            return sched.stopping

        sched._stop.wait = fake_wait  # type: ignore[method-assign]
        with caplog.at_level(logging.DEBUG, logger="backend.agent_gateway"):
            sched.run_forever()
    finally:
        engine.dispose()
    assert sched.last_report is not None
    assert sched.last_report.errors == (
        "health:ScanPersistenceError",
        "recovery:ScanPersistenceError",
        "settlement:ScanPersistenceError",
    )
    assert sched.consecutive_failures == 2 and sched.passes == 2  # kept running
    assert waits[1] > waits[0]  # backing off
    assert "Maintenance step health failed (ScanPersistenceError)" in caplog.text
    assert secret not in caplog.text and "127.0.0.1" not in caplog.text


# --------------------------------------------------------------------------- concurrency


def test_advisory_lock_lets_one_pass_run_cluster_wide(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    engine: Any,
) -> None:  # fmt: skip
    task_id, _, _ = held(org, gateway, factory, start=True)
    clock.advance(seconds=EXPIRE)
    elsewhere = PostgresAdvisoryLock(engine)  # another scheduler process
    assert elsewhere.acquire()
    try:
        sched = scheduler(factory, clock, org.tenant_id, lock=PostgresAdvisoryLock(engine))
        report = sched.run_pass()
        assert (report.ran, report.skipped_reason) == (False, "locked_elsewhere")
        assert task_row(factory, task_id).status is TaskStatus.RUNNING
    finally:
        elsewhere.release()

    assert sched.run_pass().recovered == 1
    probe = PostgresAdvisoryLock(engine)  # the lock was released after the pass
    assert probe.acquire()
    probe.release()


@pytest.mark.parametrize("lock_kind", ["advisory", "row_locks_only"])
def test_concurrent_schedulers_never_recover_a_task_twice(
    org: Org, gateway: AgentGatewayService, clock: Clock, factory: sessionmaker[Session],
    engine: Any, lock_kind: str,
) -> None:  # fmt: skip
    tasks = [held(org, gateway, factory, start=i % 2 == 0)[0] for i in range(6)]
    clock.advance(seconds=EXPIRE)

    def make() -> MaintenanceScheduler:
        lock = PostgresAdvisoryLock(engine) if lock_kind == "advisory" else NoClusterLock()
        return scheduler(factory, clock, org.tenant_id, lock=lock)

    schedulers = [make() for _ in range(4)]
    reports = run_concurrently(*[s.run_pass for s in schedulers])
    assert not [r for r in reports if isinstance(r, Exception)], reports
    assert all(r.ok for r in reports)
    if lock_kind == "advisory":
        assert sum(r.ran for r in reports) >= 1
    assert sum(r.recovered for r in reports) == len(tasks)
    counts = Counter(
        e.resource_id for e in audit(factory, org.tenant_id) if e.action == "task.recovered"
    )
    assert counts == Counter(str(t) for t in tasks)  # each exactly once
    assert {task_row(factory, t).status for t in tasks} == {TaskStatus.PENDING}
