"""Scan-to-task coordination against live PostgreSQL (discovery_test). SYNTHETIC data only."""

import threading
import time
import uuid
from collections.abc import Callable
from typing import Any

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import Engine, func, select, text, update
from sqlalchemy.orm import Session, sessionmaker

from backend.orchestrator import (
    DataSourceNotFoundError,
    InitialTaskSpec,
    InvalidStateTransitionError,
    InvalidTaskTransitionError,
    OrchestratorError,
    ScanNotFoundError,
    ScanPersistenceError,
    ScanTaskCoordinator,
    TaskStatus,
    TaskType,
    TenantSourceMismatchError,
    task_repository,
)
from backend.store.models import AuditLog, DataSource, Scan, ScanStatus, ScanTask, Tenant
from tests.integration.conftest import REPO_ROOT
from tests.integration.test_scan_tasks_lifecycle import run_concurrently

OPS = "user:ops-admin"
A1, A2 = "agent-alpha", "agent-beta"
OPEN = (TaskStatus.PENDING, TaskStatus.CLAIMED, TaskStatus.RUNNING)


# With row-level security (Day 25) another tenant's source is not visible, so it is reported
# as unknown. The mismatch check remains for a login the policies do not apply to.
FOREIGN_SOURCE = (DataSourceNotFoundError, TenantSourceMismatchError)


@pytest.fixture(scope="module")
def factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


@pytest.fixture
def coord(factory: sessionmaker[Session]) -> ScanTaskCoordinator:
    return ScanTaskCoordinator(factory)


def new_source(factory: sessionmaker[Session]) -> tuple[uuid.UUID, uuid.UUID]:
    suffix = uuid.uuid4().hex[:8]
    with factory.begin() as s:
        tenant = Tenant(id=uuid.uuid4(), name=f"Example Org {suffix}")
        source = DataSource(id=uuid.uuid4(), tenant=tenant, name=f"db-{suffix}", type="postgresql")
        s.add_all([tenant, source])
    return tenant.id, source.id


def db_tasks(factory: sessionmaker[Session], scan_id: uuid.UUID) -> list[ScanTask]:
    with factory() as s:
        return list(s.scalars(select(ScanTask).where(ScanTask.scan_id == scan_id)))


def db_scan(factory: sessionmaker[Session], scan_id: uuid.UUID) -> Scan | None:
    with factory() as s:
        return s.get(Scan, scan_id)


def audit_for_tenant(factory: sessionmaker[Session], tenant_id: uuid.UUID) -> list[AuditLog]:
    with factory() as s:
        return list(
            s.scalars(
                select(AuditLog)
                .where(AuditLog.tenant_id == tenant_id)
                .order_by(AuditLog.timestamp, AuditLog.id)
            )
        )


def actions(factory: sessionmaker[Session], tenant_id: uuid.UUID) -> list[str]:
    return [a.action for a in audit_for_tenant(factory, tenant_id)]


# --------------------------------------------------------------------------- creation


def test_create_scan_commits_scan_tasks_and_audit_together(
    coord: ScanTaskCoordinator, factory: sessionmaker[Session]
) -> None:
    tenant_id, source_id = new_source(factory)
    result = coord.create_scan(tenant_id=tenant_id, source_id=source_id, actor=OPS)

    scan = db_scan(factory, result.scan.scan_id)
    assert scan is not None and scan.status is ScanStatus.PENDING
    tasks = db_tasks(factory, scan.id)
    assert [(t.task_type, t.status, t.tenant_id) for t in tasks] == [
        (TaskType.DISCOVER_ASSETS, TaskStatus.PENDING, tenant_id)
    ]
    assert tasks[0].parameters == {} and tasks[0].attempt_count == 0
    # Same transaction → same audit timestamp, so compare without order.
    assert sorted(actions(factory, tenant_id)) == ["scan.created", "task.created"]
    [created] = [a for a in audit_for_tenant(factory, tenant_id) if a.action == "task.created"]
    assert created.resource_id == str(tasks[0].id)
    assert created.event_metadata["cause"] == "scan_prepared"
    assert created.event_metadata["scan_id"] == str(scan.id)


def test_prepare_and_start_are_idempotent_for_tasks(
    coord: ScanTaskCoordinator, factory: sessionmaker[Session]
) -> None:
    tenant_id, source_id = new_source(factory)
    scan_id = coord.scans.create_scan(tenant_id=tenant_id, source_id=source_id, actor=OPS).scan_id
    assert db_tasks(factory, scan_id) == []  # scan-only create is unchanged

    assert len(coord.prepare_scan(scan_id, tenant_id=tenant_id, actor=OPS).created_task_ids) == 1
    assert not coord.prepare_scan(scan_id, tenant_id=tenant_id, actor=OPS).changed
    started = coord.start_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    assert started.scan.status is ScanStatus.RUNNING and started.created_task_ids == ()
    assert not coord.prepare_scan(scan_id, tenant_id=tenant_id, actor=OPS).changed
    assert len(db_tasks(factory, scan_id)) == 1
    assert actions(factory, tenant_id).count("task.created") == 1


def test_start_scan_of_unprepared_scan_creates_tasks(
    coord: ScanTaskCoordinator, factory: sessionmaker[Session]
) -> None:
    tenant_id, source_id = new_source(factory)
    scan_id = coord.scans.create_scan(tenant_id=tenant_id, source_id=source_id, actor=OPS).scan_id
    result = coord.start_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    assert result.scan.status is ScanStatus.RUNNING and len(result.created_task_ids) == 1
    acts = actions(factory, tenant_id)
    assert acts[0] == "scan.created"  # earlier transaction
    assert sorted(acts[1:]) == ["scan.started", "task.created"]  # one transaction


@pytest.mark.parametrize("finish", ["cancel", "complete", "fail"])
def test_finished_scans_get_no_tasks(
    coord: ScanTaskCoordinator, factory: sessionmaker[Session], finish: str
) -> None:
    tenant_id, source_id = new_source(factory)
    scan_id = coord.scans.create_scan(tenant_id=tenant_id, source_id=source_id, actor=OPS).scan_id
    if finish != "cancel":
        coord.scans.start_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    if finish == "cancel":
        coord.scans.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    elif finish == "complete":
        coord.scans.complete_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    else:
        coord.scans.fail_scan(scan_id, tenant_id=tenant_id, actor=OPS, category="sampling")
    before = actions(factory, tenant_id)
    with pytest.raises(InvalidStateTransitionError):
        coord.prepare_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    with pytest.raises(InvalidStateTransitionError):
        coord.start_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    assert db_tasks(factory, scan_id) == [] and actions(factory, tenant_id) == before


def test_tenant_isolation(coord: ScanTaskCoordinator, factory: sessionmaker[Session]) -> None:
    tenant_id, source_id = new_source(factory)
    other_tenant, other_source = new_source(factory)
    scan_id = coord.create_scan(tenant_id=tenant_id, source_id=source_id, actor=OPS).scan.scan_id

    with pytest.raises(FOREIGN_SOURCE):
        coord.create_scan(tenant_id=tenant_id, source_id=other_source, actor=OPS)
    for op in (coord.prepare_scan, coord.start_scan, coord.cancel_scan):
        with pytest.raises(ScanNotFoundError):
            op(scan_id, tenant_id=other_tenant, actor=OPS)
    assert db_scan(factory, scan_id).status is ScanStatus.PENDING  # type: ignore[union-attr]
    assert [t.status for t in db_tasks(factory, scan_id)] == [TaskStatus.PENDING]
    assert actions(factory, other_tenant) == []
    assert coord.tasks.claim_next_task(tenant_id=other_tenant, agent_id=A1) is None


def test_scan_whose_source_belongs_to_another_tenant_is_rejected(
    coord: ScanTaskCoordinator, factory: sessionmaker[Session]
) -> None:
    tenant_id, source_id = new_source(factory)
    other_tenant, _ = new_source(factory)
    scan_id = coord.scans.create_scan(tenant_id=tenant_id, source_id=source_id, actor=OPS).scan_id
    with factory.begin() as s:  # simulate inconsistent data (no DB constraint prevents it)
        s.get(DataSource, source_id).tenant_id = other_tenant  # type: ignore[union-attr]
    with pytest.raises(FOREIGN_SOURCE):
        coord.prepare_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    assert db_tasks(factory, scan_id) == []


# --------------------------------------------------------------------------- atomic rollback


def test_task_insert_failure_rolls_back_scan_creation(
    coord: ScanTaskCoordinator, factory: sessionmaker[Session]
) -> None:
    tenant_id, source_id = new_source(factory)
    # Bypass the up-front validation so the database CHECK constraint rejects the task.
    coord._plan = (InitialTaskSpec(TaskType.DISCOVER_ASSETS, priority=500),)
    coord._clean_params = {TaskType.DISCOVER_ASSETS: {}}
    with pytest.raises(ScanPersistenceError) as exc_info:
        coord.create_scan(tenant_id=tenant_id, source_id=source_id, actor=OPS)
    assert exc_info.value.cause_type == "CheckViolation"
    assert "priority" not in str(exc_info.value)  # no driver message
    with factory() as s:
        assert s.scalar(select(func.count()).where(Scan.tenant_id == tenant_id)) == 0
        assert s.scalar(select(func.count()).where(ScanTask.tenant_id == tenant_id)) == 0
    assert actions(factory, tenant_id) == []  # audit rolled back too


def test_task_insert_failure_rolls_back_scan_start(
    coord: ScanTaskCoordinator, factory: sessionmaker[Session]
) -> None:
    tenant_id, source_id = new_source(factory)
    scan_id = coord.scans.create_scan(tenant_id=tenant_id, source_id=source_id, actor=OPS).scan_id
    coord._plan = (InitialTaskSpec(TaskType.DISCOVER_ASSETS, max_attempts=99),)
    coord._clean_params = {TaskType.DISCOVER_ASSETS: {}}
    with pytest.raises(ScanPersistenceError):
        coord.start_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    scan = db_scan(factory, scan_id)
    assert scan is not None and scan.status is ScanStatus.PENDING and scan.started_at is None
    assert db_tasks(factory, scan_id) == []
    assert actions(factory, tenant_id) == ["scan.created"]


def test_task_cancel_failure_rolls_back_scan_cancel(
    coord: ScanTaskCoordinator, factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    tenant_id, source_id = new_source(factory)
    scan_id = coord.create_scan(tenant_id=tenant_id, source_id=source_id, actor=OPS).scan.scan_id
    coord.start_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    task_id = coord.tasks.claim_next_task(tenant_id=tenant_id, agent_id=A1).task_id  # type: ignore[union-attr]
    before = actions(factory, tenant_id)
    original = coord.tasks._cancel_open_in

    def cancel_then_db_error(session: Session, *args: Any, **kwargs: Any) -> Any:
        result = original(session, *args, **kwargs)
        session.execute(text("SELECT 1 / 0"))  # real database error after the updates
        return result

    monkeypatch.setattr(coord.tasks, "_cancel_open_in", cancel_then_db_error)
    with pytest.raises(ScanPersistenceError) as exc_info:
        coord.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    assert exc_info.value.cause_type == "DivisionByZero"

    scan = db_scan(factory, scan_id)
    assert scan is not None and scan.status is ScanStatus.RUNNING and scan.completed_at is None
    [task] = db_tasks(factory, scan_id)
    assert task.id == task_id and task.status is TaskStatus.CLAIMED
    assert actions(factory, tenant_id) == before  # no scan.cancelled / task.cancelled


# --------------------------------------------------------------------------- cancellation


def test_cancel_propagates_to_open_tasks_only(
    coord: ScanTaskCoordinator, factory: sessionmaker[Session]
) -> None:
    tenant_id, source_id = new_source(factory)
    scan_id = coord.create_scan(tenant_id=tenant_id, source_id=source_id, actor=OPS).scan.scan_id
    coord.start_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    t = coord.tasks

    def make() -> uuid.UUID:
        return t.create_task(
            tenant_id=tenant_id, scan_id=scan_id, task_type="sample_data", actor=OPS
        ).task_id

    discover = next(v.task_id for v in t.list_scan_tasks(scan_id, tenant_id=tenant_id))
    claimed, running, completed, failed, cancelled = (make() for _ in range(5))
    for task_id, agent in ((claimed, A1), (running, A2)):
        t.claim_task(task_id, tenant_id=tenant_id, agent_id=agent)
    t.start_task(running, tenant_id=tenant_id, agent_id=A2)
    for task_id in (completed, failed):
        t.claim_task(task_id, tenant_id=tenant_id, agent_id=A1)
        t.start_task(task_id, tenant_id=tenant_id, agent_id=A1)
    t.complete_task(completed, tenant_id=tenant_id, agent_id=A1)
    t.fail_task(failed, tenant_id=tenant_id, agent_id=A1, category="sampling")
    t.cancel_task(cancelled, tenant_id=tenant_id, actor=OPS)
    snapshot = {x.id: (x.status, x.updated_at, x.completed_at) for x in db_tasks(factory, scan_id)}

    result = coord.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)

    assert result.scan.status is ScanStatus.CANCELLED and result.open_tasks == ()
    assert set(result.cancelled_task_ids) == {discover, claimed, running}
    after = {x.id: x for x in db_tasks(factory, scan_id)}
    assert all(after[i].status is TaskStatus.CANCELLED for i in (discover, claimed, running))
    for i in (completed, failed, cancelled):  # byte-for-byte unchanged
        assert (after[i].status, after[i].updated_at, after[i].completed_at) == snapshot[i]
    assert not any(x.status in OPEN for x in after.values())

    events = audit_for_tenant(factory, tenant_id)
    cascade = [e for e in events if e.event_metadata.get("cause") == "scan_cancelled"]
    assert sorted(str(e.resource_id) for e in cascade) == sorted(
        str(i) for i in (discover, claimed, running)
    )
    assert {e.action for e in cascade} == {"task.cancelled"}
    assert [e.action for e in events].count("scan.cancelled") == 1


def test_repeated_cancel_is_safe_and_heals_scan_only_cancels(
    coord: ScanTaskCoordinator, factory: sessionmaker[Session]
) -> None:
    tenant_id, source_id = new_source(factory)
    scan_id = coord.create_scan(tenant_id=tenant_id, source_id=source_id, actor=OPS).scan.scan_id
    coord.scans.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)  # legacy scan-only path
    [task] = db_tasks(factory, scan_id)
    assert task.status is TaskStatus.PENDING
    with pytest.raises(InvalidTaskTransitionError):  # but it is not executable
        coord.tasks.claim_task(task.id, tenant_id=tenant_id, agent_id=A1)

    healed = coord.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    assert not healed.scan.changed and healed.cancelled_task_ids == (task.id,)
    again = coord.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    assert not again.changed
    assert actions(factory, tenant_id).count("scan.cancelled") == 1
    assert actions(factory, tenant_id).count("task.cancelled") == 1


def test_task_lifecycle_guards_follow_the_scan(
    coord: ScanTaskCoordinator, factory: sessionmaker[Session]
) -> None:
    tenant_id, source_id = new_source(factory)
    scan_id = coord.create_scan(tenant_id=tenant_id, source_id=source_id, actor=OPS).scan.scan_id
    task_id = coord.tasks.claim_next_task(tenant_id=tenant_id, agent_id=A1).task_id  # type: ignore[union-attr]
    with pytest.raises(InvalidTaskTransitionError, match="scan is pending"):
        coord.tasks.start_task(task_id, tenant_id=tenant_id, agent_id=A1)

    coord.start_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    running = coord.tasks.start_task(task_id, tenant_id=tenant_id, agent_id=A1)
    assert running.status is TaskStatus.RUNNING and running.attempt_count == 1

    coord.scans.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)  # scan only
    with pytest.raises(InvalidTaskTransitionError, match="scan is cancelled"):
        coord.tasks.complete_task(task_id, tenant_id=tenant_id, agent_id=A1)
    coord.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    with pytest.raises(InvalidTaskTransitionError):
        coord.tasks.complete_task(task_id, tenant_id=tenant_id, agent_id=A1)
    final = coord.tasks.get_task(task_id, tenant_id=tenant_id)
    assert final.status is TaskStatus.CANCELLED and final.attempt_count == 1


# --------------------------------------------------------------------------- concurrency


def _ok(results: list[Any]) -> list[Any]:
    """Domain rejections are legitimate race outcomes; database failures (deadlock, lock
    timeout → ScanPersistenceError) and any other exception are not."""

    def unexpected(r: Any) -> bool:
        if not isinstance(r, Exception):
            return False
        return isinstance(r, ScanPersistenceError) or not isinstance(r, OrchestratorError)

    bad = [r for r in results if unexpected(r)]
    assert bad == [], bad
    return [r for r in results if not isinstance(r, Exception)]


@pytest.mark.parametrize("round_", range(3))
def test_concurrent_prepares_create_exactly_one_task(
    coord: ScanTaskCoordinator, factory: sessionmaker[Session], round_: int
) -> None:
    tenant_id, source_id = new_source(factory)
    scan_id = coord.scans.create_scan(tenant_id=tenant_id, source_id=source_id, actor=OPS).scan_id
    calls: list[Callable[[], Any]] = [
        lambda: coord.prepare_scan(scan_id, tenant_id=tenant_id, actor=OPS) for _ in range(8)
    ]
    calls.append(lambda: coord.start_scan(scan_id, tenant_id=tenant_id, actor=OPS))
    done = _ok(run_concurrently(*calls))
    assert len(done) == 9
    assert sum(len(r.created_task_ids) for r in done) == 1
    assert len(db_tasks(factory, scan_id)) == 1
    assert actions(factory, tenant_id).count("task.created") == 1


@pytest.mark.parametrize("round_", range(3))
def test_concurrent_cancels_and_agent_activity_leave_no_open_task(
    coord: ScanTaskCoordinator, factory: sessionmaker[Session], round_: int
) -> None:
    tenant_id, source_id = new_source(factory)
    scan_id = coord.create_scan(tenant_id=tenant_id, source_id=source_id, actor=OPS).scan.scan_id
    coord.start_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    extra = [
        coord.tasks.create_task(
            tenant_id=tenant_id, scan_id=scan_id, task_type="sample_data", actor=OPS
        ).task_id
        for _ in range(3)
    ]
    claimed = coord.tasks.claim_task(extra[0], tenant_id=tenant_id, agent_id=A1).task_id

    def agent_start() -> Any:
        return coord.tasks.start_task(claimed, tenant_id=tenant_id, agent_id=A1)

    def agent_claim(agent: str) -> Any:
        return coord.tasks.claim_next_task(tenant_id=tenant_id, agent_id=agent)

    def operator_add() -> Any:
        return coord.tasks.create_task(
            tenant_id=tenant_id, scan_id=scan_id, task_type="classify_data", actor=OPS
        )

    results = run_concurrently(
        lambda: coord.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS),
        lambda: coord.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS),
        lambda: coord.prepare_scan(scan_id, tenant_id=tenant_id, actor=OPS),
        agent_start,
        lambda: agent_claim(A2),
        lambda: agent_claim("agent-gamma"),
        operator_add,
    )
    _ok(results)

    scan = db_scan(factory, scan_id)
    assert scan is not None and scan.status is ScanStatus.CANCELLED
    tasks = db_tasks(factory, scan_id)
    assert [t for t in tasks if t.status in OPEN] == []  # nothing executable left behind
    assert [t.task_type for t in tasks].count(TaskType.DISCOVER_ASSETS) == 1
    acts = actions(factory, tenant_id)
    assert acts.count("scan.cancelled") == 1
    assert acts.count("task.cancelled") == sum(t.status is TaskStatus.CANCELLED for t in tasks)


def test_task_added_while_a_cancel_takes_its_locks_causes_no_deadlock(
    coord: ScanTaskCoordinator,
    factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Another transaction locks the new task first and then waits for a task the cancel
    holds. The cancel must give its locks up instead of waiting for the new task. What that
    transaction then changes must be seen: here it starts the scan."""
    tenant_id, source_id = new_source(factory)
    created = coord.create_scan(tenant_id=tenant_id, source_id=source_id, actor=OPS)
    scan_id, first = created.scan.scan_id, created.tasks[0].task_id
    lock_open_tasks = task_repository.lock_open_tasks
    waiting = threading.Event()
    errors: list[Exception] = []
    others: list[threading.Thread] = []

    def lock_new_then_old(new: uuid.UUID) -> None:
        try:
            with factory.begin() as s:
                pid = s.scalar(text("SELECT pg_backend_pid()"))
                lock = select(ScanTask.id).with_for_update()
                s.execute(lock.where(ScanTask.id == new))
                threading.Thread(target=watch, args=(pid,)).start()
                s.execute(lock.where(ScanTask.id == first))  # held by the cancel
                s.execute(update(Scan).where(Scan.id == scan_id).values(status=ScanStatus.RUNNING))
        except Exception as exc:
            errors.append(exc)

    def watch(pid: int) -> None:
        with factory() as s:
            for _ in range(200):
                if s.scalar(text("SELECT cardinality(pg_blocking_pids(:p))"), {"p": pid}):
                    break
                time.sleep(0.02)
        waiting.set()

    def lock_then_interfere(*args: Any) -> Any:
        locked = lock_open_tasks(*args)
        if not others:
            new = coord.tasks.create_task(
                tenant_id=tenant_id, scan_id=scan_id, task_type="sample_data", actor=OPS
            )
            others.append(threading.Thread(target=lock_new_then_old, args=(new.task_id,)))
            others[0].start()
            assert waiting.wait(10)
        return locked

    monkeypatch.setattr(task_repository, "lock_open_tasks", lock_then_interfere)
    result = coord.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    others[0].join(10)

    assert errors == [] and result.scan.status is ScanStatus.CANCELLED
    assert [t.status for t in db_tasks(factory, scan_id)] == [TaskStatus.CANCELLED] * 2
    (event,) = [e for e in audit_for_tenant(factory, tenant_id) if e.action == "scan.cancelled"]
    assert event.event_metadata["from_status"] == "running"


# --------------------------------------------------------------------------- schema


DAY9_SCAN_TASKS_REVISION = "6d821c26bb0a"
DAY12_AGENTS_REVISION = "82cfbcd04bad"
DAY14_LEASES_REVISION = "9b6be5e34db2"
DAY20_INVENTORY_REVISION = "4c1e7a90d2f6"
DAY25_ISOLATION_REVISION = "a7d35c90e814"
DAY25_ONE_SCAN_REVISION = "c2f8416be05d"


def test_no_new_migration_and_schema_matches() -> None:
    """Day 10 added no migration: the revision after the Day 9 scan_tasks revision is the
    Day 12 agents revision, with nothing in between. Day 14 (task leases and agent
    health) follows Day 12 directly, and Day 20 (asset inventory) follows Day 14. Day 25
    adds two: row-level security, then one open scan per source, the single
    head (the model/schema comparison itself is in test_scan_tasks_lifecycle)."""
    script = ScriptDirectory.from_config(Config(str(REPO_ROOT / "alembic.ini")))
    assert script.get_heads() == [DAY25_ONE_SCAN_REVISION]
    one_scan = script.get_revision(DAY25_ONE_SCAN_REVISION)
    assert one_scan is not None and one_scan.down_revision == DAY25_ISOLATION_REVISION
    isolation = script.get_revision(DAY25_ISOLATION_REVISION)
    assert isolation is not None and isolation.down_revision == DAY20_INVENTORY_REVISION
    day20 = script.get_revision(DAY20_INVENTORY_REVISION)
    assert day20 is not None and day20.down_revision == DAY14_LEASES_REVISION
    day14 = script.get_revision(DAY14_LEASES_REVISION)
    assert day14 is not None and day14.down_revision == DAY12_AGENTS_REVISION
    day12 = script.get_revision(DAY12_AGENTS_REVISION)
    assert day12 is not None and day12.down_revision == DAY9_SCAN_TASKS_REVISION


def test_coordinator_runs_on_the_migrated_schema(engine: Engine) -> None:
    script = ScriptDirectory.from_config(Config(str(REPO_ROOT / "alembic.ini")))
    with engine.connect() as conn:
        version = conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    assert [version] == script.get_heads()
