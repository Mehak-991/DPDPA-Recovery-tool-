"""Scan-task service against live PostgreSQL (discovery_test). SYNTHETIC data only."""

import threading
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import Engine, create_engine, inspect, select, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

import backend.store.models  # noqa: F401  (full metadata for compare)
from backend.orchestrator import (
    FailureCategory,
    InvalidTaskConfigurationError,
    InvalidTaskTransitionError,
    ScanLifecycleService,
    ScanNotFoundError,
    ScanPersistenceError,
    ScanTaskService,
    TaskAlreadyClaimedError,
    TaskNotFoundError,
    TaskNotOwnedError,
    TaskNotReadyError,
    TaskRetryLimitReachedError,
    TaskRetryNotAllowedError,
    TaskStatus,
    TaskType,
)
from backend.orchestrator import task_service as task_service_mod
from backend.store.base import Base
from backend.store.models import AuditLog, DataSource, ScanTask, Tenant
from tests.integration.conftest import REPO_ROOT

OPS = "user:ops-admin"
A1, A2 = "agent-alpha", "agent-beta"
SENTINEL_PII = "9876543210"
SENTINEL_SECRET = "zz-sentinel-secret-dsn"  # noqa: S105 - fake sentinel


@pytest.fixture(scope="module")
def factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


@pytest.fixture
def scans(factory: sessionmaker[Session]) -> ScanLifecycleService:
    return ScanLifecycleService(factory)


@pytest.fixture
def tasks(factory: sessionmaker[Session]) -> ScanTaskService:
    return ScanTaskService(factory)


def new_scan(
    factory: sessionmaker[Session], scans: ScanLifecycleService, *, running: bool = True
) -> tuple[uuid.UUID, uuid.UUID]:
    suffix = uuid.uuid4().hex[:8]
    with factory.begin() as s:
        tenant = Tenant(id=uuid.uuid4(), name=f"Example Org {suffix}")
        source = DataSource(id=uuid.uuid4(), tenant=tenant, name=f"db-{suffix}", type="postgresql")
        s.add_all([tenant, source])
    view = scans.create_scan(tenant_id=tenant.id, source_id=source.id, actor=OPS)
    if running:
        scans.start_scan(view.scan_id, tenant_id=tenant.id, actor=OPS)
    return view.scan_id, tenant.id


def task_audits(factory: sessionmaker[Session], task_id: uuid.UUID) -> list[AuditLog]:
    with factory() as s:
        return list(
            s.scalars(
                select(AuditLog)
                .where(AuditLog.resource_type == "scan_task", AuditLog.resource_id == str(task_id))
                .order_by(AuditLog.timestamp, AuditLog.id)
            )
        )


def actions(factory: sessionmaker[Session], task_id: uuid.UUID) -> list[str]:
    return [a.action for a in task_audits(factory, task_id)]


@pytest.fixture
def task(
    tasks: ScanTaskService, factory: sessionmaker[Session], scans: ScanLifecycleService
) -> Any:
    scan_id, tenant_id = new_scan(factory, scans)
    view = tasks.create_task(
        tenant_id=tenant_id,
        scan_id=scan_id,
        task_type=TaskType.SAMPLE_DATA,
        actor=OPS,
        priority=70,
        max_attempts=2,
        parameters={"asset_refs": ["public.customers"], "max_rows": 200},
    )
    return view


# --------------------------------------------------------------------------- creation & isolation


def test_create_task(task: Any, tasks: ScanTaskService, factory: sessionmaker[Session]) -> None:
    assert task.status is TaskStatus.PENDING and task.task_type is TaskType.SAMPLE_DATA
    assert (task.priority, task.attempt_count, task.max_attempts) == (70, 0, 2)
    assert task.parameters == {"asset_refs": ["public.customers"], "max_rows": 200}
    assert task.assigned_agent_id is None and task.claimed_at is None
    assert task.created_at.tzinfo is not None
    assert tasks.get_task(task.task_id, tenant_id=task.tenant_id).task_id == task.task_id
    assert actions(factory, task.task_id) == ["task.created"]


def test_tenant_isolation(
    task: Any, tasks: ScanTaskService, factory: sessionmaker[Session], scans: ScanLifecycleService
) -> None:
    _, other_tenant = new_scan(factory, scans)
    with pytest.raises(TaskNotFoundError):
        tasks.get_task(task.task_id, tenant_id=other_tenant)
    with pytest.raises(TaskNotFoundError):
        tasks.claim_task(task.task_id, tenant_id=other_tenant, agent_id=A1)
    with pytest.raises(TaskNotFoundError):
        tasks.cancel_task(task.task_id, tenant_id=other_tenant, actor=OPS)
    with pytest.raises(ScanNotFoundError):
        tasks.list_scan_tasks(task.scan_id, tenant_id=other_tenant)
    with pytest.raises(ScanNotFoundError):
        tasks.create_task(
            tenant_id=other_tenant, scan_id=task.scan_id, task_type="sample_data", actor=OPS
        )
    assert tasks.claim_next_task(tenant_id=other_tenant, agent_id=A1) is None


@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"task_type": "drop_tables"}, InvalidTaskConfigurationError),
        ({"priority": 101}, InvalidTaskConfigurationError),
        ({"priority": -1}, InvalidTaskConfigurationError),
        ({"max_attempts": 0}, InvalidTaskConfigurationError),
        ({"max_attempts": 11}, InvalidTaskConfigurationError),
        ({"parameters": {"query": f"SELECT '{SENTINEL_PII}'"}}, InvalidTaskConfigurationError),
        ({"actor": "bad actor"}, InvalidTaskConfigurationError),
    ],
)
def test_invalid_task_input(
    tasks: ScanTaskService,
    factory: sessionmaker[Session],
    scans: ScanLifecycleService,
    kwargs: dict[str, Any],
    error: type[Exception],
) -> None:
    scan_id, tenant_id = new_scan(factory, scans)
    args = {"tenant_id": tenant_id, "scan_id": scan_id, "task_type": "sample_data", "actor": OPS}
    with pytest.raises(error) as exc_info:
        tasks.create_task(**{**args, **kwargs})
    assert SENTINEL_PII not in str(exc_info.value)
    assert tasks.list_scan_tasks(scan_id, tenant_id=tenant_id) == []


def test_invalid_scan_and_task_references(
    tasks: ScanTaskService, factory: sessionmaker[Session], scans: ScanLifecycleService
) -> None:
    scan_id, tenant_id = new_scan(factory, scans)
    with pytest.raises(ScanNotFoundError):
        tasks.create_task(
            tenant_id=tenant_id, scan_id=uuid.uuid4(), task_type="sample_data", actor=OPS
        )
    with pytest.raises(TaskNotFoundError):
        tasks.get_task(uuid.uuid4(), tenant_id=tenant_id)
    with pytest.raises(InvalidTaskConfigurationError):
        tasks.get_task("not-a-uuid", tenant_id=tenant_id)  # type: ignore[arg-type]
    scans.complete_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    with pytest.raises(InvalidTaskConfigurationError, match="completed scan"):
        tasks.create_task(tenant_id=tenant_id, scan_id=scan_id, task_type="sample_data", actor=OPS)


# --------------------------------------------------------------------------- lifecycle


def test_full_lifecycle_and_timestamps(
    task: Any, tasks: ScanTaskService, factory: sessionmaker[Session]
) -> None:
    t, tid = task.task_id, task.tenant_id
    claimed = tasks.claim_task(t, tenant_id=tid, agent_id=A1)
    assert claimed.status is TaskStatus.CLAIMED and claimed.assigned_agent_id == A1
    assert claimed.claimed_at is not None and claimed.claimed_at >= claimed.created_at
    running = tasks.start_task(t, tenant_id=tid, agent_id=A1)
    assert running.status is TaskStatus.RUNNING and running.attempt_count == 1
    assert running.started_at is not None and running.started_at >= claimed.claimed_at
    done = tasks.complete_task(t, tenant_id=tid, agent_id=A1)
    assert done.status is TaskStatus.COMPLETED and done.completed_at is not None
    assert done.completed_at >= running.started_at
    again = tasks.complete_task(t, tenant_id=tid, agent_id=A1)
    assert again.changed is False and again.completed_at == done.completed_at
    assert actions(factory, t) == ["task.created", "task.claimed", "task.started", "task.completed"]
    with pytest.raises(InvalidTaskTransitionError):
        tasks.start_task(t, tenant_id=tid, agent_id=A1)  # completed never restarts
    with pytest.raises(TaskRetryNotAllowedError):
        tasks.retry_task(t, tenant_id=tid, actor=OPS)


def test_invalid_transitions(task: Any, tasks: ScanTaskService) -> None:
    t, tid = task.task_id, task.tenant_id
    with pytest.raises(TaskNotOwnedError):  # pending: nobody holds it
        tasks.start_task(t, tenant_id=tid, agent_id=A1)
    with pytest.raises(TaskNotOwnedError):
        tasks.complete_task(t, tenant_id=tid, agent_id=A1)
    tasks.claim_task(t, tenant_id=tid, agent_id=A1)
    with pytest.raises(InvalidTaskTransitionError):
        tasks.complete_task(t, tenant_id=tid, agent_id=A1)  # claimed, not running
    with pytest.raises(InvalidTaskTransitionError):
        tasks.fail_task(t, tenant_id=tid, agent_id=A1, category="sampling")
    tasks.start_task(t, tenant_id=tid, agent_id=A1)
    with pytest.raises(InvalidTaskTransitionError):
        tasks.start_task(t, tenant_id=tid, agent_id=A1)  # duplicate start
    with pytest.raises(InvalidTaskTransitionError):
        tasks.release_task(t, tenant_id=tid, agent_id=A1)  # running cannot be released


def test_start_requires_running_scan(
    tasks: ScanTaskService, factory: sessionmaker[Session], scans: ScanLifecycleService
) -> None:
    scan_id, tenant_id = new_scan(factory, scans, running=False)
    t = tasks.create_task(
        tenant_id=tenant_id, scan_id=scan_id, task_type="discover_assets", actor=OPS
    )
    tasks.claim_task(t.task_id, tenant_id=tenant_id, agent_id=A1)  # pending scan: claimable
    with pytest.raises(InvalidTaskTransitionError, match="scan is pending"):
        tasks.start_task(t.task_id, tenant_id=tenant_id, agent_id=A1)


# --------------------------------------------------------------------------- assignment & claiming


def test_assignment_reserves_the_task(
    task: Any, tasks: ScanTaskService, factory: sessionmaker[Session]
) -> None:
    t, tid = task.task_id, task.tenant_id
    assigned = tasks.assign_task(t, tenant_id=tid, agent_id=A2, actor=OPS)
    assert assigned.assigned_agent_id == A2 and assigned.status is TaskStatus.PENDING
    assert tasks.assign_task(t, tenant_id=tid, agent_id=A2, actor=OPS).changed is False
    with pytest.raises(TaskAlreadyClaimedError, match="reserved"):
        tasks.claim_task(t, tenant_id=tid, agent_id=A1)
    assert tasks.claim_next_task(tenant_id=tid, agent_id=A1) is None  # not offered to A1
    claimed = tasks.claim_next_task(tenant_id=tid, agent_id=A2)
    assert claimed is not None and claimed.task_id == t
    with pytest.raises(InvalidTaskTransitionError):
        tasks.assign_task(t, tenant_id=tid, agent_id=A1, actor=OPS)  # only pending
    assert "task.assigned" in actions(factory, t)


def test_claim_by_other_agent_rejected_and_repeat_claim_idempotent(
    task: Any, tasks: ScanTaskService
) -> None:
    t, tid = task.task_id, task.tenant_id
    first = tasks.claim_task(t, tenant_id=tid, agent_id=A1)
    assert tasks.claim_task(t, tenant_id=tid, agent_id=A1).changed is False
    with pytest.raises(TaskAlreadyClaimedError):
        tasks.claim_task(t, tenant_id=tid, agent_id=A2)
    with pytest.raises(TaskNotOwnedError):
        tasks.start_task(t, tenant_id=tid, agent_id=A2)
    with pytest.raises(TaskNotOwnedError):
        tasks.release_task(t, tenant_id=tid, agent_id=A2)
    assert tasks.get_task(t, tenant_id=tid).claimed_at == first.claimed_at


def test_claim_next_respects_priority(
    tasks: ScanTaskService, factory: sessionmaker[Session], scans: ScanLifecycleService
) -> None:
    scan_id, tenant_id = new_scan(factory, scans)
    low = tasks.create_task(
        tenant_id=tenant_id, scan_id=scan_id, task_type="extract_metadata", actor=OPS, priority=10
    )
    high = tasks.create_task(
        tenant_id=tenant_id, scan_id=scan_id, task_type="discover_assets", actor=OPS, priority=90
    )
    first = tasks.claim_next_task(tenant_id=tenant_id, agent_id=A1)
    second = tasks.claim_next_task(tenant_id=tenant_id, agent_id=A2)
    assert first is not None and second is not None
    assert (first.task_id, second.task_id) == (high.task_id, low.task_id)
    assert tasks.claim_next_task(tenant_id=tenant_id, agent_id=A1) is None
    only = tasks.claim_next_task(
        tenant_id=tenant_id, agent_id=A1, task_types=[TaskType.CLASSIFY_DATA]
    )
    assert only is None


def test_release(task: Any, tasks: ScanTaskService, factory: sessionmaker[Session]) -> None:
    t, tid = task.task_id, task.tenant_id
    tasks.claim_task(t, tenant_id=tid, agent_id=A1)
    released = tasks.release_task(t, tenant_id=tid, agent_id=A1)
    assert released.status is TaskStatus.PENDING
    assert released.assigned_agent_id is None and released.claimed_at is None
    assert released.attempt_count == 0  # releasing consumes no attempt
    assert tasks.claim_task(t, tenant_id=tid, agent_id=A2).assigned_agent_id == A2
    assert "task.released" in actions(factory, t)


# --------------------------------------------------------------------------- cancel / fail / retry


def test_cancellation(task: Any, tasks: ScanTaskService, factory: sessionmaker[Session]) -> None:
    t, tid = task.task_id, task.tenant_id
    tasks.claim_task(t, tenant_id=tid, agent_id=A1)
    tasks.start_task(t, tenant_id=tid, agent_id=A1)
    cancelled = tasks.cancel_task(t, tenant_id=tid, actor=OPS)
    assert cancelled.status is TaskStatus.CANCELLED and cancelled.completed_at is not None
    assert tasks.cancel_task(t, tenant_id=tid, actor=OPS).changed is False
    with pytest.raises(InvalidTaskTransitionError):
        tasks.complete_task(t, tenant_id=tid, agent_id=A1)
    with pytest.raises(TaskRetryNotAllowedError):
        tasks.retry_task(t, tenant_id=tid, actor=OPS)
    assert actions(factory, t).count("task.cancelled") == 1


def test_cancel_open_tasks_of_a_scan(
    tasks: ScanTaskService, factory: sessionmaker[Session], scans: ScanLifecycleService
) -> None:
    scan_id, tenant_id = new_scan(factory, scans)
    ids = [
        tasks.create_task(tenant_id=tenant_id, scan_id=scan_id, task_type=t, actor=OPS).task_id
        for t in ("discover_assets", "extract_metadata", "store_findings")
    ]
    tasks.claim_task(ids[1], tenant_id=tenant_id, agent_id=A1)
    cancelled = tasks.cancel_open_tasks(scan_id, tenant_id=tenant_id, actor=OPS)
    assert {c.task_id for c in cancelled} == set(ids)
    assert all(
        t.status is TaskStatus.CANCELLED
        for t in tasks.list_scan_tasks(scan_id, tenant_id=tenant_id)
    )


def test_failure_and_retry_until_max_attempts(
    task: Any, tasks: ScanTaskService, factory: sessionmaker[Session]
) -> None:
    t, tid = task.task_id, task.tenant_id  # max_attempts = 2
    tasks.claim_task(t, tenant_id=tid, agent_id=A1)
    tasks.start_task(t, tenant_id=tid, agent_id=A1)
    failed = tasks.fail_task(
        t,
        tenant_id=tid,
        agent_id=A1,
        category=FailureCategory.CONNECTION,
        failure_code="libpq:timeout",
    )
    assert failed.status is TaskStatus.FAILED and failed.retry_eligible
    assert (failed.failure_category, failed.failure_code) == (
        FailureCategory.CONNECTION,
        "libpq:timeout",
    )
    dup = tasks.fail_task(t, tenant_id=tid, agent_id=A1, category="sampling")
    assert dup.changed is False and dup.failure_category is FailureCategory.CONNECTION
    with pytest.raises(InvalidTaskTransitionError):
        tasks.start_task(t, tenant_id=tid, agent_id=A1)  # not without retry

    retried = tasks.retry_task(t, tenant_id=tid, actor=OPS)
    assert retried.status is TaskStatus.PENDING and retried.attempt_count == 1
    assert retried.assigned_agent_id is None and retried.next_retry_at is None
    assert retried.failure_category is FailureCategory.CONNECTION  # last failure kept

    tasks.claim_task(t, tenant_id=tid, agent_id=A2)
    second = tasks.start_task(t, tenant_id=tid, agent_id=A2)
    assert second.attempt_count == 2
    final = tasks.fail_task(
        t, tenant_id=tid, agent_id=A2, category="authentication", failure_code="1045"
    )
    assert not final.retry_eligible
    with pytest.raises(TaskRetryLimitReachedError):
        tasks.retry_task(t, tenant_id=tid, actor=OPS)
    history = [a for a in task_audits(factory, t) if a.action == "task.failed"]
    assert [h.event_metadata["failure_category"] for h in history] == [
        "connection",
        "authentication",
    ]
    assert [h.event_metadata["retry_eligible"] for h in history] == [True, False]


def test_retry_timestamp_delays_claiming(
    task: Any, tasks: ScanTaskService, factory: sessionmaker[Session]
) -> None:
    t, tid = task.task_id, task.tenant_id
    tasks.claim_task(t, tenant_id=tid, agent_id=A1)
    tasks.start_task(t, tenant_id=tid, agent_id=A1)
    tasks.fail_task(t, tenant_id=tid, agent_id=A1, category="timeout")
    later = datetime.now(UTC) + timedelta(hours=1)
    scheduled = tasks.retry_task(t, tenant_id=tid, actor=OPS, retry_at=later)
    assert scheduled.next_retry_at is not None
    assert abs(scheduled.next_retry_at - later) < timedelta(seconds=1)
    with pytest.raises(TaskNotReadyError):
        tasks.claim_task(t, tenant_id=tid, agent_id=A1)
    assert tasks.claim_next_task(tenant_id=tid, agent_id=A1) is None
    future = ScanTaskService(factory, clock=lambda: later + timedelta(seconds=1))
    claimed = future.claim_next_task(tenant_id=tid, agent_id=A1)
    assert claimed is not None and claimed.task_id == t and claimed.next_retry_at is None
    meta = next(
        a for a in task_audits(factory, t) if a.action == "task.retry_scheduled"
    ).event_metadata
    assert meta["next_retry_at"] is not None


@pytest.mark.parametrize(
    "retry_at",
    [datetime(2027, 1, 1), datetime.now(UTC) + timedelta(days=31)],  # naive; too far
)
def test_invalid_retry_timestamps(task: Any, tasks: ScanTaskService, retry_at: datetime) -> None:
    t, tid = task.task_id, task.tenant_id
    tasks.claim_task(t, tenant_id=tid, agent_id=A1)
    tasks.start_task(t, tenant_id=tid, agent_id=A1)
    tasks.fail_task(t, tenant_id=tid, agent_id=A1, category="timeout")
    with pytest.raises(InvalidTaskConfigurationError):
        tasks.retry_task(t, tenant_id=tid, actor=OPS, retry_at=retry_at)
    assert tasks.get_task(t, tenant_id=tid).status is TaskStatus.FAILED


def test_retry_rejected_when_scan_finished(
    task: Any, tasks: ScanTaskService, scans: ScanLifecycleService
) -> None:
    t, tid = task.task_id, task.tenant_id
    tasks.claim_task(t, tenant_id=tid, agent_id=A1)
    tasks.start_task(t, tenant_id=tid, agent_id=A1)
    tasks.fail_task(t, tenant_id=tid, agent_id=A1, category="sampling")
    scans.fail_scan(task.scan_id, tenant_id=tid, actor=OPS, category="sampling")
    with pytest.raises(TaskRetryNotAllowedError, match="failed scan"):
        tasks.retry_task(t, tenant_id=tid, actor=OPS)


def test_fail_rejects_free_text(task: Any, tasks: ScanTaskService) -> None:
    t, tid = task.task_id, task.tenant_id
    tasks.claim_task(t, tenant_id=tid, agent_id=A1)
    tasks.start_task(t, tenant_id=tid, agent_id=A1)
    with pytest.raises(InvalidTaskConfigurationError, match="category"):
        tasks.fail_task(t, tenant_id=tid, agent_id=A1, category=f"phone {SENTINEL_PII} invalid")
    with pytest.raises(InvalidTaskConfigurationError, match="failure_code"):
        tasks.fail_task(
            t,
            tenant_id=tid,
            agent_id=A1,
            category="sampling",
            failure_code=f"dsn={SENTINEL_SECRET} x",
        )
    assert tasks.get_task(t, tenant_id=tid).status is TaskStatus.RUNNING


# --------------------------------------------------------------------------- audit & safety


def test_audit_events_are_safe(
    task: Any, tasks: ScanTaskService, factory: sessionmaker[Session]
) -> None:
    t, tid = task.task_id, task.tenant_id
    tasks.claim_task(t, tenant_id=tid, agent_id=A1)
    tasks.start_task(t, tenant_id=tid, agent_id=A1)
    tasks.fail_task(t, tenant_id=tid, agent_id=A1, category="sampling", failure_code="57014")
    tasks.retry_task(t, tenant_id=tid, actor=OPS)
    events = task_audits(factory, t)
    assert [e.action for e in events] == [
        "task.created", "task.claimed", "task.started", "task.failed", "task.retry_scheduled",
    ]  # fmt: skip
    allowed = {
        "scan_id", "task_type", "status", "attempt_count", "max_attempts", "from_status",
        "agent_id", "attempt", "failure_category", "failure_code", "retry_eligible",
        "next_retry_at", "priority", "parameter_keys", "previous_agent_id",
        "lease_expires_at",  # Day 14: claim/start record the lease end (a timestamp)
    }  # fmt: skip
    for e in events:
        assert e.tenant_id == tid and e.resource_type == "scan_task"
        assert set(e.event_metadata) <= allowed
        assert "public.customers" not in str(e.event_metadata)  # parameter values not audited
    assert events[0].event_metadata["parameter_keys"] == ["asset_refs", "max_rows"]
    assert events[1].actor == f"agent:{A1}"


def test_audit_failure_rolls_back_task_change(
    task: Any,
    tasks: ScanTaskService,
    factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = task_service_mod.ScanTaskService._audit

    def broken(session: Session, t: ScanTask, action: str, actor: str, extra: Any) -> None:
        original(session, t, action, "x" * 300, extra)  # actor too long → DB error

    monkeypatch.setattr(task_service_mod.ScanTaskService, "_audit", staticmethod(broken))
    with pytest.raises(ScanPersistenceError) as exc_info:
        tasks.claim_task(task.task_id, tenant_id=task.tenant_id, agent_id=A1)
    assert "INSERT" not in str(exc_info.value) and "xxx" not in str(exc_info.value)
    assert exc_info.value.__cause__ is None
    stored = tasks.get_task(task.task_id, tenant_id=task.tenant_id)
    assert stored.status is TaskStatus.PENDING and stored.assigned_agent_id is None
    assert actions(factory, task.task_id) == ["task.created"]


def test_no_raw_values_in_database(
    task: Any, tasks: ScanTaskService, factory: sessionmaker[Session]
) -> None:
    t, tid = task.task_id, task.tenant_id
    for bad in ({"asset_refs": [f"customers/{SENTINEL_PII}.csv"]}, {"dsn": SENTINEL_SECRET}):
        with pytest.raises(InvalidTaskConfigurationError):
            tasks.create_task(
                tenant_id=tid,
                scan_id=task.scan_id,
                task_type="sample_data",
                actor=OPS,
                parameters=bad,
            )
    tasks.claim_task(t, tenant_id=tid, agent_id=A1)
    tasks.start_task(t, tenant_id=tid, agent_id=A1)
    with pytest.raises(InvalidTaskConfigurationError):
        tasks.fail_task(
            t,
            tenant_id=tid,
            agent_id=A1,
            category="sampling",
            failure_code=SENTINEL_PII + " leaked",
        )
    with factory() as s:
        dump = "\n".join(
            r[0]
            for table in ("scan_tasks", "audit_log")
            for r in s.execute(text(f"SELECT row_to_json(t)::text FROM {table} t"))  # noqa: S608
        )
    assert SENTINEL_PII not in dump and SENTINEL_SECRET not in dump


def test_database_constraints_reject_inconsistent_rows(
    task: Any, factory: sessionmaker[Session]
) -> None:
    """The CHECK constraints hold even for code that bypasses the service."""
    cases: list[dict[str, Any]] = [
        {"status": "claimed"},  # no agent / claimed_at
        {"status": "running", "assigned_agent_id": A1, "claimed_at": datetime.now(UTC)},
        {"status": "failed", "completed_at": datetime.now(UTC)},  # no failure_category
        {"attempt_count": 5},  # > max_attempts (2)
        {"priority": 500},
        {"assigned_agent_id": "agent with spaces"},
        {"failure_code": "free text; not allowed"},
    ]
    for values in cases:
        with factory() as s, pytest.raises(IntegrityError):
            row = s.get_one(ScanTask, task.task_id)
            for k, v in values.items():
                setattr(row, k, v)
            s.flush()


# --------------------------------------------------------------------------- concurrency


def run_concurrently(*calls: Callable[[], Any]) -> list[Any]:
    barrier = threading.Barrier(len(calls))
    results: list[Any] = [None] * len(calls)

    def worker(i: int, call: Callable[[], Any]) -> None:
        barrier.wait()
        try:
            results[i] = call()
        except Exception as exc:
            results[i] = exc

    threads = [threading.Thread(target=worker, args=(i, c)) for i, c in enumerate(calls)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=30)
    return results


@pytest.mark.parametrize("round_", range(10))
def test_two_agents_cannot_claim_the_same_task(
    tasks: ScanTaskService, factory: sessionmaker[Session], scans: ScanLifecycleService, round_: int
) -> None:
    scan_id, tenant_id = new_scan(factory, scans)
    t = tasks.create_task(tenant_id=tenant_id, scan_id=scan_id, task_type="sample_data", actor=OPS)
    results = run_concurrently(
        lambda: tasks.claim_task(t.task_id, tenant_id=tenant_id, agent_id=A1),
        lambda: tasks.claim_task(t.task_id, tenant_id=tenant_id, agent_id=A2),
    )
    winners = [r for r in results if not isinstance(r, Exception)]
    assert len(winners) == 1
    assert all(isinstance(r, TaskAlreadyClaimedError) for r in results if isinstance(r, Exception))
    assert (
        tasks.get_task(t.task_id, tenant_id=tenant_id).assigned_agent_id
        == winners[0].assigned_agent_id
    )
    assert actions(factory, t.task_id).count("task.claimed") == 1


def test_claim_next_under_contention_never_double_assigns(
    tasks: ScanTaskService, factory: sessionmaker[Session], scans: ScanLifecycleService
) -> None:
    scan_id, tenant_id = new_scan(factory, scans)
    created = [
        tasks.create_task(
            tenant_id=tenant_id, scan_id=scan_id, task_type="sample_data", actor=OPS
        ).task_id
        for _ in range(5)
    ]
    agents = [f"agent-{i}" for i in range(8)]
    results = run_concurrently(
        *(lambda a=a: tasks.claim_next_task(tenant_id=tenant_id, agent_id=a) for a in agents)
    )
    assert not any(isinstance(r, Exception) for r in results)
    claimed = [r for r in results if r is not None]
    assert len(claimed) == 5 and sorted(c.task_id for c in claimed) == sorted(created)
    assert len({c.assigned_agent_id for c in claimed}) == 5
    for task_id in created:
        assert actions(factory, task_id).count("task.claimed") == 1


def test_concurrent_complete_and_cancel(
    task: Any, tasks: ScanTaskService, factory: sessionmaker[Session]
) -> None:
    t, tid = task.task_id, task.tenant_id
    tasks.claim_task(t, tenant_id=tid, agent_id=A1)
    tasks.start_task(t, tenant_id=tid, agent_id=A1)
    results = run_concurrently(
        lambda: tasks.complete_task(t, tenant_id=tid, agent_id=A1),
        lambda: tasks.cancel_task(t, tenant_id=tid, actor=OPS),
    )
    assert sum(not isinstance(r, Exception) for r in results) == 1
    final = tasks.get_task(t, tenant_id=tid).status
    terminal = [a for a in actions(factory, t) if a in ("task.completed", "task.cancelled")]
    assert len(terminal) == 1 and terminal[0] == f"task.{final.value}"


# --------------------------------------------------------------------------- migration


@pytest.fixture
def migration_db(test_db_url: URL) -> Iterator[URL]:
    url = test_db_url.set(database="discovery_migration_test")
    admin = create_engine(test_db_url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'DROP DATABASE IF EXISTS "{url.database}" WITH (FORCE)'))
        c.execute(text(f'CREATE DATABASE "{url.database}"'))
    yield url
    with admin.connect() as c:
        c.execute(text(f'DROP DATABASE IF EXISTS "{url.database}" WITH (FORCE)'))
    admin.dispose()


def test_migration_upgrade_and_downgrade(migration_db: URL) -> None:
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.attributes["database_url"] = migration_db.render_as_string(hide_password=False)
    eng = create_engine(migration_db)
    try:
        command.upgrade(cfg, "head")
        insp = inspect(eng)
        assert "scan_tasks" in insp.get_table_names()
        checks = {c["name"] for c in insp.get_check_constraints("scan_tasks")}
        assert {"ck_scan_tasks_claimed_state", "ck_scan_tasks_running_state",
                "ck_scan_tasks_attempt_count_range"} <= checks  # fmt: skip
        indexes = {i["name"] for i in insp.get_indexes("scan_tasks")}
        assert indexes == {
            "ix_scan_tasks_tenant_id_scan_id", "ix_scan_tasks_status_priority",
            "ix_scan_tasks_assigned_agent_id", "ix_scan_tasks_next_retry_at",
            "ix_scan_tasks_open_lease_expires_at",  # Day 14 (partial: claimed/running)
        }  # fmt: skip
        with eng.connect() as c:
            diff = __import__(
                "alembic.autogenerate", fromlist=["compare_metadata"]
            ).compare_metadata(
                MigrationContext.configure(c, opts={"compare_type": True}), Base.metadata
            )
        assert diff == []  # models and migrations agree

        command.downgrade(cfg, "bc01430250b3")
        insp = inspect(eng)
        assert "scan_tasks" not in insp.get_table_names()
        assert {"scans", "audit_log", "findings"} <= set(insp.get_table_names())

        command.upgrade(cfg, "head")
        assert "scan_tasks" in inspect(eng).get_table_names()
    finally:
        eng.dispose()
