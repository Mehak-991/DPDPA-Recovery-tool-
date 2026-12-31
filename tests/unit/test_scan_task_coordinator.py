"""Scan-to-task coordination unit tests (no database).

The coordinator and the real service internals run against a small in-memory fake
session with genuine transaction semantics: changes become visible in the store only
on commit and are discarded on rollback. Only the few query helpers that would issue
SQL are replaced. Real PostgreSQL behaviour (locks, constraints, concurrency) is
covered by ``tests/integration/test_scan_task_coordination.py``.
"""

import re
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy.exc import OperationalError

from backend.orchestrator import (
    INITIAL_TASK_PLAN,
    CancellationNotPermittedError,
    InitialTaskSpec,
    InvalidStateTransitionError,
    InvalidTaskConfigurationError,
    InvalidTaskTransitionError,
    ScanAlreadyCompletedError,
    ScanAlreadyRunningError,
    ScanNotFoundError,
    ScanPersistenceError,
    ScanTaskCoordinator,
    TenantSourceMismatchError,
)
from backend.orchestrator import task_repository as repo
from backend.orchestrator.coordinator import missing_initial_tasks, require_preparable
from backend.orchestrator.service import ScanLifecycleService, ScanStatusView
from backend.orchestrator.task_parameters import ALLOWED_KEYS
from backend.store.models import AuditLog, DataSource, Scan, ScanTask, Tenant
from backend.store.models.enums import FailureCategory, ScanStatus, TaskStatus, TaskType

REPO_ROOT = Path(__file__).resolve().parents[2]
OPS = "user:ops-admin"
A1 = "agent-alpha"
T0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)

SCAN_COLS = ("id", "tenant_id", "source_id", "status", "created_at", "started_at", "completed_at")
TASK_COLS = (
    "id", "tenant_id", "scan_id", "task_type", "status", "priority", "assigned_agent_id",
    "attempt_count", "max_attempts", "created_at", "updated_at", "claimed_at", "started_at",
    "completed_at", "next_retry_at", "failure_category", "failure_code", "parameters",
)  # fmt: skip
AUDIT_COLS = ("tenant_id", "actor", "action", "resource_type", "resource_id", "event_metadata")


# --------------------------------------------------------------------------- fake database


class FakeStore:
    """Committed state only (plain dicts, so a rollback cannot leak into it)."""

    def __init__(self) -> None:
        self.tenants: set[uuid.UUID] = set()
        self.sources: dict[uuid.UUID, SimpleNamespace] = {}
        self.scans: dict[uuid.UUID, dict[str, Any]] = {}
        self.tasks: dict[uuid.UUID, dict[str, Any]] = {}
        self.audit: list[dict[str, Any]] = []
        self.commits = 0
        self.rollbacks = 0
        self.fail_flush_on: type | None = None  # inject a database error on flush

    def actions(self, resource_type: str | None = None) -> list[str]:
        return [
            a["action"]
            for a in self.audit
            if resource_type is None or a["resource_type"] == resource_type
        ]


class FakeSession:
    def __init__(self, store: FakeStore) -> None:
        self.store = store
        self.scans: dict[uuid.UUID, Scan] = {}
        self.tasks: dict[uuid.UUID, ScanTask] = {}
        self.audit: list[AuditLog] = []

    @contextmanager
    def begin(self) -> Iterator[None]:
        try:
            yield
        except BaseException:
            self.store.rollbacks += 1
            raise
        for scan in self.scans.values():
            self.store.scans[scan.id] = {c: getattr(scan, c) for c in SCAN_COLS}
        for task in self.tasks.values():
            self.store.tasks[task.id] = {c: getattr(task, c) for c in TASK_COLS}
        self.store.audit.extend({c: getattr(a, c) for c in AUDIT_COLS} for a in self.audit)
        self.store.commits += 1

    def begin_nested(self) -> Any:
        """Nothing interferes here, so the savepoint is only ever released (retaking the
        locks is tested against PostgreSQL)."""
        return SimpleNamespace(commit=lambda: None)

    def get_bind(self) -> Any:
        return SimpleNamespace(dialect=SimpleNamespace(name="fake"))

    def close(self) -> None:
        pass

    def get(self, model: type, ident: uuid.UUID) -> Any:
        if model is Tenant:
            return SimpleNamespace(id=ident) if ident in self.store.tenants else None
        if model is DataSource:
            return self.store.sources.get(ident)
        raise AssertionError(model)

    def add(self, obj: Any) -> None:
        if isinstance(obj, Scan):
            self.scans[obj.id] = obj
        elif isinstance(obj, ScanTask):
            self.tasks[obj.id] = obj
        elif isinstance(obj, AuditLog):
            self.audit.append(obj)
        else:
            raise AssertionError(obj)

    def flush(self) -> None:
        if self.store.fail_flush_on is not None and any(
            isinstance(o, self.store.fail_flush_on)
            for o in (*self.scans.values(), *self.tasks.values(), *self.audit)
        ):
            raise OperationalError("INSERT ...", {}, Exception("driver detail"))

    def refresh(self, obj: Any) -> None:
        if getattr(obj, "created_at", None) is None:
            obj.created_at = T0
        if isinstance(obj, ScanTask):
            obj.updated_at = T0

    # -- identity-mapped loads of committed rows
    def scan(self, scan_id: uuid.UUID, tenant_id: uuid.UUID) -> Scan | None:
        if scan_id not in self.scans and scan_id in self.store.scans:
            self.scans[scan_id] = Scan(**self.store.scans[scan_id])
        scan = self.scans.get(scan_id)
        return scan if scan is not None and scan.tenant_id == tenant_id else None

    def task(self, task_id: uuid.UUID, tenant_id: uuid.UUID) -> ScanTask | None:
        if task_id not in self.tasks and task_id in self.store.tasks:
            self.tasks[task_id] = ScanTask(**self.store.tasks[task_id])
        task = self.tasks.get(task_id)
        return task if task is not None and task.tenant_id == tenant_id else None

    def scan_tasks(self, scan_id: uuid.UUID, tenant_id: uuid.UUID) -> list[ScanTask]:
        for tid in self.store.tasks:
            self.task(tid, tenant_id)
        return [t for t in self.tasks.values() if t.scan_id == scan_id and t.tenant_id == tenant_id]


@pytest.fixture
def store(monkeypatch: pytest.MonkeyPatch) -> FakeStore:
    """Replace the SQL-issuing helpers with fake-session lookups."""

    def load(session: FakeSession, scan_id: uuid.UUID, tenant_id: uuid.UUID, *, lock: bool) -> Scan:
        scan = session.scan(scan_id, tenant_id)
        if scan is None:
            raise ScanNotFoundError(f"Scan {scan_id} not found")
        return scan

    def view(
        self: ScanLifecycleService,
        session: FakeSession,
        scan: Scan,
        *,
        changed: bool = True,
        failure_category: FailureCategory | None = None,
    ) -> ScanStatusView:
        return ScanStatusView(
            scan_id=scan.id,
            tenant_id=scan.tenant_id,
            source_id=scan.source_id,
            source_type=session.store.sources[scan.source_id].type,
            status=scan.status,
            created_at=scan.created_at,
            started_at=scan.started_at,
            completed_at=scan.completed_at,
            failure_category=failure_category,
            changed=changed,
        )

    def list_for_scan(
        session: FakeSession, scan_id: uuid.UUID, tenant_id: uuid.UUID, statuses: Any = None
    ) -> list[ScanTask]:
        tasks = session.scan_tasks(scan_id, tenant_id)
        if statuses is not None:
            tasks = [t for t in tasks if t.status in set(statuses)]
        return sorted(tasks, key=lambda t: (-t.priority, t.created_at, t.id))

    def lock_open_tasks(
        session: FakeSession, scan_id: uuid.UUID, tenant_id: uuid.UUID
    ) -> list[ScanTask]:
        open_states = {TaskStatus.PENDING, TaskStatus.CLAIMED, TaskStatus.RUNNING}
        tasks = [t for t in session.scan_tasks(scan_id, tenant_id) if t.status in open_states]
        return sorted(tasks, key=lambda t: t.id)

    monkeypatch.setattr(ScanLifecycleService, "_load", staticmethod(load))
    monkeypatch.setattr(ScanLifecycleService, "_view", view)
    monkeypatch.setattr(repo, "list_for_scan", list_for_scan)
    monkeypatch.setattr(repo, "lock_open_tasks", lock_open_tasks)
    monkeypatch.setattr(
        repo, "get_scan", lambda s, scan_id, tenant_id, share_lock=False: s.scan(scan_id, tenant_id)
    )
    monkeypatch.setattr(
        repo, "get_task", lambda s, task_id, tenant_id, lock=False: s.task(task_id, tenant_id)
    )
    return FakeStore()


@pytest.fixture
def coord(store: FakeStore) -> ScanTaskCoordinator:
    return ScanTaskCoordinator(lambda: FakeSession(store), clock=lambda: T0)  # type: ignore[arg-type, return-value]


def add_source(store: FakeStore, *, source_type: str = "postgresql") -> tuple[uuid.UUID, uuid.UUID]:
    tenant_id, source_id = uuid.uuid4(), uuid.uuid4()
    store.tenants.add(tenant_id)
    store.sources[source_id] = SimpleNamespace(id=source_id, tenant_id=tenant_id, type=source_type)
    return tenant_id, source_id


def add_scan(
    store: FakeStore, status: ScanStatus = ScanStatus.PENDING, *, tenant_id: uuid.UUID | None = None
) -> tuple[uuid.UUID, uuid.UUID]:
    """Insert a committed scan directly (as if created earlier)."""
    tid, source_id = add_source(store)
    tid = tenant_id or tid
    if tenant_id is not None:
        store.tenants.add(tenant_id)
    scan_id = uuid.uuid4()
    store.scans[scan_id] = {
        "id": scan_id,
        "tenant_id": tid,
        "source_id": source_id,
        "status": status,
        "created_at": T0 - timedelta(hours=1),
        "started_at": T0 - timedelta(minutes=30) if status is not ScanStatus.PENDING else None,
        "completed_at": None,
    }
    return scan_id, tid


def add_task(
    store: FakeStore,
    scan_id: uuid.UUID,
    status: TaskStatus,
    *,
    task_type: TaskType = TaskType.SAMPLE_DATA,
) -> uuid.UUID:
    scan = store.scans[scan_id]
    task_id = uuid.uuid4()
    held = status in (TaskStatus.CLAIMED, TaskStatus.RUNNING, TaskStatus.COMPLETED)
    started = status in (TaskStatus.RUNNING, TaskStatus.COMPLETED, TaskStatus.FAILED)
    closed = status in (TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.CANCELLED)
    store.tasks[task_id] = {
        "id": task_id,
        "tenant_id": scan["tenant_id"],
        "scan_id": scan_id,
        "task_type": task_type,
        "status": status,
        "priority": 50,
        "assigned_agent_id": A1 if held else None,
        "attempt_count": 1 if started else 0,
        "max_attempts": 3,
        "created_at": T0 - timedelta(minutes=20),
        "updated_at": T0 - timedelta(minutes=20),
        "claimed_at": T0 - timedelta(minutes=15) if held or started else None,
        "started_at": T0 - timedelta(minutes=10) if started else None,
        "completed_at": T0 - timedelta(minutes=5) if closed else None,
        "next_retry_at": None,
        "failure_category": FailureCategory.SAMPLING if status is TaskStatus.FAILED else None,
        "failure_code": None,
        "parameters": {},
    }
    return task_id


def task_status(store: FakeStore, task_id: uuid.UUID) -> TaskStatus:
    status: TaskStatus = store.tasks[task_id]["status"]
    return status


# --------------------------------------------------------------------------- initial task plan


def test_initial_plan_uses_existing_task_types_and_allowed_parameters() -> None:
    assert [s.task_type for s in INITIAL_TASK_PLAN] == [TaskType.DISCOVER_ASSETS]
    for spec in INITIAL_TASK_PLAN:
        assert spec.task_type in set(TaskType)
        assert set(spec.parameters or {}) <= ALLOWED_KEYS[spec.task_type]


def test_missing_initial_tasks_deduplicates() -> None:
    plan = (InitialTaskSpec(TaskType.DISCOVER_ASSETS), InitialTaskSpec(TaskType.DISCOVER_ASSETS))
    assert [s.task_type for s in missing_initial_tasks(plan, set())] == [TaskType.DISCOVER_ASSETS]
    assert missing_initial_tasks(plan, {TaskType.DISCOVER_ASSETS}) == []


@pytest.mark.parametrize("status", [ScanStatus.PENDING, ScanStatus.RUNNING])
def test_open_scans_are_preparable(status: ScanStatus) -> None:
    require_preparable(status)


@pytest.mark.parametrize("status", [ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED])
def test_finished_scans_are_not_preparable(status: ScanStatus) -> None:
    with pytest.raises(InvalidStateTransitionError, match=status.value):
        require_preparable(status)


def test_plan_with_disallowed_parameters_is_rejected_up_front() -> None:
    bad = (InitialTaskSpec(TaskType.DISCOVER_ASSETS, parameters={"connection_string": "x"}),)
    with pytest.raises(InvalidTaskConfigurationError):
        ScanTaskCoordinator(lambda: None, initial_tasks=bad)  # type: ignore[arg-type, return-value]


@pytest.mark.parametrize(
    "spec",
    [
        InitialTaskSpec(TaskType.DISCOVER_ASSETS, priority=101),
        InitialTaskSpec(TaskType.DISCOVER_ASSETS, priority=-1),
        InitialTaskSpec(TaskType.DISCOVER_ASSETS, max_attempts=0),
        InitialTaskSpec(TaskType.DISCOVER_ASSETS, max_attempts=11),
    ],
)
def test_plan_with_out_of_range_bounds_is_rejected_up_front(spec: InitialTaskSpec) -> None:
    with pytest.raises(InvalidTaskConfigurationError, match="out of range"):
        ScanTaskCoordinator(lambda: None, initial_tasks=(spec,))  # type: ignore[arg-type, return-value]


# --------------------------------------------------------------------------- creation


def test_create_scan_creates_initial_tasks(coord: ScanTaskCoordinator, store: FakeStore) -> None:
    tenant_id, source_id = add_source(store)
    result = coord.create_scan(tenant_id=tenant_id, source_id=source_id, actor=OPS)

    assert result.scan.status is ScanStatus.PENDING and result.changed
    assert [t.task_type for t in result.tasks] == [TaskType.DISCOVER_ASSETS]
    task = result.tasks[0]
    assert (task.tenant_id, task.scan_id) == (tenant_id, result.scan.scan_id)
    assert task.status is TaskStatus.PENDING and task.parameters == {}
    assert result.created_task_ids == (task.task_id,)
    assert store.commits == 1 and len(store.scans) == 1 and len(store.tasks) == 1
    assert store.actions() == ["scan.created", "task.created"]
    created = store.audit[1]
    assert created["event_metadata"]["cause"] == "scan_prepared"
    assert created["tenant_id"] == tenant_id


def test_prepare_is_idempotent(coord: ScanTaskCoordinator, store: FakeStore) -> None:
    scan_id, tenant_id = add_scan(store)
    first = coord.prepare_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    second = coord.prepare_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    third = coord.prepare_scan(scan_id, tenant_id=tenant_id, actor=OPS)

    assert first.changed and len(first.created_task_ids) == 1
    assert not second.changed and not third.changed and second.created_task_ids == ()
    assert len(store.tasks) == 1 and store.actions("scan_task") == ["task.created"]


def test_prepare_does_not_recreate_a_closed_initial_task(
    coord: ScanTaskCoordinator, store: FakeStore
) -> None:
    scan_id, tenant_id = add_scan(store, ScanStatus.RUNNING)
    add_task(store, scan_id, TaskStatus.FAILED, task_type=TaskType.DISCOVER_ASSETS)
    result = coord.prepare_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    assert not result.changed and len(store.tasks) == 1


def test_start_scan_runs_and_ensures_tasks(coord: ScanTaskCoordinator, store: FakeStore) -> None:
    scan_id, tenant_id = add_scan(store)
    result = coord.start_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    assert result.scan.status is ScanStatus.RUNNING
    assert [t.task_type for t in result.tasks] == [TaskType.DISCOVER_ASSETS]
    assert store.actions() == ["task.created", "scan.started"]

    # Already prepared: start creates nothing new.
    scan2, tenant2 = add_scan(store)
    coord.prepare_scan(scan2, tenant_id=tenant2, actor=OPS)
    started = coord.start_scan(scan2, tenant_id=tenant2, actor=OPS)
    assert started.created_task_ids == () and len(started.tasks) == 1


def test_duplicate_start_writes_nothing(coord: ScanTaskCoordinator, store: FakeStore) -> None:
    scan_id, tenant_id = add_scan(store, ScanStatus.RUNNING)  # running, but no tasks yet
    with pytest.raises(ScanAlreadyRunningError):
        coord.start_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    assert store.tasks == {} and store.audit == []


@pytest.mark.parametrize(
    ("status", "error"),
    [
        (ScanStatus.CANCELLED, InvalidStateTransitionError),
        (ScanStatus.COMPLETED, InvalidStateTransitionError),
        (ScanStatus.FAILED, InvalidStateTransitionError),
    ],
)
def test_ineligible_scans_get_no_tasks(
    coord: ScanTaskCoordinator, store: FakeStore, status: ScanStatus, error: type[Exception]
) -> None:
    scan_id, tenant_id = add_scan(store, status)
    with pytest.raises(error):
        coord.prepare_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    with pytest.raises(error):
        coord.start_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    assert store.tasks == {} and store.audit == [] and store.commits == 0


def test_create_scan_rejects_unknown_or_foreign_source(
    coord: ScanTaskCoordinator, store: FakeStore
) -> None:
    tenant_a, _ = add_source(store)
    _, source_b = add_source(store)
    with pytest.raises(TenantSourceMismatchError):
        coord.create_scan(tenant_id=tenant_a, source_id=source_b, actor=OPS)
    assert store.scans == {} and store.tasks == {} and store.audit == []


def test_prepare_rejects_scan_whose_source_moved_to_another_tenant(
    coord: ScanTaskCoordinator, store: FakeStore
) -> None:
    scan_id, tenant_id = add_scan(store)
    source_id = store.scans[scan_id]["source_id"]
    store.sources[source_id].tenant_id = uuid.uuid4()  # inconsistent data
    with pytest.raises(TenantSourceMismatchError):
        coord.prepare_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    assert store.tasks == {}


# --------------------------------------------------------------------------- tenant isolation


def test_other_tenant_cannot_prepare_start_or_cancel(
    coord: ScanTaskCoordinator, store: FakeStore
) -> None:
    scan_id, _ = add_scan(store, ScanStatus.RUNNING)
    task_id = add_task(store, scan_id, TaskStatus.PENDING)
    other, _ = add_source(store)
    for op in (coord.prepare_scan, coord.start_scan, coord.cancel_scan):
        with pytest.raises(ScanNotFoundError):
            op(scan_id, tenant_id=other, actor=OPS)
    assert store.scans[scan_id]["status"] is ScanStatus.RUNNING
    assert task_status(store, task_id) is TaskStatus.PENDING
    assert len(store.tasks) == 1 and store.audit == []


def test_inputs_are_validated(coord: ScanTaskCoordinator) -> None:
    from backend.orchestrator import InvalidScanConfigurationError

    with pytest.raises(InvalidScanConfigurationError):
        coord.prepare_scan("not-a-uuid", tenant_id=uuid.uuid4(), actor=OPS)  # type: ignore[arg-type]
    with pytest.raises(InvalidScanConfigurationError):
        coord.cancel_scan(uuid.uuid4(), tenant_id=uuid.uuid4(), actor="bad actor with spaces")


# --------------------------------------------------------------------------- cancellation


def test_cancel_closes_open_tasks_and_keeps_finished_ones(
    coord: ScanTaskCoordinator, store: FakeStore
) -> None:
    scan_id, tenant_id = add_scan(store, ScanStatus.RUNNING)
    ids = {s: add_task(store, scan_id, s) for s in TaskStatus}
    before = {s: dict(store.tasks[i]) for s, i in ids.items()}

    result = coord.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)

    assert result.scan.status is ScanStatus.CANCELLED and result.open_tasks == ()
    assert set(result.cancelled_task_ids) == {
        ids[TaskStatus.PENDING],
        ids[TaskStatus.CLAIMED],
        ids[TaskStatus.RUNNING],
    }
    for s in (TaskStatus.PENDING, TaskStatus.CLAIMED, TaskStatus.RUNNING):
        assert task_status(store, ids[s]) is TaskStatus.CANCELLED
    for s in (TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.CANCELLED):
        assert store.tasks[ids[s]] == before[s]  # untouched
    assert store.actions("scan") == ["scan.cancelled"]
    task_events = [a for a in store.audit if a["resource_type"] == "scan_task"]
    assert len(task_events) == 3
    assert all(a["action"] == "task.cancelled" for a in task_events)
    assert all(a["event_metadata"]["cause"] == "scan_cancelled" for a in task_events)
    assert store.commits == 1


def test_repeated_cancel_is_safe(coord: ScanTaskCoordinator, store: FakeStore) -> None:
    scan_id, tenant_id = add_scan(store, ScanStatus.PENDING)
    add_task(store, scan_id, TaskStatus.PENDING)
    first = coord.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    audit_after_first = list(store.audit)
    second = coord.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)

    assert first.changed and not second.changed
    assert second.scan.status is ScanStatus.CANCELLED and second.cancelled_task_ids == ()
    assert store.audit == audit_after_first  # nothing audited twice


def test_repeated_cancel_closes_tasks_left_by_a_scan_only_cancel(
    coord: ScanTaskCoordinator, store: FakeStore
) -> None:
    scan_id, tenant_id = add_scan(store, ScanStatus.RUNNING)
    task_id = add_task(store, scan_id, TaskStatus.CLAIMED)
    coord.scans.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)  # legacy, scan only
    assert task_status(store, task_id) is TaskStatus.CLAIMED

    result = coord.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    assert not result.scan.changed and result.cancelled_task_ids == (task_id,)
    assert task_status(store, task_id) is TaskStatus.CANCELLED


@pytest.mark.parametrize(
    ("status", "error"),
    [
        (ScanStatus.COMPLETED, ScanAlreadyCompletedError),
        (ScanStatus.FAILED, CancellationNotPermittedError),
    ],
)
def test_cancel_of_finished_scan_touches_no_task(
    coord: ScanTaskCoordinator, store: FakeStore, status: ScanStatus, error: type[Exception]
) -> None:
    scan_id, tenant_id = add_scan(store, status)
    task_id = add_task(store, scan_id, TaskStatus.PENDING)
    with pytest.raises(error):
        coord.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    assert task_status(store, task_id) is TaskStatus.PENDING and store.audit == []


# --------------------------------------------------------------------------- atomicity


def test_task_creation_failure_rolls_back_scan_creation(
    coord: ScanTaskCoordinator, store: FakeStore
) -> None:
    tenant_id, source_id = add_source(store)
    store.fail_flush_on = ScanTask
    with pytest.raises(ScanPersistenceError) as exc_info:
        coord.create_scan(tenant_id=tenant_id, source_id=source_id, actor=OPS)
    assert "driver detail" not in str(exc_info.value)
    assert store.scans == {} and store.tasks == {} and store.audit == []
    assert (store.commits, store.rollbacks) == (0, 1)


def test_task_creation_failure_rolls_back_scan_start(
    coord: ScanTaskCoordinator, store: FakeStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_id, tenant_id = add_scan(store)

    def boom(*args: Any, **kwargs: Any) -> Any:
        raise ScanPersistenceError("Task operation could not be persisted")

    monkeypatch.setattr(coord.tasks, "_insert_task", boom)
    with pytest.raises(ScanPersistenceError):
        coord.start_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    assert store.scans[scan_id]["status"] is ScanStatus.PENDING
    assert store.scans[scan_id]["started_at"] is None
    assert store.tasks == {} and store.audit == []


def test_task_cancellation_failure_rolls_back_scan_cancel(
    coord: ScanTaskCoordinator, store: FakeStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_id, tenant_id = add_scan(store, ScanStatus.RUNNING)
    task_id = add_task(store, scan_id, TaskStatus.RUNNING)
    original = coord.tasks._apply
    calls = []

    def apply_then_fail(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        original(*args, **kwargs)  # the task change happens in-session ...
        raise OperationalError("UPDATE ...", {}, Exception("driver detail"))  # ... then fails

    monkeypatch.setattr(coord.tasks, "_apply", apply_then_fail)
    with pytest.raises(ScanPersistenceError):
        coord.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    assert calls == [1]
    assert store.scans[scan_id]["status"] is ScanStatus.RUNNING
    assert store.scans[scan_id]["completed_at"] is None
    assert task_status(store, task_id) is TaskStatus.RUNNING
    assert store.audit == [] and store.commits == 0


# --------------------------------------------------------------------------- task guards


def test_task_cannot_start_unless_scan_running(
    coord: ScanTaskCoordinator, store: FakeStore
) -> None:
    scan_id, tenant_id = add_scan(store, ScanStatus.PENDING)
    task_id = add_task(store, scan_id, TaskStatus.CLAIMED)
    with pytest.raises(InvalidTaskTransitionError, match="scan is pending"):
        coord.tasks.start_task(task_id, tenant_id=tenant_id, agent_id=A1)
    assert task_status(store, task_id) is TaskStatus.CLAIMED
    assert store.tasks[task_id]["attempt_count"] == 0


def test_task_cannot_be_claimed_or_started_after_scan_cancelled(
    coord: ScanTaskCoordinator, store: FakeStore
) -> None:
    scan_id, tenant_id = add_scan(store, ScanStatus.RUNNING)
    pending = add_task(store, scan_id, TaskStatus.PENDING)
    claimed = add_task(store, scan_id, TaskStatus.CLAIMED)
    coord.scans.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)  # scan only
    with pytest.raises(InvalidTaskTransitionError, match="cancelled scan"):
        coord.tasks.claim_task(pending, tenant_id=tenant_id, agent_id=A1)
    with pytest.raises(InvalidTaskTransitionError, match="scan is cancelled"):
        coord.tasks.start_task(claimed, tenant_id=tenant_id, agent_id=A1)


def test_task_cannot_complete_after_scan_cancelled(
    coord: ScanTaskCoordinator, store: FakeStore
) -> None:
    scan_id, tenant_id = add_scan(store, ScanStatus.RUNNING)
    task_id = add_task(store, scan_id, TaskStatus.RUNNING)
    coord.scans.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)  # scan only
    with pytest.raises(InvalidTaskTransitionError, match="scan is cancelled"):
        coord.tasks.complete_task(task_id, tenant_id=tenant_id, agent_id=A1)
    assert task_status(store, task_id) is TaskStatus.RUNNING

    # After a coordinated cancel the task is terminal and stays so.
    coord.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    with pytest.raises(InvalidTaskTransitionError):
        coord.tasks.complete_task(task_id, tenant_id=tenant_id, agent_id=A1)
    assert task_status(store, task_id) is TaskStatus.CANCELLED


def test_complete_still_works_and_is_idempotent_on_running_scan(
    coord: ScanTaskCoordinator, store: FakeStore
) -> None:
    scan_id, tenant_id = add_scan(store, ScanStatus.RUNNING)
    task_id = add_task(store, scan_id, TaskStatus.RUNNING)
    done = coord.tasks.complete_task(task_id, tenant_id=tenant_id, agent_id=A1)
    assert done.status is TaskStatus.COMPLETED and done.changed
    coord.scans.complete_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    again = coord.tasks.complete_task(task_id, tenant_id=tenant_id, agent_id=A1)
    assert again.status is TaskStatus.COMPLETED and not again.changed


def test_retry_and_attempt_rules_unchanged(coord: ScanTaskCoordinator, store: FakeStore) -> None:
    scan_id, tenant_id = add_scan(store, ScanStatus.RUNNING)
    task_id = add_task(store, scan_id, TaskStatus.FAILED)
    retried = coord.tasks.retry_task(task_id, tenant_id=tenant_id, actor=OPS)
    assert retried.status is TaskStatus.PENDING and retried.attempt_count == 1
    coord.cancel_scan(scan_id, tenant_id=tenant_id, actor=OPS)
    assert task_status(store, task_id) is TaskStatus.CANCELLED


# --------------------------------------------------------------------------- boundaries


def test_coordinator_has_no_execution_or_queue_dependencies() -> None:
    src = (REPO_ROOT / "backend" / "orchestrator" / "coordinator.py").read_text(encoding="utf-8")
    imports = "\n".join(line for line in src.splitlines() if re.match(r"\s*(from|import) ", line))
    for forbidden in ("agent", "celery", "redis", "boto", "psycopg", "pymysql", "requests"):
        assert not re.search(rf"\b{forbidden}\b", imports), forbidden
