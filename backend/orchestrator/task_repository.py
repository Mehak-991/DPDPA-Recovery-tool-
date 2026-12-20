"""Data access for scan tasks: tenant-scoped queries with explicit row locking.

All functions take the caller's :class:`Session` (the service owns the transaction).

Locking strategy (PostgreSQL):

* a task being changed is read with ``SELECT ... FOR UPDATE``, which serialises
  competing claims and transitions on the same task;
* its scan is read with ``FOR SHARE``, so a concurrent scan transition (which takes
  ``FOR UPDATE`` on the scan) cannot interleave, while task operations of the same scan
  still run in parallel;
* "claim the next task" uses ``FOR UPDATE SKIP LOCKED`` on ``scan_tasks`` only, so many
  agents can claim concurrently without blocking each other or ever receiving the
  same task.

Lock order is always task, then scan. Scan lifecycle operations lock only the scan, so
the two cannot deadlock.
"""

import uuid
from collections.abc import Iterable, Sequence
from datetime import datetime
from typing import Any

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from backend.store.models import DataSource, Scan, ScanStatus, ScanTask, TaskStatus, TaskType

OPEN_SCAN_STATES = (ScanStatus.PENDING, ScanStatus.RUNNING)
OPEN_TASK_STATES = (TaskStatus.PENDING, TaskStatus.CLAIMED, TaskStatus.RUNNING)


def get_task(
    session: Session, task_id: uuid.UUID, tenant_id: uuid.UUID, *, lock: bool = False
) -> ScanTask | None:
    stmt = select(ScanTask).where(ScanTask.id == task_id, ScanTask.tenant_id == tenant_id)
    if lock:
        stmt = stmt.with_for_update()
    return session.scalars(stmt).one_or_none()


def get_scan(
    session: Session, scan_id: uuid.UUID, tenant_id: uuid.UUID, *, share_lock: bool = False
) -> Scan | None:
    stmt = select(Scan).where(Scan.id == scan_id, Scan.tenant_id == tenant_id)
    if share_lock:
        stmt = stmt.with_for_update(read=True)
    return session.scalars(stmt).one_or_none()


def list_for_scan(
    session: Session,
    scan_id: uuid.UUID,
    tenant_id: uuid.UUID,
    statuses: Iterable[TaskStatus] | None = None,
) -> Sequence[ScanTask]:
    stmt = select(ScanTask).where(ScanTask.scan_id == scan_id, ScanTask.tenant_id == tenant_id)
    if statuses is not None:
        stmt = stmt.where(ScanTask.status.in_(list(statuses)))
    stmt = stmt.order_by(ScanTask.priority.desc(), ScanTask.created_at, ScanTask.id)
    return session.scalars(stmt).all()


def page_for_scan(
    session: Session,
    scan_id: uuid.UUID,
    tenant_id: uuid.UUID,
    *,
    statuses: Iterable[TaskStatus] | None,
    task_types: Iterable[TaskType] | None,
    limit: int,
    offset: int,
) -> tuple[Sequence[ScanTask], int]:
    """One page of a scan's tasks (same stable order as :func:`list_for_scan`) and the
    total number of matching tasks."""
    conditions = [ScanTask.scan_id == scan_id, ScanTask.tenant_id == tenant_id]
    if statuses is not None:
        conditions.append(ScanTask.status.in_(list(statuses)))
    if task_types is not None:
        conditions.append(ScanTask.task_type.in_(list(task_types)))
    total = session.scalar(select(func.count()).select_from(ScanTask).where(*conditions)) or 0
    rows = session.scalars(
        select(ScanTask)
        .where(*conditions)
        .order_by(ScanTask.priority.desc(), ScanTask.created_at, ScanTask.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return rows, int(total)


def lock_open_tasks(
    session: Session, scan_id: uuid.UUID, tenant_id: uuid.UUID
) -> Sequence[ScanTask]:
    """Pending/claimed/running tasks of a scan, locked for update (stable order)."""
    stmt = (
        select(ScanTask)
        .where(
            ScanTask.scan_id == scan_id,
            ScanTask.tenant_id == tenant_id,
            ScanTask.status.in_([TaskStatus.PENDING, TaskStatus.CLAIMED, TaskStatus.RUNNING]),
        )
        .order_by(ScanTask.id)
        .with_for_update()
    )
    return session.scalars(stmt).all()


def next_claimable(
    session: Session,
    *,
    tenant_id: uuid.UUID,
    agent_id: str,
    now: datetime,
    task_types: Iterable[TaskType] | None = None,
    scan_id: uuid.UUID | None = None,
) -> ScanTask | None:
    """Highest-priority claimable task for ``agent_id``, locked with SKIP LOCKED.

    Claimable: ``pending``, unassigned or reserved for this agent, retry time reached,
    and its scan is still open (pending or running).
    """
    stmt = (
        select(ScanTask)
        .join(Scan, Scan.id == ScanTask.scan_id)
        .where(
            ScanTask.tenant_id == tenant_id,
            ScanTask.status == TaskStatus.PENDING,
            or_(ScanTask.assigned_agent_id.is_(None), ScanTask.assigned_agent_id == agent_id),
            or_(ScanTask.next_retry_at.is_(None), ScanTask.next_retry_at <= now),
            Scan.status.in_(OPEN_SCAN_STATES),
        )
        .order_by(ScanTask.priority.desc(), ScanTask.created_at, ScanTask.id)
        .limit(1)
        .with_for_update(skip_locked=True, of=ScanTask)
    )
    if task_types is not None:
        stmt = stmt.where(ScanTask.task_type.in_(list(task_types)))
    if scan_id is not None:
        stmt = stmt.where(ScanTask.scan_id == scan_id)
    return session.scalars(stmt).one_or_none()


def _available_to_agents(now: datetime) -> Any:
    """Unassigned pending tasks of an open scan whose retry time has been reached:
    the pool any agent of the tenant may claim (same rule as :func:`next_claimable`)."""
    return and_(
        ScanTask.status == TaskStatus.PENDING,
        ScanTask.assigned_agent_id.is_(None),
        or_(ScanTask.next_retry_at.is_(None), ScanTask.next_retry_at <= now),
        Scan.status.in_(OPEN_SCAN_STATES),
    )


def page_for_agent(
    session: Session,
    tenant_id: uuid.UUID,
    agent_id: str,
    *,
    now: datetime,
    statuses: Iterable[TaskStatus],
    task_types: Iterable[TaskType] | None,
    include_available: bool,
    limit: int,
    offset: int,
) -> tuple[Sequence[tuple[ScanTask, uuid.UUID, str]], int]:
    """Tasks visible to one agent, with their scan's source id and type.

    Visible: tasks assigned to (reserved for, claimed or run by) ``agent_id`` in
    ``statuses``, plus, when ``include_available`` and ``pending`` is requested, the
    tenant's claimable pool. Order: priority desc, created_at, id.
    """
    wanted = list(statuses)
    visible = and_(ScanTask.assigned_agent_id == agent_id, ScanTask.status.in_(wanted))
    if include_available and TaskStatus.PENDING in wanted:
        visible = or_(visible, _available_to_agents(now))
    conditions = [ScanTask.tenant_id == tenant_id, visible]
    if task_types is not None:
        conditions.append(ScanTask.task_type.in_(list(task_types)))
    base = (
        select(ScanTask, Scan.source_id, DataSource.type)
        .join(Scan, Scan.id == ScanTask.scan_id)
        .join(DataSource, DataSource.id == Scan.source_id)
        .where(*conditions)
    )
    total = session.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = session.execute(
        base.order_by(ScanTask.priority.desc(), ScanTask.created_at, ScanTask.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return [(task, source_id, source_type) for task, source_id, source_type in rows], int(total)


def is_available_to_agents(session: Session, task: ScanTask, now: datetime) -> bool:
    """Whether ``task`` is in the tenant's claimable pool (see :func:`page_for_agent`)."""
    found = session.scalar(
        select(func.count())
        .select_from(ScanTask)
        .join(Scan, Scan.id == ScanTask.scan_id)
        .where(ScanTask.id == task.id, _available_to_agents(now))
    )
    return bool(found)


def source_of_scan(
    session: Session, scan_id: uuid.UUID, tenant_id: uuid.UUID
) -> tuple[uuid.UUID, str] | None:
    """The data source id and type of a scan (never names, references or credentials)."""
    row = session.execute(
        select(Scan.source_id, DataSource.type)
        .join(DataSource, DataSource.id == Scan.source_id)
        .where(Scan.id == scan_id, Scan.tenant_id == tenant_id)
    ).first()
    return (row[0], row[1]) if row is not None else None
