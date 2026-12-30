"""Data access for the asset inventory: staging, acceptance and tenant-scoped reads.

All functions take the caller's :class:`Session` (the service owns the transaction).

The Core stores asset *metadata* only: path, kind, size and times. :data:`ASSET_PATH_RE`
is the only accepted path shape. It is what the Scanner Agent produces: two parts, each a
plain identifier or an opaque reference (``~`` and 16 hex digits) that the agent made for a
name that could itself contain personal data.
"""

import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final

from sqlalchemy import and_, delete, func, literal, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from backend.store.models import (
    AssetType,
    DataAsset,
    DataSource,
    DiscoveryStaging,
    Scan,
    ScanTask,
    TaskStatus,
    TaskType,
)

_PART: Final = r"(?:[A-Za-z0-9_$](?:[A-Za-z0-9_$ -]{0,62}[A-Za-z0-9_$-])?|~[0-9a-f]{16})"
ASSET_PATH_PATTERN: Final = rf"^{_PART}\.{_PART}$"
ASSET_PATH_RE: Final = re.compile(ASSET_PATH_PATTERN[1:-1], re.ASCII)
"""Use with ``fullmatch``."""


@dataclass(frozen=True, slots=True)
class AssetRecord:
    """One discovered asset. ``path`` is kept out of ``repr`` until it was validated."""

    path: str
    asset_type: AssetType
    size_bytes: int | None = None
    source_modified_at: datetime | None = None

    def __repr__(self) -> str:
        return f"AssetRecord({self.asset_type.value})"


@dataclass(frozen=True, slots=True)
class InventoryChange:
    """Counts only (safe to audit and log)."""

    assets: int
    new: int
    missing: int


# --------------------------------------------------------------------------- staging


def stage_assets(
    session: Session, task_id: uuid.UUID, attempt: int, assets: Sequence[AssetRecord]
) -> None:
    """Add a batch to the attempt's staged result. Repeating a batch changes nothing."""
    # Ordered, so concurrent copies of one batch lock their rows in the same order.
    rows = [
        {
            "task_id": task_id,
            "attempt": attempt,
            "path": a.path,
            "asset_type": a.asset_type,
            "size_bytes": a.size_bytes,
            "source_modified_at": a.source_modified_at,
        }
        for a in sorted(assets, key=lambda a: a.path)
    ]
    stmt = pg_insert(DiscoveryStaging).values(rows)
    session.execute(
        stmt.on_conflict_do_update(
            index_elements=["task_id", "attempt", "path"],
            set_={
                "asset_type": stmt.excluded.asset_type,
                "size_bytes": stmt.excluded.size_bytes,
                "source_modified_at": stmt.excluded.source_modified_at,
            },
        )
    )


def staged_count(session: Session, task_id: uuid.UUID, attempt: int) -> int:
    return int(
        session.scalar(
            select(func.count())
            .select_from(DiscoveryStaging)
            .where(DiscoveryStaging.task_id == task_id, DiscoveryStaging.attempt == attempt)
        )
        or 0
    )


def discard_staged(
    session: Session, task_id: uuid.UUID, *, keep_attempt: int | None = None
) -> None:
    """Delete the task's staged rows (all, or all but those of ``keep_attempt``)."""
    stmt = delete(DiscoveryStaging).where(DiscoveryStaging.task_id == task_id)
    if keep_attempt is not None:
        stmt = stmt.where(DiscoveryStaging.attempt != keep_attempt)
    session.execute(stmt.execution_options(synchronize_session=False))


def discard_abandoned(session: Session, tenant_id: uuid.UUID) -> int:
    """Delete the tenant's staged rows that can never be accepted: their task is no longer
    running, or runs a later attempt. Returns the number of rows."""
    result: Any = session.execute(
        delete(DiscoveryStaging)
        .where(
            DiscoveryStaging.task_id == ScanTask.id,
            ScanTask.tenant_id == tenant_id,
            or_(
                ScanTask.status != TaskStatus.RUNNING,
                ScanTask.attempt_count != DiscoveryStaging.attempt,
            ),
        )
        .execution_options(synchronize_session=False)
    )
    return int(result.rowcount or 0)


# --------------------------------------------------------------------------- acceptance


def lock_source(session: Session, source_id: uuid.UUID, tenant_id: uuid.UUID) -> DataSource | None:
    """Serialise inventory changes of one source (``FOR NO KEY UPDATE``: new scans, which
    only reference the row, are not blocked)."""
    return session.scalars(
        select(DataSource)
        .where(DataSource.id == source_id, DataSource.tenant_id == tenant_id)
        .with_for_update(key_share=True)
    ).one_or_none()


def accept_staged(
    session: Session,
    *,
    task_id: uuid.UUID,
    attempt: int,
    source_id: uuid.UUID,
    tenant_id: uuid.UUID,
    scan_id: uuid.UUID,
    seen_at: datetime,
    now: datetime,
    mark_missing: bool,
) -> InventoryChange:
    """Move the staged result into ``data_assets``. The source must be locked by the caller.

    ``seen_at`` is when the attempt started. An asset last seen later (by an overlapping
    scan) is newer information, so it is neither overwritten nor marked missing.
    """
    staged = and_(DiscoveryStaging.task_id == task_id, DiscoveryStaging.attempt == attempt)
    total = staged_count(session, task_id, attempt)
    known = int(
        session.scalar(
            select(func.count())
            .select_from(DiscoveryStaging)
            .join(
                DataAsset,
                and_(DataAsset.source_id == source_id, DataAsset.path == DiscoveryStaging.path),
            )
            .where(staged)
        )
        or 0
    )
    columns = [
        "id",
        "tenant_id",
        "source_id",
        "path",
        "asset_type",
        "size_bytes",
        "source_modified_at",
        "last_seen_at",
        "last_scan_id",
    ]
    # gen_random_uuid(): a Python-side default would give every row the same id.
    rows = select(
        func.gen_random_uuid(),
        literal(tenant_id, DataAsset.tenant_id.type),
        literal(source_id, DataAsset.source_id.type),
        DiscoveryStaging.path,
        DiscoveryStaging.asset_type,
        DiscoveryStaging.size_bytes,
        DiscoveryStaging.source_modified_at,
        literal(seen_at, DataAsset.last_seen_at.type),
        literal(scan_id, DataAsset.last_scan_id.type),
    ).where(staged)
    stmt = pg_insert(DataAsset).from_select(columns, rows, include_defaults=False)
    session.execute(
        stmt.on_conflict_do_update(
            index_elements=["source_id", "path"],
            set_={
                "asset_type": stmt.excluded.asset_type,
                "size_bytes": stmt.excluded.size_bytes,
                "source_modified_at": stmt.excluded.source_modified_at,
                "last_seen_at": stmt.excluded.last_seen_at,
                "last_scan_id": stmt.excluded.last_scan_id,
                "missing_since": None,
                "updated_at": func.now(),
            },
            where=or_(
                DataAsset.last_seen_at.is_(None),
                DataAsset.last_seen_at <= stmt.excluded.last_seen_at,
            ),
        )
    )
    missing = 0
    if mark_missing:
        result: Any = session.execute(
            update(DataAsset)
            .where(
                DataAsset.source_id == source_id,
                DataAsset.missing_since.is_(None),
                DataAsset.last_seen_at < seen_at,
            )
            .values(missing_since=now, updated_at=func.now())
            .execution_options(synchronize_session=False)
        )
        missing = int(result.rowcount or 0)
    discard_staged(session, task_id)
    return InventoryChange(assets=total, new=total - known, missing=missing)


# --------------------------------------------------------------------------- reads


@dataclass(frozen=True, slots=True)
class LatestInventory:
    """The latest accepted discovery of a source."""

    scan_id: uuid.UUID
    completed_at: datetime
    asset_count: int
    truncated: bool


def get_source(session: Session, source_id: uuid.UUID, tenant_id: uuid.UUID) -> DataSource | None:
    return session.scalars(
        select(DataSource).where(DataSource.id == source_id, DataSource.tenant_id == tenant_id)
    ).one_or_none()


def latest_inventory(
    session: Session, source_id: uuid.UUID, tenant_id: uuid.UUID
) -> LatestInventory | None:
    row = session.execute(
        select(
            ScanTask.scan_id,
            ScanTask.completed_at,
            ScanTask.result_asset_count,
            ScanTask.result_truncated,
        )
        .join(Scan, Scan.id == ScanTask.scan_id)
        .where(
            Scan.source_id == source_id,
            Scan.tenant_id == tenant_id,
            ScanTask.tenant_id == tenant_id,
            ScanTask.task_type == TaskType.DISCOVER_ASSETS,
            ScanTask.result_asset_count.is_not(None),
        )
        .order_by(ScanTask.completed_at.desc(), ScanTask.id.desc())
        .limit(1)
    ).first()
    if row is None:
        return None
    scan_id, completed_at, count, truncated = row
    # CHECKs on scan_tasks: a result exists only on a completed task, with both fields.
    assert completed_at is not None and count is not None and truncated is not None  # noqa: S101
    return LatestInventory(scan_id, completed_at, count, truncated)


def page_assets(
    session: Session,
    source_id: uuid.UUID,
    tenant_id: uuid.UUID,
    *,
    include_missing: bool,
    after: str | None,
    limit: int,
) -> tuple[Sequence[DataAsset], int]:
    """Up to ``limit`` assets with a path after ``after``, in path order, and the total
    number of matching assets (independent of ``after``)."""
    conditions = [DataAsset.source_id == source_id, DataAsset.tenant_id == tenant_id]
    if not include_missing:
        conditions.append(DataAsset.missing_since.is_(None))
    total = session.scalar(select(func.count()).select_from(DataAsset).where(*conditions)) or 0
    if after is not None:
        conditions.append(DataAsset.path > after)
    rows = session.scalars(
        select(DataAsset).where(*conditions).order_by(DataAsset.path).limit(limit)
    ).all()
    return rows, int(total)
