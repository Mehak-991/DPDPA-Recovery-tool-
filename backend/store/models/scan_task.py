import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    SmallInteger,
    String,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from backend.store.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from backend.store.models.enums import FailureCategory, TaskStatus, TaskType, str_enum

MIN_PRIORITY = 0
MAX_PRIORITY = 100
MAX_ATTEMPTS_LIMIT = 10


class ScanTask(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """One unit of work of a scan (discover, extract, sample, classify, store).

    Holds coordination metadata only. There are no credentials, connection strings,
    sampled values, raw S3 keys, driver messages or free-form payloads:

    * ``parameters`` is a validated allow-list of non-sensitive references and limits
      (see ``backend.orchestrator.task_parameters``); the database only guarantees it is
      a JSON object.
    * ``failure_category`` is an enumerated :class:`FailureCategory`; ``failure_code`` is
      a short normalised code (CHECK-constrained format). They describe the latest
      failure; the full failure history is in the append-only audit log.

    CHECK constraints keep each status consistent with its timestamps and assignment,
    so an invalid combination cannot be stored even by code that bypasses the service.
    There is deliberately no ORM relationship to ``Scan``, so the approved scan model is
    left unchanged.
    """

    __tablename__ = "scan_tasks"
    __table_args__ = (
        Index("ix_scan_tasks_tenant_id_scan_id", "tenant_id", "scan_id"),
        Index("ix_scan_tasks_status_priority", "status", "priority"),
        Index("ix_scan_tasks_assigned_agent_id", "assigned_agent_id"),
        Index("ix_scan_tasks_next_retry_at", "next_retry_at"),
        # Day 14: the recovery sweep looks for expired leases of claimed/running tasks.
        Index(
            "ix_scan_tasks_open_lease_expires_at",
            "lease_expires_at",
            postgresql_where=text("status IN ('claimed', 'running')"),
        ),
        CheckConstraint(
            f"priority >= {MIN_PRIORITY} AND priority <= {MAX_PRIORITY}", name="priority_range"
        ),
        CheckConstraint(
            f"max_attempts >= 1 AND max_attempts <= {MAX_ATTEMPTS_LIMIT}",
            name="max_attempts_range",
        ),
        CheckConstraint(
            "attempt_count >= 0 AND attempt_count <= max_attempts", name="attempt_count_range"
        ),
        CheckConstraint(
            "assigned_agent_id IS NULL "
            "OR assigned_agent_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'",
            name="assigned_agent_id_format",
        ),
        CheckConstraint(
            "failure_code IS NULL OR failure_code ~ '^[A-Za-z0-9_.:-]{1,64}$'",
            name="failure_code_format",
        ),
        CheckConstraint("jsonb_typeof(parameters) = 'object'", name="parameters_is_object"),
        # Status / timestamp / assignment consistency.
        CheckConstraint(
            "status <> 'pending' OR (claimed_at IS NULL AND started_at IS NULL "
            "AND completed_at IS NULL)",
            name="pending_state",
        ),
        CheckConstraint(
            "status <> 'claimed' OR (assigned_agent_id IS NOT NULL AND claimed_at IS NOT NULL "
            "AND started_at IS NULL AND completed_at IS NULL)",
            name="claimed_state",
        ),
        CheckConstraint(
            "status <> 'running' OR (assigned_agent_id IS NOT NULL AND claimed_at IS NOT NULL "
            "AND started_at IS NOT NULL AND completed_at IS NULL AND attempt_count >= 1)",
            name="running_state",
        ),
        CheckConstraint(
            "status NOT IN ('completed', 'failed', 'cancelled') OR completed_at IS NOT NULL",
            name="terminal_has_completed_at",
        ),
        CheckConstraint(
            "status <> 'failed' OR failure_category IS NOT NULL", name="failed_has_category"
        ),
        # Day 14: a lease exists exactly while an agent owns the task.
        CheckConstraint(
            "(status IN ('claimed', 'running')) = (lease_expires_at IS NOT NULL)",
            name="lease_matches_ownership",
        ),
        CheckConstraint(
            "lease_expires_at IS NULL OR lease_expires_at > claimed_at",
            name="lease_after_claim",
        ),
        CheckConstraint(
            "started_at IS NULL OR claimed_at IS NULL OR started_at >= claimed_at",
            name="started_after_claimed",
        ),
        CheckConstraint(
            "completed_at IS NULL OR started_at IS NULL OR completed_at >= started_at",
            name="completed_after_started",
        ),
        # Day 20: a recorded result belongs to a completed task and is never partial.
        CheckConstraint(
            "(result_asset_count IS NULL) = (result_truncated IS NULL)", name="result_complete"
        ),
        CheckConstraint(
            "result_asset_count IS NULL OR (status = 'completed' AND result_asset_count >= 0)",
            name="result_of_completed_task",
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    task_type: Mapped[TaskType] = mapped_column(str_enum(TaskType, "task_type"), nullable=False)
    status: Mapped[TaskStatus] = mapped_column(
        str_enum(TaskStatus, "task_status"),
        nullable=False,
        default=TaskStatus.PENDING,
        server_default=TaskStatus.PENDING.value,
    )
    priority: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, default=50, server_default="50"
    )
    assigned_agent_id: Mapped[str | None] = mapped_column(String(128))
    attempt_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    max_attempts: Mapped[int] = mapped_column(
        Integer, nullable=False, default=3, server_default="3"
    )
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    """End of the owning agent's lease (Day 14). Set while claimed or running only."""
    failure_category: Mapped[FailureCategory | None] = mapped_column(
        str_enum(FailureCategory, "task_failure_category")
    )
    failure_code: Mapped[str | None] = mapped_column(String(64))
    parameters: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    result_asset_count: Mapped[int | None] = mapped_column(Integer)
    """Assets recorded by a completed ``discover_assets`` task (Day 20); NULL: no result."""
    result_truncated: Mapped[bool | None] = mapped_column()
    """Whether the agent stopped at its asset limit, so the inventory is incomplete."""

    def __repr__(self) -> str:
        return (
            f"<ScanTask id={self.id} type={self.task_type} status={self.status} "
            f"attempt={self.attempt_count}/{self.max_attempts}>"
        )
