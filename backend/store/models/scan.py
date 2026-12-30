import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.store.base import Base, CreatedAtMixin, UUIDPrimaryKeyMixin
from backend.store.models.enums import ScanStatus, str_enum

if TYPE_CHECKING:
    from backend.store.models.data_source import DataSource
    from backend.store.models.finding import Finding


class Scan(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """One execution of the Scanner Agent against a data source."""

    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint(
            "completed_at IS NULL OR started_at IS NULL OR completed_at >= started_at",
            name="completed_after_started",
        ),
        Index("ix_scans_source_id_created_at", "source_id", "created_at"),
        # One pending or running scan per source (Day 25).
        Index(
            "uq_scans_source_id_open",
            "source_id",
            unique=True,
            postgresql_where=text("status IN ('pending', 'running')"),
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("data_sources.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[ScanStatus] = mapped_column(
        str_enum(ScanStatus, "scan_status"),
        nullable=False,
        default=ScanStatus.PENDING,
        server_default=ScanStatus.PENDING.value,
        index=True,
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    source: Mapped["DataSource"] = relationship(back_populates="scans")
    findings: Mapped[list["Finding"]] = relationship(back_populates="scan")

    def __repr__(self) -> str:
        return f"<Scan id={self.id} status={self.status}>"
