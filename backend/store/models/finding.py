import uuid
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, Float, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.store.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from backend.store.models.enums import FindingStatus, str_enum

if TYPE_CHECKING:
    from backend.store.models.field import Field
    from backend.store.models.scan import Scan


class Finding(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A personal-data category detected in a field.

    One row per (field, category): re-scans update the existing finding.

    ``masked_sample`` must only ever contain a MASKED example produced by the Scanner
    Agent (e.g. "XXXX-XXXX-1234"). Raw personal data must never be written here; the
    database cannot verify masking, so this is enforced by the agent's masking code.
    """

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("field_id", "category"),
        CheckConstraint("confidence >= 0 AND confidence <= 1", name="confidence_range"),
        CheckConstraint("match_count >= 0", name="match_count_non_negative"),
        CheckConstraint("sample_size >= 0", name="sample_size_non_negative"),
        CheckConstraint("match_count <= sample_size", name="match_count_within_sample"),
        Index("ix_findings_tenant_id_category", "tenant_id", "category"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    field_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("fields.id", ondelete="CASCADE"), nullable=False
    )
    # Personal-data category, e.g. "aadhaar", "pan", "email", "phone".
    category: Mapped[str] = mapped_column(String(100), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    match_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    sample_size: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    masked_sample: Mapped[str | None] = mapped_column(String(255))
    # Most recent scan that produced/confirmed this finding.
    scan_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"), index=True
    )
    detector_version: Mapped[str] = mapped_column(String(50), nullable=False)
    status: Mapped[FindingStatus] = mapped_column(
        str_enum(FindingStatus, "finding_status"),
        nullable=False,
        default=FindingStatus.OPEN,
        server_default=FindingStatus.OPEN.value,
        index=True,
    )

    field: Mapped["Field"] = relationship(back_populates="findings")
    scan: Mapped["Scan | None"] = relationship(back_populates="findings")

    def __repr__(self) -> str:
        return f"<Finding id={self.id} category={self.category!r} status={self.status}>"
