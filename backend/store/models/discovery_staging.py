import uuid
from datetime import datetime

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from backend.store.base import Base
from backend.store.models.enums import AssetType, str_enum

MAX_ASSET_PATH_LENGTH = 160


class DiscoveryStaging(Base):
    """Assets uploaded by a running ``discover_assets`` task, before they are accepted.

    Batches wait here until the agent confirms the complete list. Then the whole result
    moves to ``data_assets`` in one transaction, so a failed, abandoned or cancelled scan
    never changes the inventory. Rows are short-lived and hold metadata only.

    The primary key is the natural one (no UUID ``id`` as in the other tables): sending the
    same batch twice hits the same rows, and ``attempt`` keeps a late request of an earlier
    attempt out of the current one.
    """

    __tablename__ = "discovery_staging"
    __table_args__ = (
        CheckConstraint("attempt >= 1", name="attempt_positive"),
        CheckConstraint("size_bytes IS NULL OR size_bytes >= 0", name="size_bytes_non_negative"),
    )

    task_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scan_tasks.id", ondelete="CASCADE"), primary_key=True
    )
    attempt: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    path: Mapped[str] = mapped_column(String(MAX_ASSET_PATH_LENGTH), primary_key=True)
    asset_type: Mapped[AssetType] = mapped_column(
        str_enum(AssetType, "staged_asset_type"), nullable=False
    )
    size_bytes: Mapped[int | None] = mapped_column(BigInteger)
    source_modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    def __repr__(self) -> str:
        return f"<DiscoveryStaging task_id={self.task_id} attempt={self.attempt}>"
