import uuid
from typing import TYPE_CHECKING

from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.store.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from backend.store.models.enums import AssetType, str_enum

if TYPE_CHECKING:
    from backend.store.models.data_source import DataSource
    from backend.store.models.field import Field


class DataAsset(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A container of data inside a source: a table, view, collection, file or object.

    ``encrypted_at_rest`` / ``public_access`` are nullable: NULL means "not yet known",
    which is safer than defaulting to a value that could hide a risk.
    """

    __tablename__ = "data_assets"
    __table_args__ = (
        UniqueConstraint("source_id", "path"),
        CheckConstraint("row_count IS NULL OR row_count >= 0", name="row_count_non_negative"),
        CheckConstraint("size_bytes IS NULL OR size_bytes >= 0", name="size_bytes_non_negative"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("data_sources.id", ondelete="CASCADE"), nullable=False
    )
    # Location inside the source, e.g. "public.customers" or "s3://bucket/key.csv".
    path: Mapped[str] = mapped_column(Text, nullable=False)
    asset_type: Mapped[AssetType] = mapped_column(
        str_enum(AssetType, "asset_type"), nullable=False, index=True
    )
    row_count: Mapped[int | None] = mapped_column(BigInteger)
    size_bytes: Mapped[int | None] = mapped_column(BigInteger)
    encrypted_at_rest: Mapped[bool | None] = mapped_column()
    public_access: Mapped[bool | None] = mapped_column()

    source: Mapped["DataSource"] = relationship(back_populates="assets")
    fields: Mapped[list["Field"]] = relationship(
        back_populates="asset", cascade="all, delete-orphan", passive_deletes=True
    )

    def __repr__(self) -> str:
        return f"<DataAsset id={self.id} path={self.path!r}>"
