import uuid
from typing import TYPE_CHECKING

from sqlalchemy import ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.store.base import Base, CreatedAtMixin, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from backend.store.models.data_asset import DataAsset
    from backend.store.models.finding import Finding


class Field(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """A column, key or JSON path within a data asset. Stores structure, never values."""

    __tablename__ = "fields"

    asset_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("data_assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    data_type: Mapped[str | None] = mapped_column(String(100))
    # Path for nested/semi-structured data, e.g. "$.customer.contact.phone".
    json_path: Mapped[str | None] = mapped_column(Text)

    asset: Mapped["DataAsset"] = relationship(back_populates="fields")
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="field", cascade="all, delete-orphan", passive_deletes=True
    )

    def __repr__(self) -> str:
        return f"<Field id={self.id} name={self.name!r}>"
