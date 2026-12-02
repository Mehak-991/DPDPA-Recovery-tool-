from typing import TYPE_CHECKING

from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.store.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from backend.store.models.data_source import DataSource


class Tenant(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """An organisation (Data Fiduciary) using the platform."""

    __tablename__ = "tenants"

    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)

    data_sources: Mapped[list["DataSource"]] = relationship(
        back_populates="tenant", cascade="all, delete-orphan", passive_deletes=True
    )

    def __repr__(self) -> str:
        return f"<Tenant id={self.id} name={self.name!r}>"
