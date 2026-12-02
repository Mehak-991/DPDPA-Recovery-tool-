import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.store.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from backend.store.models.enums import SourceEnvironment, str_enum

if TYPE_CHECKING:
    from backend.store.models.data_asset import DataAsset
    from backend.store.models.scan import Scan
    from backend.store.models.tenant import Tenant


class DataSource(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A system that holds data to scan (database, file share, bucket, SaaS app).

    Credentials are never stored here: ``vault_ref`` is only a *reference* to a secret
    held in a secrets manager inside the client environment.
    """

    __tablename__ = "data_sources"
    __table_args__ = (UniqueConstraint("tenant_id", "name"),)

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    # Connector type, e.g. "postgresql", "mysql", "s3". Free-form: connectors are pluggable.
    type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    environment: Mapped[SourceEnvironment] = mapped_column(
        str_enum(SourceEnvironment, "source_environment"),
        nullable=False,
        default=SourceEnvironment.PRODUCTION,
        server_default=SourceEnvironment.PRODUCTION.value,
    )
    region: Mapped[str | None] = mapped_column(String(64))
    owner_email: Mapped[str | None] = mapped_column(String(320))
    vault_ref: Mapped[str | None] = mapped_column(String(512))
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    tenant: Mapped["Tenant"] = relationship(back_populates="data_sources")
    assets: Mapped[list["DataAsset"]] = relationship(
        back_populates="source", cascade="all, delete-orphan", passive_deletes=True
    )
    scans: Mapped[list["Scan"]] = relationship(
        back_populates="source", cascade="all, delete-orphan", passive_deletes=True
    )

    def __repr__(self) -> str:
        return f"<DataSource id={self.id} name={self.name!r} type={self.type!r}>"
