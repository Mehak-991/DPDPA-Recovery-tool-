"""Append-only audit trail.

IMPORTANT: this model is designed for append-only use, but an ORM model cannot make
audit records tamper-proof. The ORM guard below only stops *application code* from
updating or deleting rows through a Session. It does not stop raw SQL, other clients,
or a database superuser.

Production requirement: the application's database role must be granted only
INSERT and SELECT on ``audit_log``. UPDATE, DELETE and TRUNCATE must be revoked, e.g.

    REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM app_role;
    GRANT INSERT, SELECT ON audit_log TO app_role;

and the table must be owned by a separate, non-application role.
See docs/database.md.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, ForeignKey, Index, String, event, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Mapped, Mapper, mapped_column

from backend.store.base import Base, UUIDPrimaryKeyMixin


class AuditLogImmutableError(RuntimeError):
    """Raised when application code tries to modify or delete an audit record."""


class AuditLog(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "audit_log"
    __table_args__ = (
        Index("ix_audit_log_tenant_id_timestamp", "tenant_id", "timestamp"),
        Index("ix_audit_log_resource", "resource_type", "resource_id"),
    )

    # Nullable for platform-level events. RESTRICT: audit history must never be
    # removed implicitly by deleting a tenant.
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("tenants.id", ondelete="RESTRICT")
    )
    # Who performed the action: a user id, service account or "system".
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(100), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(255))
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    # "metadata" is reserved on declarative classes, so the attribute is renamed
    # while the column keeps the name "metadata". Must not contain raw personal data.
    event_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, default=dict, server_default="{}"
    )

    def __repr__(self) -> str:
        return f"<AuditLog id={self.id} action={self.action!r} actor={self.actor!r}>"


def _reject_mutation(_mapper: Mapper[Any], _connection: Connection, target: AuditLog) -> None:
    raise AuditLogImmutableError(
        f"audit_log is append-only; refusing to modify or delete record {target.id}"
    )


event.listen(AuditLog, "before_update", _reject_mutation)
event.listen(AuditLog, "before_delete", _reject_mutation)
