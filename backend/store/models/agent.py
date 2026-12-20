import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from backend.store.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from backend.store.models.enums import (
    AgentHealth,
    AgentOperationalStatus,
    AgentRegistrationStatus,
    AgentRevocationReason,
    str_enum,
)

FINGERPRINT_PATTERN = "^[0-9a-f]{64}$"
SERIAL_PATTERN = "^[0-9a-f]{1,64}$"
NAME_MAX_LENGTH = 100
DESCRIPTION_MAX_LENGTH = 500


class Agent(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A Scanner Agent registered by a tenant, identified by its client certificate.

    Only **public** certificate facts are stored: the SHA-256 fingerprint of the DER
    certificate (the identity reference), its serial number and validity window. There
    are no private keys, certificate private material, passwords, tokens or secrets.

    * ``cert_fingerprint_sha256`` is unique across **all** tenants and is never freed:
      a revoked agent keeps its row, so a revoked certificate can never be registered
      again.
    * ``registration_status`` is the trust decision (pending → approved → revoked);
      ``operational_status`` says whether an approved agent may authenticate now.
    * ``registered_by`` / ``approved_by`` hold audit actors (``user:<sub>``), used for
      the four-eyes rule (the approver must differ from the registrant).

    CHECK constraints keep the statuses, timestamps and revocation fields consistent,
    even for code that bypasses the service.
    """

    __tablename__ = "agents"
    __table_args__ = (
        UniqueConstraint("cert_fingerprint_sha256"),
        UniqueConstraint("tenant_id", "name"),
        Index("ix_agents_tenant_id_registration_status", "tenant_id", "registration_status"),
        CheckConstraint(
            f"cert_fingerprint_sha256 ~ '{FINGERPRINT_PATTERN}'", name="fingerprint_format"
        ),
        CheckConstraint(f"cert_serial ~ '{SERIAL_PATTERN}'", name="serial_format"),
        CheckConstraint("cert_not_after > cert_not_before", name="cert_validity_window"),
        CheckConstraint(f"char_length(name) BETWEEN 1 AND {NAME_MAX_LENGTH}", name="name_length"),
        CheckConstraint(
            "operational_status <> 'active' OR "
            "(registration_status = 'approved' AND activated_at IS NOT NULL)",
            name="active_requires_approval",
        ),
        CheckConstraint(
            "registration_status <> 'approved' OR "
            "(approved_at IS NOT NULL AND approved_by IS NOT NULL)",
            name="approved_has_approval",
        ),
        CheckConstraint(
            "registration_status <> 'revoked' OR (revoked_at IS NOT NULL "
            "AND revocation_reason IS NOT NULL AND operational_status = 'inactive')",
            name="revoked_state",
        ),
        CheckConstraint(
            "registration_status = 'revoked' OR (revoked_at IS NULL AND revocation_reason IS NULL)",
            name="not_revoked_has_no_revocation",
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(NAME_MAX_LENGTH), nullable=False)
    description: Mapped[str | None] = mapped_column(String(DESCRIPTION_MAX_LENGTH))
    registration_status: Mapped[AgentRegistrationStatus] = mapped_column(
        str_enum(AgentRegistrationStatus, "agent_registration_status"),
        nullable=False,
        default=AgentRegistrationStatus.PENDING,
        server_default=AgentRegistrationStatus.PENDING.value,
    )
    operational_status: Mapped[AgentOperationalStatus] = mapped_column(
        str_enum(AgentOperationalStatus, "agent_operational_status"),
        nullable=False,
        default=AgentOperationalStatus.INACTIVE,
        server_default=AgentOperationalStatus.INACTIVE.value,
    )
    cert_fingerprint_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    cert_serial: Mapped[str] = mapped_column(String(64), nullable=False)
    cert_not_before: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    cert_not_after: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    registered_by: Mapped[str] = mapped_column(String(255), nullable=False)
    registered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    approved_by: Mapped[str | None] = mapped_column(String(255))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deactivated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revocation_reason: Mapped[AgentRevocationReason | None] = mapped_column(
        str_enum(AgentRevocationReason, "agent_revocation_reason")
    )
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Day 14: last *evaluated* health, written only when it changes (so each change can
    # be audited). Live health is always computed from last_seen_at; see
    # backend.agent_gateway.health.
    health_status: Mapped[AgentHealth] = mapped_column(
        str_enum(AgentHealth, "agent_health"),
        nullable=False,
        default=AgentHealth.UNREACHABLE,
        server_default=AgentHealth.UNREACHABLE.value,
    )
    health_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    def __repr__(self) -> str:
        return (
            f"<Agent id={self.id} registration={self.registration_status} "
            f"operational={self.operational_status}>"
        )
