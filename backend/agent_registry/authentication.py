"""Scanner Agent authentication: client certificate → registered, active agent.

Completely separate from human authentication (``backend/api/auth.py``, OIDC/JWT):
agents never use bearer tokens, and humans never authenticate with certificates.

Trust model (mutual TLS)
------------------------
1. A **TLS terminator** (reverse proxy or the Core's own TLS listener) performs mutual
   TLS. It requires a client certificate and verifies its chain against the
   deployment's internal agent CA, its validity period and its revocation status.
   **This infrastructure does not exist in the repository yet** (see
   ``docs/agent-registry.md``).
2. The terminator hands the Core the **DER bytes of the verified client certificate**
   over a trusted channel. A header set by the proxy is acceptable only if the Core is
   reachable solely through that proxy, and the proxy strips any client-supplied copy.
3. :meth:`AgentAuthenticator.authenticate` binds that certificate to a registry entry:
   * it recomputes the SHA-256 fingerprint and finds the agent;
   * it checks the certificate is valid now;
   * it requires the agent to be ``approved`` and ``active``;
   * it returns the agent id **and tenant** from the database.

   Unknown, pending, inactive, revoked or mismatched identities are rejected.

The agent id and tenant therefore come only from the verified certificate and the
registry, **never** from a request body, query or header chosen by the agent. Later
agent-facing APIs use :class:`AgentPrincipal` and must call
:meth:`AgentPrincipal.require_tenant` before touching tenant resources.

This module does not verify chains, does not accept bare fingerprints from requests,
and never sees private keys.
"""

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final

from cryptography import x509
from sqlalchemy import or_, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.agent_registry.certificates import identity_of
from backend.agent_registry.errors import (
    AgentAuthenticationError,
    AgentAuthFailure,
    AgentPersistenceError,
)
from backend.store import tenancy
from backend.store.models import Agent, AgentOperationalStatus, AgentRegistrationStatus

DEFAULT_LAST_SEEN_INTERVAL: Final = timedelta(seconds=60)


def agent_status_failure(agent: Agent) -> AgentAuthFailure | None:
    """Why ``agent`` may not act now, or ``None`` when it is approved and active."""
    if agent.registration_status is AgentRegistrationStatus.REVOKED:
        return AgentAuthFailure.REVOKED
    if agent.registration_status is not AgentRegistrationStatus.APPROVED:
        return AgentAuthFailure.NOT_APPROVED
    if agent.operational_status is not AgentOperationalStatus.ACTIVE:
        return AgentAuthFailure.INACTIVE
    return None


@dataclass(frozen=True, slots=True)
class AgentPrincipal:
    """An authenticated Scanner Agent. Tenant and id come from the registry."""

    agent_id: uuid.UUID
    tenant_id: uuid.UUID
    cert_fingerprint_sha256: str

    @property
    def actor(self) -> str:
        """Audit actor; distinct from human actors (``user:<sub>``)."""
        return f"agent:{self.agent_id}"

    def require_tenant(self, tenant_id: uuid.UUID) -> None:
        """Reject access to any tenant other than the agent's own."""
        if tenant_id != self.tenant_id:
            raise AgentAuthenticationError(AgentAuthFailure.WRONG_TENANT)


class AgentAuthenticator:
    """Verifies that a TLS-verified client certificate belongs to a usable agent."""

    def __init__(
        self,
        session_factory: Callable[[], Session],
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        last_seen_interval: timedelta = DEFAULT_LAST_SEEN_INTERVAL,
    ) -> None:
        self._session_factory = session_factory
        self._clock = clock
        self._last_seen_interval = last_seen_interval

    def _now(self) -> datetime:
        now = self._clock()
        return now if now.tzinfo else now.replace(tzinfo=UTC)

    def authenticate(self, verified_client_certificate_der: bytes) -> AgentPrincipal:
        """Map the DER client certificate that mutual TLS verified to its agent.

        Records ``last_seen_at`` at most once per ``last_seen_interval``.

        Raises:
            AgentAuthenticationError: with a :class:`AgentAuthFailure` reason.
            AgentPersistenceError: the database failed (nothing committed).
        """
        if not isinstance(verified_client_certificate_der, bytes | bytearray):
            raise AgentAuthenticationError(AgentAuthFailure.INVALID_CERTIFICATE)
        try:
            certificate = x509.load_der_x509_certificate(bytes(verified_client_certificate_der))
        except ValueError:
            raise AgentAuthenticationError(AgentAuthFailure.INVALID_CERTIFICATE) from None
        identity = identity_of(certificate)
        now = self._now()
        if not identity.is_valid_at(now):
            raise AgentAuthenticationError(AgentAuthFailure.CERTIFICATE_NOT_VALID_NOW)

        session = self._session_factory()
        try:
            with session.begin():
                # The tenant is not known yet: a database function names it, and nothing
                # else. All checks below then run inside that tenant.
                tenant_id = tenancy.tenant_of_certificate(session, identity.fingerprint_sha256)
                if tenant_id is None:
                    raise AgentAuthenticationError(AgentAuthFailure.UNKNOWN_AGENT)
                tenancy.begin(session, tenant_id)
                agent = session.scalars(
                    select(Agent).where(
                        Agent.cert_fingerprint_sha256 == identity.fingerprint_sha256
                    )
                ).one_or_none()
                if agent is None:
                    raise AgentAuthenticationError(AgentAuthFailure.UNKNOWN_AGENT)
                # Same fingerprint means same certificate; a difference means the stored
                # record was altered, so it is not trusted.
                if (
                    agent.cert_serial != identity.serial_hex
                    or agent.cert_not_after != identity.not_after
                ):
                    raise AgentAuthenticationError(AgentAuthFailure.CERTIFICATE_MISMATCH)
                failure = agent_status_failure(agent)
                if failure is not None:
                    raise AgentAuthenticationError(failure)
                principal = AgentPrincipal(agent.id, agent.tenant_id, identity.fingerprint_sha256)
                stale = agent.last_seen_at is None or (
                    agent.last_seen_at < now - self._last_seen_interval
                )
                if stale:
                    # Conditional update: if the agent was deactivated or revoked in the
                    # meantime, nothing is updated and authentication fails.
                    updated = session.execute(
                        update(Agent)
                        .where(
                            Agent.id == agent.id,
                            Agent.registration_status == AgentRegistrationStatus.APPROVED,
                            Agent.operational_status == AgentOperationalStatus.ACTIVE,
                            or_(
                                Agent.last_seen_at.is_(None),
                                Agent.last_seen_at < now - self._last_seen_interval,
                            ),
                        )
                        .values(last_seen_at=now)
                        .returning(Agent.id)
                        .execution_options(synchronize_session=False)
                    ).first()
                    if updated is None:
                        session.expire(agent)
                        current = session.get(Agent, agent.id)
                        if (
                            current is None
                            or current.operational_status is not AgentOperationalStatus.ACTIVE
                        ):
                            raise AgentAuthenticationError(AgentAuthFailure.INACTIVE)
                return principal
        except AgentAuthenticationError:
            raise
        except SQLAlchemyError as exc:
            cause = type(getattr(exc, "orig", None) or exc).__name__
            raise AgentPersistenceError(
                "Agent authentication could not be completed", cause_type=cause
            ) from None
        finally:
            session.close()
