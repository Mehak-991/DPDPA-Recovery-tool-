"""Agent registry service: register, get, list, approve, activate, deactivate, revoke.

Administrative operations, called on behalf of authenticated **human** operators (the
API passes their tenant and ``user:<sub>`` actor). Agents never call these.

Guarantees (same conventions as the scan and task services):

* **Tenant scope.** Every operation takes ``tenant_id``. Another tenant's agent is
  reported as not found.
* **One transaction per operation.** The change and its audit event commit together or
  not at all. Database errors become :class:`AgentPersistenceError` without driver
  messages.
* **Row locks.** Lifecycle operations lock the agent ``FOR UPDATE``, so concurrent
  operations are serialised and validated against each other's results.
* **Unique identities.** A certificate fingerprint can be registered once, across all
  tenants and forever (the database's unique constraint makes concurrent registration
  of the same certificate produce exactly one agent). Names are unique per tenant.
* **Four-eyes approval.** The approver must not be the actor who registered the agent.
* **Safe audit metadata:** agent id, statuses, the certificate's public fingerprint and
  expiry, and the enumerated revocation reason. Names and descriptions are not audited.
"""

import re
import uuid
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from backend.agent_registry.certificates import parse_agent_certificate
from backend.agent_registry.errors import (
    AgentCertificateExpiredError,
    AgentNotFoundError,
    AgentPersistenceError,
    AgentRegistryError,
    DuplicateAgentIdentityError,
    DuplicateAgentNameError,
    FourEyesViolationError,
    InvalidAgentInputError,
)
from backend.agent_registry.state_machine import INITIAL_STATE, AgentEvent, plan_agent_transition
from backend.orchestrator.pagination import DEFAULT_PAGE_SIZE, Page, check_page
from backend.orchestrator.service import _ACTOR_RE, DEFAULT_LOCK_TIMEOUT_MS
from backend.store.models import (
    Agent,
    AgentOperationalStatus,
    AgentRegistrationStatus,
    AgentRevocationReason,
    AuditLog,
    Tenant,
)
from backend.store.models.agent import DESCRIPTION_MAX_LENGTH

AUDIT_RESOURCE_TYPE: Final = "agent"
AGENT_AUDIT_ACTIONS: Final[dict[str, str]] = {
    "register": "agent.registered",
    AgentEvent.APPROVE: "agent.approved",
    AgentEvent.ACTIVATE: "agent.activated",
    AgentEvent.DEACTIVATE: "agent.deactivated",
    AgentEvent.REVOKE: "agent.revoked",
}
NAME_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}", re.ASCII)
_UNIQUE_FINGERPRINT: Final = "uq_agents_cert_fingerprint_sha256"
_UNIQUE_NAME: Final = "uq_agents_tenant_id_name"

SessionFactory = Callable[[], Session]


def _require_uuid(name: str, value: object) -> uuid.UUID:
    if not isinstance(value, uuid.UUID):
        raise InvalidAgentInputError(f"{name} must be a UUID")
    return value


def _require_actor(actor: object) -> str:
    if not isinstance(actor, str) or not _ACTOR_RE.fullmatch(actor):
        raise InvalidAgentInputError(
            "actor must be 1-255 characters of letters, digits and . _ : @ + -"
        )
    return actor


def _require_name(name: object) -> str:
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise InvalidAgentInputError(
            "name must be 1-100 characters of letters, digits, space and . _ -, "
            "starting with a letter or digit"
        )
    return name


def _require_description(description: object) -> str | None:
    if description is None:
        return None
    if (
        not isinstance(description, str)
        or len(description) > DESCRIPTION_MAX_LENGTH
        or any(not ch.isprintable() for ch in description)
    ):
        raise InvalidAgentInputError(
            f"description must be at most {DESCRIPTION_MAX_LENGTH} printable characters"
        )
    return description.strip() or None


@dataclass(frozen=True, slots=True)
class AgentView:
    """Safe agent snapshot: identifiers, statuses, public certificate facts, times."""

    agent_id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    description: str | None
    registration_status: AgentRegistrationStatus
    operational_status: AgentOperationalStatus
    cert_fingerprint_sha256: str
    cert_serial: str
    cert_not_before: datetime
    cert_not_after: datetime
    registered_at: datetime
    approved_at: datetime | None
    activated_at: datetime | None
    deactivated_at: datetime | None
    revoked_at: datetime | None
    revocation_reason: AgentRevocationReason | None
    last_seen_at: datetime | None
    created_at: datetime
    updated_at: datetime
    changed: bool = True
    """False when the call was an idempotent repeat (nothing written)."""


def agent_view(agent: Agent, *, changed: bool = True) -> AgentView:
    return AgentView(
        agent_id=agent.id,
        tenant_id=agent.tenant_id,
        name=agent.name,
        description=agent.description,
        registration_status=agent.registration_status,
        operational_status=agent.operational_status,
        cert_fingerprint_sha256=agent.cert_fingerprint_sha256,
        cert_serial=agent.cert_serial,
        cert_not_before=agent.cert_not_before,
        cert_not_after=agent.cert_not_after,
        registered_at=agent.registered_at,
        approved_at=agent.approved_at,
        activated_at=agent.activated_at,
        deactivated_at=agent.deactivated_at,
        revoked_at=agent.revoked_at,
        revocation_reason=agent.revocation_reason,
        last_seen_at=agent.last_seen_at,
        created_at=agent.created_at,
        updated_at=agent.updated_at,
        changed=changed,
    )


class AgentRegistryService:
    def __init__(
        self,
        session_factory: SessionFactory,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        lock_timeout_ms: int = DEFAULT_LOCK_TIMEOUT_MS,
    ) -> None:
        self._session_factory = session_factory
        self._clock = clock
        self._lock_timeout_ms = lock_timeout_ms

    # ------------------------------------------------------------------ plumbing

    @contextmanager
    def _transaction(self) -> Iterator[Session]:
        session = self._session_factory()
        try:
            with session.begin():
                if session.get_bind().dialect.name == "postgresql":
                    session.execute(
                        text("SELECT set_config('lock_timeout', :t, true)"),
                        {"t": f"{int(self._lock_timeout_ms)}ms"},
                    )
                yield session
        except AgentRegistryError:
            raise  # domain error: the transaction was rolled back
        except SQLAlchemyError as exc:
            cause = type(getattr(exc, "orig", None) or exc).__name__
            raise AgentPersistenceError(
                "Agent operation could not be persisted; nothing was committed",
                cause_type=cause,
            ) from None
        finally:
            session.close()

    def _now(self) -> datetime:
        now = self._clock()
        return now if now.tzinfo else now.replace(tzinfo=UTC)

    @staticmethod
    def _locked(session: Session, agent_id: uuid.UUID, tenant_id: uuid.UUID) -> Agent:
        agent = session.scalars(
            select(Agent)
            .where(Agent.id == agent_id, Agent.tenant_id == tenant_id)
            .with_for_update()
        ).one_or_none()
        if agent is None:
            raise AgentNotFoundError(f"Agent {agent_id} not found")
        return agent

    @staticmethod
    def _audit(
        session: Session, agent: Agent, action: str, actor: str, metadata: dict[str, Any]
    ) -> None:
        session.add(
            AuditLog(
                tenant_id=agent.tenant_id,
                actor=actor,
                action=action,
                resource_type=AUDIT_RESOURCE_TYPE,
                resource_id=str(agent.id),
                event_metadata={
                    "registration_status": agent.registration_status.value,
                    "operational_status": agent.operational_status.value,
                    **metadata,
                },
            )
        )

    # ------------------------------------------------------------------ operations

    def register_agent(
        self,
        *,
        tenant_id: uuid.UUID,
        name: str,
        certificate_pem: str,
        actor: str,
        description: str | None = None,
    ) -> AgentView:
        """Register a ``pending``/``inactive`` agent identified by its public certificate.

        Raises:
            InvalidCertificateError: unusable certificate (private key included, CA, weak
                key, wrong usage, expired, malformed).
            InvalidAgentInputError: bad name, description, tenant or actor.
            DuplicateAgentIdentityError: the certificate is already registered anywhere
                (including revoked agents).
            DuplicateAgentNameError: the tenant already uses this name.
        """
        tenant_id = _require_uuid("tenant_id", tenant_id)
        actor = _require_actor(actor)
        name = _require_name(name)
        description = _require_description(description)
        now = self._now()
        identity = parse_agent_certificate(certificate_pem, now=now)
        with self._transaction() as session:
            if session.get(Tenant, tenant_id) is None:
                raise InvalidAgentInputError(f"Tenant {tenant_id} not found")
            taken = session.scalar(
                select(func.count())
                .select_from(Agent)
                .where(Agent.cert_fingerprint_sha256 == identity.fingerprint_sha256)
            )
            if taken:
                raise DuplicateAgentIdentityError("This certificate is already registered")
            registration, operational = INITIAL_STATE
            agent = Agent(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                name=name,
                description=description,
                registration_status=registration,
                operational_status=operational,
                cert_fingerprint_sha256=identity.fingerprint_sha256,
                cert_serial=identity.serial_hex,
                cert_not_before=identity.not_before,
                cert_not_after=identity.not_after,
                registered_by=actor,
                registered_at=now,
            )
            session.add(agent)
            try:
                session.flush()
            except IntegrityError as exc:  # concurrent registration lost the race
                constraint = getattr(getattr(exc.orig, "diag", None), "constraint_name", None)
                if constraint == _UNIQUE_FINGERPRINT:
                    raise DuplicateAgentIdentityError(
                        "This certificate is already registered"
                    ) from None
                if constraint == _UNIQUE_NAME:
                    raise DuplicateAgentNameError(
                        "The tenant already has an agent with this name"
                    ) from None
                raise
            session.refresh(agent)
            self._audit(
                session,
                agent,
                AGENT_AUDIT_ACTIONS["register"],
                actor,
                {
                    "cert_fingerprint_sha256": identity.fingerprint_sha256,
                    "cert_not_after": identity.not_after.isoformat(),
                },
            )
            session.flush()
            return agent_view(agent)

    def get_agent(self, agent_id: uuid.UUID, *, tenant_id: uuid.UUID) -> AgentView:
        agent_id = _require_uuid("agent_id", agent_id)
        tenant_id = _require_uuid("tenant_id", tenant_id)
        with self._transaction() as session:
            agent = session.scalars(
                select(Agent).where(Agent.id == agent_id, Agent.tenant_id == tenant_id)
            ).one_or_none()
            if agent is None:
                raise AgentNotFoundError(f"Agent {agent_id} not found")
            return agent_view(agent, changed=False)

    def list_agents(
        self,
        *,
        tenant_id: uuid.UUID,
        registration_statuses: Iterable[AgentRegistrationStatus] | None = None,
        operational_statuses: Iterable[AgentOperationalStatus] | None = None,
        limit: int = DEFAULT_PAGE_SIZE,
        offset: int = 0,
    ) -> Page[AgentView]:
        """Agents of ``tenant_id``, newest first (``created_at DESC, id DESC``)."""
        tenant_id = _require_uuid("tenant_id", tenant_id)
        try:
            reg = (
                [AgentRegistrationStatus(s) for s in registration_statuses]
                if registration_statuses is not None
                else None
            )
            ops = (
                [AgentOperationalStatus(s) for s in operational_statuses]
                if operational_statuses is not None
                else None
            )
        except ValueError:
            raise InvalidAgentInputError("unknown agent status filter") from None
        limit, offset = check_page(limit, offset)
        conditions = [Agent.tenant_id == tenant_id]
        if reg is not None:
            conditions.append(Agent.registration_status.in_(reg))
        if ops is not None:
            conditions.append(Agent.operational_status.in_(ops))
        with self._transaction() as session:
            total = session.scalar(select(func.count()).select_from(Agent).where(*conditions))
            rows = session.scalars(
                select(Agent)
                .where(*conditions)
                .order_by(Agent.created_at.desc(), Agent.id.desc())
                .limit(limit)
                .offset(offset)
            ).all()
            return Page(
                items=[agent_view(a, changed=False) for a in rows],
                total=int(total or 0),
                limit=limit,
                offset=offset,
            )

    def _lifecycle(
        self,
        event: AgentEvent,
        agent_id: uuid.UUID,
        tenant_id: uuid.UUID,
        actor: str,
        *,
        reason: AgentRevocationReason | None = None,
    ) -> AgentView:
        agent_id = _require_uuid("agent_id", agent_id)
        tenant_id = _require_uuid("tenant_id", tenant_id)
        actor = _require_actor(actor)
        with self._transaction() as session:
            agent = self._locked(session, agent_id, tenant_id)
            transition = plan_agent_transition(
                (agent.registration_status, agent.operational_status), event
            )
            if not transition.changed:  # idempotent repeat: no write, no audit
                return agent_view(agent, changed=False)
            now = self._now()
            if event is AgentEvent.APPROVE and actor == agent.registered_by:
                raise FourEyesViolationError(
                    "An agent must be approved by a different user than the one who registered it"
                )
            if event is AgentEvent.ACTIVATE and not (
                agent.cert_not_before <= now < agent.cert_not_after
            ):
                raise AgentCertificateExpiredError(
                    "The agent's certificate is expired or not yet valid; register a new identity"
                )
            before = transition.current
            agent.registration_status, agent.operational_status = transition.target
            extra: dict[str, Any] = {
                "from_registration_status": before[0].value,
                "from_operational_status": before[1].value,
            }
            if event is AgentEvent.APPROVE:
                agent.approved_at, agent.approved_by = now, actor
            elif event is AgentEvent.ACTIVATE:
                agent.activated_at = now
            elif event is AgentEvent.DEACTIVATE:
                agent.deactivated_at = now
            elif event is AgentEvent.REVOKE:
                agent.revoked_at = now
                agent.revocation_reason = reason
                if before[1] is AgentOperationalStatus.ACTIVE:
                    agent.deactivated_at = now
                extra["revocation_reason"] = reason.value if reason else None
            self._audit(session, agent, AGENT_AUDIT_ACTIONS[event], actor, extra)
            session.flush()
            session.refresh(agent)  # server-side updated_at
            return agent_view(agent)

    def approve_agent(self, agent_id: uuid.UUID, *, tenant_id: uuid.UUID, actor: str) -> AgentView:
        """``pending → approved`` by a different user than the registrant (four-eyes)."""
        return self._lifecycle(AgentEvent.APPROVE, agent_id, tenant_id, actor)

    def activate_agent(self, agent_id: uuid.UUID, *, tenant_id: uuid.UUID, actor: str) -> AgentView:
        """``approved/inactive → approved/active``; the certificate must be valid now."""
        return self._lifecycle(AgentEvent.ACTIVATE, agent_id, tenant_id, actor)

    def deactivate_agent(
        self, agent_id: uuid.UUID, *, tenant_id: uuid.UUID, actor: str
    ) -> AgentView:
        """``approved/active → approved/inactive`` (can be activated again)."""
        return self._lifecycle(AgentEvent.DEACTIVATE, agent_id, tenant_id, actor)

    def revoke_agent(
        self,
        agent_id: uuid.UUID,
        *,
        tenant_id: uuid.UUID,
        actor: str,
        reason: AgentRevocationReason | str,
    ) -> AgentView:
        """Revoke permanently with a predefined ``reason``. The certificate can never be
        registered again."""
        try:
            why = AgentRevocationReason(reason)
        except ValueError:
            raise InvalidAgentInputError(
                f"reason must be one of: {', '.join(r.value for r in AgentRevocationReason)}"
            ) from None
        return self._lifecycle(AgentEvent.REVOKE, agent_id, tenant_id, actor, reason=why)
