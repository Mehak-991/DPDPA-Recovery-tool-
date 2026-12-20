"""Domain errors of the agent registry and agent authentication.

Messages contain identifiers and status names only, never certificate contents, keys,
tokens or driver messages. Persistence failures are wrapped without chaining the
original exception; its class name is kept in ``cause_type`` for debugging.
"""

from enum import StrEnum


class AgentRegistryError(Exception):
    """Base class for agent registry errors."""

    code: str = "agent_registry_error"


class AgentNotFoundError(AgentRegistryError, LookupError):
    """No agent with this id exists for the caller's tenant."""

    code = "agent_not_found"


class InvalidAgentInputError(AgentRegistryError, ValueError):
    """Bad input: name, description, reason, tenant or actor."""

    code = "invalid_agent_input"


class InvalidCertificateError(InvalidAgentInputError):
    """The certificate cannot serve as an agent identity (format, key, validity, usage)."""

    code = "invalid_certificate"


class AgentConflictError(AgentRegistryError):
    """The agent conflicts with an existing one."""

    code = "agent_conflict"


class DuplicateAgentIdentityError(AgentConflictError):
    """The certificate is already registered (in any tenant, in any state, including a
    revoked agent: identities are never reused)."""

    code = "agent_identity_conflict"


class DuplicateAgentNameError(AgentConflictError):
    """The tenant already has an agent with this name."""

    code = "agent_name_conflict"


class InvalidAgentTransitionError(AgentRegistryError):
    """The lifecycle operation is not allowed in the agent's current state."""

    code = "invalid_agent_transition"


class AgentRevokedError(InvalidAgentTransitionError):
    """The agent is revoked; revocation is final."""

    code = "agent_revoked"


class AgentCertificateExpiredError(InvalidAgentTransitionError):
    """The agent's certificate is outside its validity window."""

    code = "agent_certificate_expired"


class FourEyesViolationError(AgentRegistryError):
    """The approver is the user who registered the agent."""

    code = "four_eyes_required"


class AgentPersistenceError(AgentRegistryError):
    """The database rejected or failed the operation; nothing was committed."""

    code = "agent_persistence_error"

    def __init__(self, message: str, *, cause_type: str | None = None) -> None:
        super().__init__(message)
        self.cause_type = cause_type


class AgentAuthFailure(StrEnum):
    """Why an agent could not be authenticated (internal; not shown to the agent)."""

    INVALID_CERTIFICATE = "invalid_certificate"
    CERTIFICATE_NOT_VALID_NOW = "certificate_not_valid_now"
    UNKNOWN_AGENT = "unknown_agent"
    CERTIFICATE_MISMATCH = "certificate_mismatch"
    NOT_APPROVED = "not_approved"
    INACTIVE = "inactive"
    REVOKED = "revoked"
    WRONG_TENANT = "wrong_tenant"


class AgentAuthenticationError(AgentRegistryError):
    """The presented certificate does not authenticate a usable agent.

    ``reason`` is for logs and tests only. A future agent-facing API must answer every
    reason the same way, so a caller cannot probe which agents exist.
    """

    code = "agent_authentication_failed"

    def __init__(self, reason: AgentAuthFailure) -> None:
        super().__init__("Agent authentication failed")
        self.reason = reason
