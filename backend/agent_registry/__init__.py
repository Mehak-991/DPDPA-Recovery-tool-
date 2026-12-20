"""Scanner Agent registry and identity (Central Discovery Core).

Registration, approval, activation, deactivation and revocation of agents (administered
by humans through the OIDC-authenticated API), and certificate-based agent
authentication (mutual TLS contract). Nothing here executes scans, dispatches tasks or
talks to agents.
"""

from backend.agent_registry.authentication import AgentAuthenticator, AgentPrincipal
from backend.agent_registry.certificates import (
    CertificateIdentity,
    fingerprint_der,
    normalize_fingerprint,
    parse_agent_certificate,
)
from backend.agent_registry.errors import (
    AgentAuthenticationError,
    AgentAuthFailure,
    AgentCertificateExpiredError,
    AgentConflictError,
    AgentNotFoundError,
    AgentPersistenceError,
    AgentRegistryError,
    AgentRevokedError,
    DuplicateAgentIdentityError,
    DuplicateAgentNameError,
    FourEyesViolationError,
    InvalidAgentInputError,
    InvalidAgentTransitionError,
    InvalidCertificateError,
)
from backend.agent_registry.service import AgentRegistryService, AgentView
from backend.agent_registry.state_machine import AgentEvent, plan_agent_transition

__all__ = [
    "AgentAuthFailure",
    "AgentAuthenticationError",
    "AgentAuthenticator",
    "AgentCertificateExpiredError",
    "AgentConflictError",
    "AgentEvent",
    "AgentNotFoundError",
    "AgentPersistenceError",
    "AgentPrincipal",
    "AgentRegistryError",
    "AgentRegistryService",
    "AgentRevokedError",
    "AgentView",
    "CertificateIdentity",
    "DuplicateAgentIdentityError",
    "DuplicateAgentNameError",
    "FourEyesViolationError",
    "InvalidAgentInputError",
    "InvalidAgentTransitionError",
    "InvalidCertificateError",
    "fingerprint_der",
    "normalize_fingerprint",
    "parse_agent_certificate",
    "plan_agent_transition",
]
