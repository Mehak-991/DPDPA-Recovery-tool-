"""Agent lifecycle state machine (pure; no database access).

An agent's state is the pair ``(registration_status, operational_status)``::

    register ─► (pending, inactive) ──approve──► (approved, inactive)
                                                   │   ▲
                                          activate │   │ deactivate
                                                   ▼   │
                                               (approved, active)

    (pending|approved, *) ──revoke──► (revoked, inactive)      revoked is final

Rules:

* **Approve** only a pending agent. **Activate** only an approved agent. A pending
  agent can never become active.
* **Deactivate** only an approved agent. Activation and deactivation can repeat.
* **Revoke** from any non-revoked state. It is final: no operation leaves
  ``revoked``, and the certificate identity can never be registered again (enforced by
  the unique fingerprint).
* **Idempotent repeats:** approving an approved agent, activating an active one,
  deactivating an inactive approved one, and revoking a revoked one return
  ``changed=False``. Nothing is written or audited.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from backend.agent_registry.errors import AgentRevokedError, InvalidAgentTransitionError
from backend.store.models.enums import AgentOperationalStatus, AgentRegistrationStatus

R = AgentRegistrationStatus
O = AgentOperationalStatus  # noqa: E741 - mirrors R
State = tuple[AgentRegistrationStatus, AgentOperationalStatus]

INITIAL_STATE: Final[State] = (R.PENDING, O.INACTIVE)


class AgentEvent(StrEnum):
    APPROVE = "approve"
    ACTIVATE = "activate"
    DEACTIVATE = "deactivate"
    REVOKE = "revoke"


# event → {allowed current state: target state}
_TRANSITIONS: Final[dict[AgentEvent, dict[State, State]]] = {
    AgentEvent.APPROVE: {(R.PENDING, O.INACTIVE): (R.APPROVED, O.INACTIVE)},
    AgentEvent.ACTIVATE: {(R.APPROVED, O.INACTIVE): (R.APPROVED, O.ACTIVE)},
    AgentEvent.DEACTIVATE: {(R.APPROVED, O.ACTIVE): (R.APPROVED, O.INACTIVE)},
    AgentEvent.REVOKE: {
        (R.PENDING, O.INACTIVE): (R.REVOKED, O.INACTIVE),
        (R.APPROVED, O.INACTIVE): (R.REVOKED, O.INACTIVE),
        (R.APPROVED, O.ACTIVE): (R.REVOKED, O.INACTIVE),
    },
}
# event → state in which repeating the event is a no-op
_IDEMPOTENT: Final[dict[AgentEvent, State]] = {
    AgentEvent.APPROVE: (R.APPROVED, O.INACTIVE),
    AgentEvent.ACTIVATE: (R.APPROVED, O.ACTIVE),
    AgentEvent.DEACTIVATE: (R.APPROVED, O.INACTIVE),
    AgentEvent.REVOKE: (R.REVOKED, O.INACTIVE),
}
VALID_STATES: Final = frozenset(
    {INITIAL_STATE, (R.APPROVED, O.INACTIVE), (R.APPROVED, O.ACTIVE), (R.REVOKED, O.INACTIVE)}
)


@dataclass(frozen=True, slots=True)
class AgentTransition:
    event: AgentEvent
    current: State
    target: State
    changed: bool


def plan_agent_transition(current: State, event: AgentEvent) -> AgentTransition:
    """Validate ``event`` from ``current``.

    Raises:
        AgentRevokedError: any non-revoke event on a revoked agent.
        InvalidAgentTransitionError: any other disallowed event.
    """
    if event is not AgentEvent.APPROVE and current == _IDEMPOTENT[event]:
        return AgentTransition(event, current, current, changed=False)
    if event is AgentEvent.APPROVE and current[0] is R.APPROVED:
        # Approving an approved agent (active or not) is a no-op.
        return AgentTransition(event, current, current, changed=False)
    target = _TRANSITIONS[event].get(current)
    if target is not None:
        return AgentTransition(event, current, target, changed=True)
    registration, operational = current
    if registration is R.REVOKED:
        raise AgentRevokedError(f"Agent is revoked; cannot {event.value}")
    raise InvalidAgentTransitionError(
        f"Agent cannot {event.value} while {registration.value}/{operational.value}"
    )
