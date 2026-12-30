"""Operator task assignment linked to the agent registry (Day 13).

``ScanTaskService.assign_task`` accepts any well-formed agent id string. The operator
API instead requires a **registered agent of the caller's tenant** that is approved and
not revoked, checked in the same transaction as the assignment, with the agent row
locked ``FOR SHARE`` so a concurrent revocation cannot interleave. The agent's UUID
(as a string) is the id stored on the task, which is what the authenticated agent API
compares against.

An inactive (but approved) agent may receive reservations: it can claim them once it
is activated again.
"""

import uuid

from sqlalchemy import select

from backend.orchestrator import task_repository as repo
from backend.orchestrator.errors import InvalidTaskConfigurationError, TaskNotFoundError
from backend.orchestrator.task_service import ScanTaskService, TaskView, _require_actor
from backend.store.models import Agent, AgentRegistrationStatus


class AgentNotAssignableError(InvalidTaskConfigurationError):
    """The agent is unknown, belongs to another tenant, or is not approved."""

    code = "agent_not_assignable"


def assign_task_to_agent(
    tasks: ScanTaskService,
    task_id: uuid.UUID,
    *,
    tenant_id: uuid.UUID,
    agent_id: uuid.UUID,
    actor: str,
) -> TaskView:
    """Reserve a pending task for a registered, approved agent of ``tenant_id``.

    Raises:
        AgentNotAssignableError: unknown, other tenant's, pending or revoked agent (one
            message for all, so other tenants' agents cannot be probed).
        TaskNotFoundError / InvalidTaskTransitionError: as ``assign_task``.
    """
    if not isinstance(agent_id, uuid.UUID) or not isinstance(task_id, uuid.UUID):
        raise InvalidTaskConfigurationError("task_id and agent_id must be UUIDs")
    if not isinstance(tenant_id, uuid.UUID):
        raise InvalidTaskConfigurationError("tenant_id must be a UUID")
    actor = _require_actor(actor)
    with tasks._transaction(tenant_id) as session:
        # Task first: another tenant's task is a 404, exactly as before (no probing of
        # agents through tasks the caller cannot see).
        if repo.get_task(session, task_id, tenant_id) is None:
            raise TaskNotFoundError(f"Task {task_id} not found")
        agent = session.scalars(
            select(Agent)
            .where(Agent.id == agent_id, Agent.tenant_id == tenant_id)
            .with_for_update(read=True)
        ).one_or_none()
        if agent is None or agent.registration_status is not AgentRegistrationStatus.APPROVED:
            raise AgentNotAssignableError(
                "agent_id must identify an approved, non-revoked agent of this tenant"
            )
        return tasks._assign_in(session, task_id, tenant_id, str(agent.id), actor)
