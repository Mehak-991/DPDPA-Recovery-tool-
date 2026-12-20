"""Scanner Agent communication (Central Discovery Core side).

The gateway lets an authenticated agent check in, send heartbeats, and retrieve, claim,
start, release, complete and fail its tasks, by reusing the existing task service.
Nothing here executes scans, dispatches work or uses queues.
"""

from backend.agent_gateway.assignment import AgentNotAssignableError, assign_task_to_agent
from backend.agent_gateway.service import (
    HEARTBEAT_INTERVAL_SECONDS,
    AgentGatewayService,
    AgentStatusView,
    AgentTaskView,
    HeartbeatView,
)

__all__ = [
    "HEARTBEAT_INTERVAL_SECONDS",
    "AgentGatewayService",
    "AgentNotAssignableError",
    "AgentStatusView",
    "AgentTaskView",
    "HeartbeatView",
    "assign_task_to_agent",
]
