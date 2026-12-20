"""Scanner Agent communication (Central Discovery Core side).

The gateway lets an authenticated agent check in, send heartbeats, and retrieve, claim,
start, extend, release, complete and fail its tasks, by reusing the existing task
service. Day 14 adds agent health (``health``), lease recovery (``recovery``) and a
schedulable maintenance pass (``maintenance``). Nothing here executes scans, dispatches
work or uses queues.
"""

from backend.agent_gateway.assignment import AgentNotAssignableError, assign_task_to_agent
from backend.agent_gateway.health import (
    AgentHealthService,
    HealthAssessment,
    HealthThresholds,
    evaluate_health,
)
from backend.agent_gateway.recovery import (
    LeaseRecoveryService,
    RecoveredTask,
    RecoveryOutcome,
    RecoveryReason,
    RecoveryResult,
)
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
    "AgentHealthService",
    "AgentNotAssignableError",
    "AgentStatusView",
    "AgentTaskView",
    "HealthAssessment",
    "HealthThresholds",
    "HeartbeatView",
    "LeaseRecoveryService",
    "RecoveredTask",
    "RecoveryOutcome",
    "RecoveryReason",
    "RecoveryResult",
    "assign_task_to_agent",
    "evaluate_health",
]
