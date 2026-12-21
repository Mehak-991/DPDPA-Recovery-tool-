"""Scanner Agent execution runtime (Day 15).

Pulls tasks from the Central Discovery Core over mutual TLS, executes them with a
closed set of handlers (``discover_assets``), keeps their leases alive and reports
safe outcomes. See ``docs/agents.md`` (Scanner Agent runtime).

The runtime never imports Core (``backend``) code: the agent runs inside the client's
environment and talks to the Core only through its HTTP API.
"""

from agent.runtime.config import AgentRuntimeConfig
from agent.runtime.core_client import CoreClient, TaskInfo
from agent.runtime.credentials import (
    CredentialUnavailableError,
    DatabaseMaterial,
    LocalSourceMaterialProvider,
    S3Material,
    SourceMaterialProvider,
    UnconfiguredSourceMaterialProvider,
)
from agent.runtime.discover import DiscoverAssetsHandler, DiscoveryResult
from agent.runtime.engine import AgentRuntime, RunResult
from agent.runtime.errors import RuntimeConfigurationError, TaskFailure
from agent.runtime.handlers import TaskHandlerRegistry
from agent.runtime.lease import LeaseKeeper

__all__ = [
    "AgentRuntime",
    "AgentRuntimeConfig",
    "CoreClient",
    "CredentialUnavailableError",
    "DatabaseMaterial",
    "DiscoverAssetsHandler",
    "DiscoveryResult",
    "LeaseKeeper",
    "LocalSourceMaterialProvider",
    "RunResult",
    "RuntimeConfigurationError",
    "S3Material",
    "SourceMaterialProvider",
    "TaskFailure",
    "TaskHandlerRegistry",
    "TaskInfo",
    "UnconfiguredSourceMaterialProvider",
]
