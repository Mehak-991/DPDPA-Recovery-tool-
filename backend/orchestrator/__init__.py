"""Scan Orchestrator (Central Discovery Core): scan lifecycle, progress and audit.

Core-side only. It never connects to client data sources and never handles sampled
content; that is the Scanner Agent's job.
"""

from backend.orchestrator.errors import (
    CancellationNotPermittedError,
    InvalidProgressUpdateError,
    InvalidScanConfigurationError,
    InvalidStateTransitionError,
    OrchestratorError,
    ScanAlreadyCompletedError,
    ScanAlreadyRunningError,
    ScanNotFoundError,
    ScanPersistenceError,
    TenantSourceMismatchError,
)
from backend.orchestrator.progress import (
    InMemoryProgressStore,
    ProgressTracker,
    ScanProgress,
    ScanStage,
)
from backend.orchestrator.service import (
    SUPPORTED_SOURCE_TYPES,
    FailureCategory,
    ScanLifecycleService,
    ScanStatusView,
)
from backend.orchestrator.state_machine import (
    TERMINAL_STATES,
    TRANSITIONS,
    ScanEvent,
    plan_transition,
)

__all__ = [
    "SUPPORTED_SOURCE_TYPES",
    "TERMINAL_STATES",
    "TRANSITIONS",
    "CancellationNotPermittedError",
    "FailureCategory",
    "InMemoryProgressStore",
    "InvalidProgressUpdateError",
    "InvalidScanConfigurationError",
    "InvalidStateTransitionError",
    "OrchestratorError",
    "ProgressTracker",
    "ScanAlreadyCompletedError",
    "ScanAlreadyRunningError",
    "ScanEvent",
    "ScanLifecycleService",
    "ScanNotFoundError",
    "ScanPersistenceError",
    "ScanProgress",
    "ScanStage",
    "ScanStatusView",
    "TenantSourceMismatchError",
    "plan_transition",
]
