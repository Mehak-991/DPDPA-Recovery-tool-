"""Scan Orchestrator (Central Discovery Core): scan lifecycle, progress and audit.

Core-side only. It never connects to client data sources and never handles sampled
content; that is the Scanner Agent's job.
"""

from backend.orchestrator.coordinator import (
    INITIAL_TASK_PLAN,
    CoordinatedScanView,
    InitialTaskSpec,
    ScanTaskCoordinator,
)
from backend.orchestrator.errors import (
    CancellationNotPermittedError,
    DataSourceNotFoundError,
    InvalidProgressUpdateError,
    InvalidScanConfigurationError,
    InvalidStateTransitionError,
    InvalidTaskConfigurationError,
    InvalidTaskTransitionError,
    OrchestratorError,
    ScanAlreadyCompletedError,
    ScanAlreadyRunningError,
    ScanNotFoundError,
    ScanPersistenceError,
    SourceBusyError,
    TaskAlreadyClaimedError,
    TaskNotFoundError,
    TaskNotOwnedError,
    TaskNotReadyError,
    TaskRetryLimitReachedError,
    TaskRetryNotAllowedError,
    TenantSourceMismatchError,
)
from backend.orchestrator.pagination import (
    MAX_OFFSET,
    MAX_PAGE_SIZE,
    InvalidPageError,
    Page,
)
from backend.orchestrator.progress import (
    InMemoryProgressStore,
    ProgressTracker,
    ScanProgress,
    ScanStage,
)
from backend.orchestrator.service import (
    SUPPORTED_SOURCE_TYPES,
    ScanLifecycleService,
    ScanStatusView,
)
from backend.orchestrator.state_machine import (
    TERMINAL_STATES,
    TRANSITIONS,
    ScanEvent,
    plan_transition,
)
from backend.orchestrator.task_service import ScanTaskService, TaskView
from backend.orchestrator.task_state_machine import TaskEvent, plan_task_transition
from backend.store.models.enums import FailureCategory, TaskStatus, TaskType

__all__ = [
    "INITIAL_TASK_PLAN",
    "MAX_OFFSET",
    "MAX_PAGE_SIZE",
    "SUPPORTED_SOURCE_TYPES",
    "TERMINAL_STATES",
    "TRANSITIONS",
    "CancellationNotPermittedError",
    "CoordinatedScanView",
    "DataSourceNotFoundError",
    "FailureCategory",
    "InMemoryProgressStore",
    "InitialTaskSpec",
    "InvalidPageError",
    "InvalidProgressUpdateError",
    "InvalidScanConfigurationError",
    "InvalidStateTransitionError",
    "InvalidTaskConfigurationError",
    "InvalidTaskTransitionError",
    "OrchestratorError",
    "Page",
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
    "ScanTaskCoordinator",
    "ScanTaskService",
    "SourceBusyError",
    "TaskAlreadyClaimedError",
    "TaskEvent",
    "TaskNotFoundError",
    "TaskNotOwnedError",
    "TaskNotReadyError",
    "TaskRetryLimitReachedError",
    "TaskRetryNotAllowedError",
    "TaskStatus",
    "TaskType",
    "TaskView",
    "TenantSourceMismatchError",
    "plan_task_transition",
    "plan_transition",
]
