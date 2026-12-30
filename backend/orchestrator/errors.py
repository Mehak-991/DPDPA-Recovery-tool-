"""Domain errors of the Scan Orchestrator.

Messages contain identifiers (scan and source UUIDs, status names) only, never raw
database or driver messages, credentials, connection details or personal data.
Persistence failures are wrapped in :class:`ScanPersistenceError` without chaining the
original exception; its class name is kept in ``cause_type`` for debugging.
"""

from backend.store.models.enums import ScanStatus


class OrchestratorError(Exception):
    """Base class for all orchestrator errors."""

    code: str = "orchestrator_error"


class ScanNotFoundError(OrchestratorError, LookupError):
    """No scan with this id exists for the caller's tenant."""

    code = "scan_not_found"


class InvalidScanConfigurationError(OrchestratorError, ValueError):
    """Bad input: unknown tenant or source, unsupported source type, bad actor or category."""

    code = "invalid_scan_configuration"


class DataSourceNotFoundError(InvalidScanConfigurationError):
    """No data source with this id exists."""

    code = "data_source_not_found"


class TenantSourceMismatchError(InvalidScanConfigurationError):
    """The data source belongs to a different tenant."""

    code = "tenant_source_mismatch"


class InvalidStateTransitionError(OrchestratorError):
    """The requested transition is not allowed from the scan's current status."""

    code = "invalid_state_transition"

    def __init__(self, current: ScanStatus, target: ScanStatus, message: str | None = None) -> None:
        super().__init__(message or f"Scan cannot move from {current.value} to {target.value}")
        self.current = current
        self.target = target


class SourceBusyError(OrchestratorError):
    """The data source already has a pending or running scan (Day 25)."""

    code = "source_scan_in_progress"


class ScanAlreadyRunningError(InvalidStateTransitionError):
    code = "scan_already_running"


class ScanAlreadyCompletedError(InvalidStateTransitionError):
    code = "scan_already_completed"


class CancellationNotPermittedError(InvalidStateTransitionError):
    code = "cancellation_not_permitted"


class InvalidProgressUpdateError(OrchestratorError, ValueError):
    """A progress update broke an invariant (negative, regressing, inconsistent)."""

    code = "invalid_progress_update"


class ScanPersistenceError(OrchestratorError):
    """The database rejected or failed the operation; nothing was committed."""

    code = "scan_persistence_error"

    def __init__(self, message: str, *, cause_type: str | None = None) -> None:
        super().__init__(message)
        self.cause_type = cause_type


# --------------------------------------------------------------------------- scan tasks


class TaskNotFoundError(OrchestratorError, LookupError):
    """No task with this id exists for the caller's tenant."""

    code = "task_not_found"


class InvalidTaskConfigurationError(OrchestratorError, ValueError):
    """Bad task input: unknown type, priority/attempt bounds, parameters, agent id, actor."""

    code = "invalid_task_configuration"


class InvalidTaskTransitionError(OrchestratorError):
    """The requested task transition is not allowed from the task's current status."""

    code = "invalid_task_transition"

    def __init__(self, current: str, target: str, message: str | None = None) -> None:
        super().__init__(message or f"Task cannot move from {current} to {target}")
        self.current = current
        self.target = target


class TaskAlreadyClaimedError(InvalidTaskTransitionError):
    """The task is claimed by (or reserved for) a different agent."""

    code = "task_already_claimed"


class TaskNotOwnedError(InvalidTaskTransitionError):
    """The calling agent does not hold the claim on this task."""

    code = "task_not_owned"


class TaskNotReadyError(InvalidTaskTransitionError):
    """The task is pending but its retry time has not been reached yet."""

    code = "task_not_ready"


class TaskRetryNotAllowedError(InvalidTaskTransitionError):
    """Only failed tasks of a non-terminal scan can be retried."""

    code = "task_retry_not_allowed"


class TaskRetryLimitReachedError(TaskRetryNotAllowedError):
    """attempt_count has reached max_attempts."""

    code = "task_retry_limit_reached"


class TaskLeaseExpiredError(InvalidTaskTransitionError):
    """The holder's lease on the task has expired (Day 14).

    Until lease recovery runs, the holder may only release the task; start, complete,
    fail, extend and repeat claims are refused. Expiry never implies completion."""

    code = "task_lease_expired"


# --------------------------------------------------------------------------- results


class ResultsNotAcceptedError(InvalidTaskTransitionError):
    """The task cannot take an asset inventory (task type or data source type)."""

    code = "results_not_accepted"


class StaleAttemptError(InvalidTaskTransitionError):
    """The request belongs to another attempt of the task than the current one."""

    code = "stale_attempt"


class AssetCountMismatchError(InvalidTaskTransitionError):
    """The declared number of assets is not the number the Core received."""

    code = "asset_count_mismatch"


class AssetLimitExceededError(InvalidTaskTransitionError):
    """The task uploaded more assets than one result may contain."""

    code = "asset_limit_exceeded"
