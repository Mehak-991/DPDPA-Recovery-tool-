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
