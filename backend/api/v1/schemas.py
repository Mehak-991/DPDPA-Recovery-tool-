"""Request and response models of the v1 scan and task API.

* Request models reject unknown fields (``extra="forbid"``).
* Response models are built from the services' safe views (``ScanStatusView``,
  ``TaskView``), never from database rows. They contain identifiers, enums, counts and
  timezone-aware timestamps only. There are no data-source names, credentials,
  connection details, sampled values or exception text. Task parameters are exposed as
  their **keys** only.
"""

import uuid
from datetime import UTC, datetime
from typing import Annotated

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field

from backend.orchestrator.coordinator import CoordinatedScanView
from backend.orchestrator.service import ScanStatusView
from backend.orchestrator.task_service import TaskView
from backend.store.models.enums import FailureCategory, ScanStatus, TaskStatus, TaskType

_SCAN_ID = "7d0c4a3e-5b8f-4f8e-9a51-2f6d1c9b0e11"
_SOURCE_ID = "1f4b2c6d-8e9a-4b3c-9d7e-5a6b7c8d9e0f"
_TASK_ID = "c3a9e2f1-6b4d-4e8a-8f2c-1d0e9b7a6c55"
_TS = "2026-12-16T09:30:00Z"
_AGENT_ID = "5b7e2f90-3c1d-4a8e-b6f4-9d2c0e1a7b33"


def _to_utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


# Every timestamp in a response. PostgreSQL returns ``timestamptz`` in the session's time
# zone, which is the server's own unless set; clients always get UTC.
UtcDatetime = Annotated[AwareDatetime, AfterValidator(_to_utc)]


class RequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# --------------------------------------------------------------------------- requests


class CreateScanRequest(RequestModel):
    """Create a scan of one of the caller's data sources. The tenant is taken from the
    access token, never from the request."""

    model_config = ConfigDict(json_schema_extra={"examples": [{"source_id": _SOURCE_ID}]})

    source_id: uuid.UUID = Field(description="Data source to scan (must belong to the tenant).")


class AssignTaskRequest(RequestModel):
    """Reserve a pending task for one registered agent (only that agent may claim it)."""

    model_config = ConfigDict(json_schema_extra={"examples": [{"agent_id": _AGENT_ID}]})

    agent_id: uuid.UUID = Field(
        description="Id of an approved, non-revoked agent of the caller's tenant.",
    )


# --------------------------------------------------------------------------- responses


class ScanResponse(BaseModel):
    """Safe scan metadata and lifecycle status."""

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "id": _SCAN_ID,
                    "source_id": _SOURCE_ID,
                    "source_type": "postgresql",
                    "status": "running",
                    "created_at": "2026-12-16T09:00:00Z",
                    "started_at": _TS,
                    "completed_at": None,
                    "failure_category": None,
                    "is_terminal": False,
                }
            ]
        }
    )

    id: uuid.UUID
    source_id: uuid.UUID
    source_type: str
    status: ScanStatus
    created_at: UtcDatetime
    started_at: UtcDatetime | None
    completed_at: UtcDatetime | None
    failure_category: FailureCategory | None = Field(
        description="Enumerated failure category of a failed scan; never free text."
    )
    is_terminal: bool

    @classmethod
    def from_view(cls, view: ScanStatusView) -> "ScanResponse":
        return cls(
            id=view.scan_id,
            source_id=view.source_id,
            source_type=view.source_type,
            status=view.status,
            created_at=view.created_at,
            started_at=view.started_at,
            completed_at=view.completed_at,
            failure_category=view.failure_category,
            is_terminal=view.is_terminal,
        )


class ScanCreatedResponse(BaseModel):
    """The new scan and the ids of the tasks created with it (Day 10 initial plan)."""

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "scan": {
                        "id": _SCAN_ID,
                        "source_id": _SOURCE_ID,
                        "source_type": "postgresql",
                        "status": "pending",
                        "created_at": "2026-12-16T09:00:00Z",
                        "started_at": None,
                        "completed_at": None,
                        "failure_category": None,
                        "is_terminal": False,
                    },
                    "task_ids": [_TASK_ID],
                }
            ]
        }
    )

    scan: ScanResponse
    task_ids: list[uuid.UUID]

    @classmethod
    def from_view(cls, view: CoordinatedScanView) -> "ScanCreatedResponse":
        return cls(scan=ScanResponse.from_view(view.scan), task_ids=list(view.created_task_ids))


class ScanStartedResponse(BaseModel):
    """The started scan and the ids of any initial tasks created by the start."""

    scan: ScanResponse
    created_task_ids: list[uuid.UUID] = Field(
        description="Initial tasks that were missing and were created by this call."
    )

    @classmethod
    def from_view(cls, view: CoordinatedScanView) -> "ScanStartedResponse":
        return cls(
            scan=ScanResponse.from_view(view.scan), created_task_ids=list(view.created_task_ids)
        )


class ScanCancelledResponse(BaseModel):
    """Result of a cancellation. ``changed`` is false for a repeated cancel."""

    scan: ScanResponse
    changed: bool
    cancelled_task_ids: list[uuid.UUID] = Field(
        description="Tasks closed by this call (pending, claimed or running before)."
    )

    @classmethod
    def from_view(cls, view: CoordinatedScanView) -> "ScanCancelledResponse":
        return cls(
            scan=ScanResponse.from_view(view.scan),
            changed=view.changed,
            cancelled_task_ids=list(view.cancelled_task_ids),
        )


class TaskResponse(BaseModel):
    """Safe task metadata. Parameter values are never returned, only their keys."""

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "id": _TASK_ID,
                    "scan_id": _SCAN_ID,
                    "task_type": "discover_assets",
                    "status": "pending",
                    "priority": 50,
                    "assigned_agent_id": _AGENT_ID,
                    "attempt_count": 0,
                    "max_attempts": 3,
                    "retry_eligible": False,
                    "created_at": _TS,
                    "updated_at": _TS,
                    "claimed_at": None,
                    "started_at": None,
                    "completed_at": None,
                    "next_retry_at": None,
                    "lease_expires_at": None,
                    "failure_category": None,
                    "failure_code": None,
                    "parameter_keys": [],
                }
            ]
        }
    )

    id: uuid.UUID
    scan_id: uuid.UUID
    task_type: TaskType
    status: TaskStatus
    priority: int
    assigned_agent_id: str | None
    attempt_count: int
    max_attempts: int
    retry_eligible: bool
    created_at: UtcDatetime
    updated_at: UtcDatetime
    claimed_at: UtcDatetime | None
    started_at: UtcDatetime | None
    completed_at: UtcDatetime | None
    next_retry_at: UtcDatetime | None
    lease_expires_at: UtcDatetime | None = Field(
        description="End of the holding agent's lease (claimed or running tasks only)."
    )
    failure_category: FailureCategory | None
    failure_code: str | None = Field(description="Short normalised code, e.g. 1045.")
    parameter_keys: list[str] = Field(description="Names of the task's parameters only.")

    @classmethod
    def from_view(cls, view: TaskView) -> "TaskResponse":
        return cls(
            id=view.task_id,
            scan_id=view.scan_id,
            task_type=view.task_type,
            status=view.status,
            priority=view.priority,
            assigned_agent_id=view.assigned_agent_id,
            attempt_count=view.attempt_count,
            max_attempts=view.max_attempts,
            retry_eligible=view.retry_eligible,
            created_at=view.created_at,
            updated_at=view.updated_at,
            claimed_at=view.claimed_at,
            started_at=view.started_at,
            completed_at=view.completed_at,
            next_retry_at=view.next_retry_at,
            lease_expires_at=view.lease_expires_at,
            failure_category=view.failure_category,
            failure_code=view.failure_code,
            parameter_keys=sorted(view.parameters),
        )


class TaskActionResponse(BaseModel):
    """Result of a task operation. ``changed`` is false for an idempotent repeat."""

    task: TaskResponse
    changed: bool

    @classmethod
    def from_view(cls, view: TaskView) -> "TaskActionResponse":
        return cls(task=TaskResponse.from_view(view), changed=view.changed)


class PageInfo(BaseModel):
    total: int = Field(description="Number of matching items across all pages.")
    limit: int
    offset: int


class ScanPage(PageInfo):
    items: list[ScanResponse]


class TaskPage(PageInfo):
    items: list[TaskResponse]
