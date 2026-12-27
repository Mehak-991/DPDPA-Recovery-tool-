"""v1 Scanner Agent communication endpoints (``/api/v1/agent``).

Called by **agents**, authenticated by their mutual-TLS client certificate through the
trusted-proxy boundary (``backend/api/agent_auth.py``). No bearer tokens are read here.
The agent id and tenant come only from the authenticated certificate and the registry;
no endpoint accepts an agent id or tenant id from the client.

The routes are thin wrappers around :class:`AgentGatewayService`, which reuses the
existing task service (state machine, ownership, scan checks, attempt limits, locks
and audit events). The two ``assets`` routes (Day 20) wrap
:class:`~backend.agent_gateway.ingestion.AssetIngestionService`.
"""

import uuid
from typing import Annotated, Any, Literal, Self

from fastapi import APIRouter, Body, Depends, Path, Query
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator
from sqlalchemy.orm import Session, sessionmaker

from backend.agent_gateway import (
    HEARTBEAT_INTERVAL_SECONDS,
    AgentGatewayService,
    AgentStatusView,
    AgentTaskView,
)
from backend.agent_gateway.ingestion import (
    MAX_BATCH_ASSETS,
    MAX_TASK_ASSETS,
    AssetIngestionService,
)
from backend.agent_registry.authentication import AgentPrincipal
from backend.api.agent_auth import get_agent_principal
from backend.api.errors import ErrorResponse
from backend.api.v1.schemas import PageInfo
from backend.common.config import get_settings
from backend.orchestrator.pagination import DEFAULT_PAGE_SIZE, MAX_OFFSET, MAX_PAGE_SIZE
from backend.orchestrator.settlement import ScanSettlementService
from backend.orchestrator.task_service import MAX_LEASE, MIN_LEASE
from backend.store.asset_repository import ASSET_PATH_PATTERN, AssetRecord
from backend.store.database import get_session_factory
from backend.store.models.discovery_staging import MAX_ASSET_PATH_LENGTH
from backend.store.models.enums import (
    AgentOperationalStatus,
    AgentRegistrationStatus,
    AssetType,
    FailureCategory,
    TaskStatus,
    TaskType,
)

API_V1_PREFIX = "/api/v1"
_TASK_ID = "c3a9e2f1-6b4d-4e8a-8f2c-1d0e9b7a6c55"
_TS = "2026-12-20T09:30:00Z"

# --------------------------------------------------------------------------- schemas


class ClaimNextRequest(BaseModel):
    """Optional filters for claiming the next task."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={"examples": [{"task_types": ["sample_data"]}]},
    )

    task_types: list[TaskType] | None = Field(default=None, min_length=1, max_length=5)
    scan_id: uuid.UUID | None = None


class ExtendLeaseRequest(BaseModel):
    """Optional lease length. Without it the configured default lease is used."""

    model_config = ConfigDict(
        extra="forbid", frozen=True, json_schema_extra={"examples": [{"duration_seconds": 600}]}
    )

    duration_seconds: int | None = Field(
        default=None,
        ge=int(MIN_LEASE.total_seconds()),
        le=int(MAX_LEASE.total_seconds()),
        description="New lease length from now, in seconds.",
    )


class TaskStatusUpdateRequest(BaseModel):
    """Report the outcome of a running task. Only ``completed`` and ``failed`` are
    accepted. A failure carries a predefined category and an optional short code, never
    a message."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {"status": "completed"},
                {"status": "failed", "failure_category": "timeout", "failure_code": "57014"},
            ]
        },
    )

    status: Literal["completed", "failed"]
    failure_category: FailureCategory | None = None
    failure_code: str | None = Field(
        default=None, min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.:-]{1,64}$"
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.status == "failed" and self.failure_category is None:
            raise ValueError("failure_category is required when status is failed")
        if self.status == "completed" and (
            self.failure_category is not None or self.failure_code is not None
        ):
            raise ValueError("failure fields are only allowed when status is failed")
        return self


Attempt = Annotated[
    int, Field(ge=1, le=10, description="`attempt_count` from the answer to `start`.")
]


class DiscoveredAsset(BaseModel):
    """Metadata of one asset. Names that could contain personal data must be replaced by
    an opaque reference (`~` and 16 hex digits) before they are sent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    path: str = Field(max_length=MAX_ASSET_PATH_LENGTH, pattern=ASSET_PATH_PATTERN)
    asset_type: Literal["table"]
    size_bytes: int | None = Field(default=None, ge=0, le=2**63 - 1)
    source_modified_at: AwareDatetime | None = None

    def to_record(self) -> AssetRecord:
        return AssetRecord(
            path=self.path,
            asset_type=AssetType(self.asset_type),
            size_bytes=self.size_bytes,
            source_modified_at=self.source_modified_at,
        )


class AssetBatchRequest(BaseModel):
    """One batch of discovered assets, with distinct paths."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "attempt": 1,
                    "assets": [
                        {"path": "public.customers", "asset_type": "table", "size_bytes": 81920}
                    ],
                }
            ]
        },
    )

    attempt: Attempt
    assets: list[DiscoveredAsset] = Field(min_length=1, max_length=MAX_BATCH_ASSETS)

    @model_validator(mode="after")
    def _distinct(self) -> Self:
        if len({a.path for a in self.assets}) != len(self.assets):
            raise ValueError("asset paths must be distinct within a batch")
        return self


class AssetBatchResponse(BaseModel):
    received: int = Field(description="Assets in this batch.")
    staged: int = Field(description="Distinct assets received for this attempt so far.")


class CompleteAssetsRequest(BaseModel):
    """Confirm the complete result of a discovery."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={"examples": [{"attempt": 1, "asset_count": 42, "truncated": False}]},
    )

    attempt: Attempt
    asset_count: int = Field(ge=0, le=MAX_TASK_ASSETS)
    truncated: bool = Field(description="True if the agent stopped at its own limit.")


class CheckInResponse(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "agent_id": "5b7e2f90-3c1d-4a8e-b6f4-9d2c0e1a7b33",
                    "name": "mumbai-dc-scanner-01",
                    "registration_status": "approved",
                    "operational_status": "active",
                    "cert_not_after": "2027-12-01T00:00:00Z",
                    "last_seen_at": _TS,
                    "server_time": _TS,
                    "heartbeat_interval_seconds": HEARTBEAT_INTERVAL_SECONDS,
                }
            ]
        }
    )

    agent_id: uuid.UUID
    name: str
    registration_status: AgentRegistrationStatus
    operational_status: AgentOperationalStatus
    cert_not_after: AwareDatetime
    last_seen_at: AwareDatetime
    server_time: AwareDatetime
    heartbeat_interval_seconds: int

    @classmethod
    def from_view(cls, view: AgentStatusView) -> "CheckInResponse":
        return cls(
            agent_id=view.agent_id,
            name=view.name,
            registration_status=view.registration_status,
            operational_status=view.operational_status,
            cert_not_after=view.cert_not_after,
            last_seen_at=view.last_seen_at,
            server_time=view.server_time,
            heartbeat_interval_seconds=view.heartbeat_interval_seconds,
        )


class HeartbeatResponse(BaseModel):
    model_config = ConfigDict(json_schema_extra={"examples": [{"ack": True, "server_time": _TS}]})

    ack: Literal[True] = True
    server_time: AwareDatetime


class AgentTaskResponse(BaseModel):
    """A task as the agent sees it. ``parameters`` holds the allow-listed values only
    for tasks this agent holds (claimed or running), and is null otherwise."""

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "id": _TASK_ID,
                    "scan_id": "7d0c4a3e-5b8f-4f8e-9a51-2f6d1c9b0e11",
                    "source_id": "1f4b2c6d-8e9a-4b3c-9d7e-5a6b7c8d9e0f",
                    "source_type": "postgresql",
                    "task_type": "sample_data",
                    "status": "claimed",
                    "priority": 80,
                    "attempt_count": 0,
                    "max_attempts": 3,
                    "retry_eligible": False,
                    "held": True,
                    "reserved": False,
                    "created_at": _TS,
                    "updated_at": _TS,
                    "claimed_at": _TS,
                    "started_at": None,
                    "completed_at": None,
                    "next_retry_at": None,
                    "lease_expires_at": "2026-12-20T09:35:00Z",
                    "failure_category": None,
                    "failure_code": None,
                    "parameter_keys": ["asset_refs", "max_rows"],
                    "parameters": {"asset_refs": ["public.customers"], "max_rows": 1000},
                }
            ]
        }
    )

    id: uuid.UUID
    scan_id: uuid.UUID
    source_id: uuid.UUID
    source_type: str
    task_type: TaskType
    status: TaskStatus
    priority: int
    attempt_count: int
    max_attempts: int
    retry_eligible: bool
    held: bool = Field(description="Claimed or running by this agent.")
    reserved: bool = Field(description="Pending and reserved for this agent.")
    created_at: AwareDatetime
    updated_at: AwareDatetime
    claimed_at: AwareDatetime | None
    started_at: AwareDatetime | None
    completed_at: AwareDatetime | None
    next_retry_at: AwareDatetime | None
    lease_expires_at: AwareDatetime | None = Field(
        description="End of the holder's lease (claimed or running tasks only)."
    )
    failure_category: FailureCategory | None
    failure_code: str | None
    parameter_keys: list[str]
    parameters: dict[str, Any] | None = Field(
        description="Allow-listed parameter values; only for tasks this agent holds."
    )

    @classmethod
    def from_view(cls, view: AgentTaskView) -> "AgentTaskResponse":
        task = view.task
        return cls(
            id=task.task_id,
            scan_id=task.scan_id,
            source_id=view.source_id,
            source_type=view.source_type,
            task_type=task.task_type,
            status=task.status,
            priority=task.priority,
            attempt_count=task.attempt_count,
            max_attempts=task.max_attempts,
            retry_eligible=task.retry_eligible,
            held=view.held,
            reserved=view.reserved,
            created_at=task.created_at,
            updated_at=task.updated_at,
            claimed_at=task.claimed_at,
            started_at=task.started_at,
            completed_at=task.completed_at,
            next_retry_at=task.next_retry_at,
            lease_expires_at=task.lease_expires_at,
            failure_category=task.failure_category,
            failure_code=task.failure_code,
            parameter_keys=sorted(task.parameters),
            parameters=dict(view.parameters) if view.parameters is not None else None,
        )


class AgentTaskPage(PageInfo):
    items: list[AgentTaskResponse]


class AgentTaskActionResponse(BaseModel):
    """Result of a task operation. ``changed`` is false for an idempotent repeat."""

    task: AgentTaskResponse
    changed: bool

    @classmethod
    def from_view(cls, view: AgentTaskView) -> "AgentTaskActionResponse":
        return cls(task=AgentTaskResponse.from_view(view), changed=view.task.changed)


class ClaimNextResponse(BaseModel):
    """The claimed task, or ``null`` when nothing is claimable right now."""

    task: AgentTaskResponse | None


# --------------------------------------------------------------------------- routes


def get_agent_gateway(
    session_factory: Annotated[sessionmaker[Session], Depends(get_session_factory)],
) -> AgentGatewayService:
    return AgentGatewayService.from_settings(session_factory, get_settings())


def get_asset_ingestion(
    session_factory: Annotated[sessionmaker[Session], Depends(get_session_factory)],
    gateway: Annotated[AgentGatewayService, Depends(get_agent_gateway)],
) -> AssetIngestionService:
    return AssetIngestionService(gateway, ScanSettlementService(session_factory))


Agent = Annotated[AgentPrincipal, Depends(get_agent_principal)]
Gateway = Annotated[AgentGatewayService, Depends(get_agent_gateway)]
Ingestion = Annotated[AssetIngestionService, Depends(get_asset_ingestion)]
TaskId = Annotated[uuid.UUID, Path(description="Task id (UUID).")]


def _errors(*codes: int) -> dict[int | str, dict[str, Any]]:
    descriptions = {
        400: "Invalid request values.",
        401: "Agent authentication failed (untrusted peer, missing or unverified "
        "certificate, unknown, inactive or revoked agent). Always the same answer.",
        404: "Not found, or not visible to this agent.",
        409: "The task transition is not allowed (state, ownership, scan status, attempts, "
        "or `task_lease_expired`).",
        413: "The request body is over 1 MiB.",
        422: "Request validation failed.",
        503: "Temporarily unavailable, or agent authentication not configured.",
    }
    return {c: {"model": ErrorResponse, "description": descriptions[c]} for c in codes}


router = APIRouter(prefix=f"{API_V1_PREFIX}/agent", tags=["agent communication"])


@router.post(
    "/check-in",
    response_model=CheckInResponse,
    summary="Agent check-in",
    description=(
        "Announce the agent to the Core (for example at start-up). Records server time as "
        "`last_seen_at`, writes an `agent.checked_in` audit event and returns the agent's "
        "status. No request body."
    ),
    responses=_errors(401, 503),
)
def check_in(agent: Agent, gateway: Gateway) -> CheckInResponse:
    return CheckInResponse.from_view(gateway.check_in(agent))


@router.post(
    "/heartbeat",
    response_model=HeartbeatResponse,
    summary="Agent heartbeat",
    description=(
        "Liveness signal. Records server time as `last_seen_at` (the client cannot "
        "supply a time or status). Audited at most once per 15 minutes. No request body."
    ),
    responses=_errors(401, 503),
)
def heartbeat(agent: Agent, gateway: Gateway) -> HeartbeatResponse:
    return HeartbeatResponse(server_time=gateway.heartbeat(agent).server_time)


@router.get(
    "/tasks",
    response_model=AgentTaskPage,
    summary="List this agent's tasks",
    description=(
        "Tasks reserved for, claimed by or running on this agent (default statuses: "
        "pending, claimed, running). With `include_available=true`, also the tenant's "
        "unassigned claimable tasks. Highest priority first. Not audited."
    ),
    responses=_errors(401, 422, 503),
)
def list_tasks(
    agent: Agent,
    gateway: Gateway,
    status_filter: Annotated[list[TaskStatus] | None, Query(alias="status")] = None,
    task_type: Annotated[list[TaskType] | None, Query()] = None,
    include_available: bool = False,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = DEFAULT_PAGE_SIZE,
    offset: Annotated[int, Query(ge=0, le=MAX_OFFSET)] = 0,
) -> AgentTaskPage:
    page = gateway.list_tasks(
        agent,
        statuses=status_filter,
        task_types=task_type,
        include_available=include_available,
        limit=limit,
        offset=offset,
    )
    return AgentTaskPage(
        items=[AgentTaskResponse.from_view(v) for v in page.items],
        total=page.total,
        limit=page.limit,
        offset=page.offset,
    )


@router.post(
    "/tasks/claim-next",
    response_model=ClaimNextResponse,
    summary="Claim the next task",
    description=(
        "Atomically claim the highest-priority task reserved for this agent or available "
        "in its tenant (`SKIP LOCKED`: concurrent agents never get the same task). "
        "Returns `task: null` when there is none."
    ),
    responses=_errors(401, 422, 503),
)
def claim_next(
    agent: Agent,
    gateway: Gateway,
    body: Annotated[ClaimNextRequest | None, Body()] = None,
) -> ClaimNextResponse:
    filters = body or ClaimNextRequest()
    view = gateway.claim_next(agent, task_types=filters.task_types, scan_id=filters.scan_id)
    return ClaimNextResponse(task=AgentTaskResponse.from_view(view) if view else None)


@router.get(
    "/tasks/{task_id}",
    response_model=AgentTaskResponse,
    summary="Get one task",
    description="A task this agent may see. Any other task is reported as `404`.",
    responses=_errors(401, 404, 422, 503),
)
def get_task(task_id: TaskId, agent: Agent, gateway: Gateway) -> AgentTaskResponse:
    return AgentTaskResponse.from_view(gateway.get_task(agent, task_id))


@router.post(
    "/tasks/{task_id}/claim",
    response_model=AgentTaskActionResponse,
    summary="Claim (acknowledge) a task",
    description=(
        "`pending → claimed` for a task reserved for this agent or available in its "
        "tenant. The scan must be open. Grants a lease (`lease_expires_at`). Repeating it "
        "is a no-op. Claimed by another agent: `409 task_already_claimed`."
    ),
    responses=_errors(401, 404, 409, 422, 503),
)
def claim_task(task_id: TaskId, agent: Agent, gateway: Gateway) -> AgentTaskActionResponse:
    return AgentTaskActionResponse.from_view(gateway.claim(agent, task_id))


@router.post(
    "/tasks/{task_id}/start",
    response_model=AgentTaskActionResponse,
    summary="Confirm the start of a task",
    description=(
        "`claimed → running` for a task this agent holds. The scan must be running; "
        "consumes one attempt (`409 task_retry_limit_reached` when none are left) and "
        "renews the lease. After the lease expired: `409 task_lease_expired`."
    ),
    responses=_errors(401, 404, 409, 422, 503),
)
def start_task(task_id: TaskId, agent: Agent, gateway: Gateway) -> AgentTaskActionResponse:
    return AgentTaskActionResponse.from_view(gateway.start(agent, task_id))


@router.post(
    "/tasks/{task_id}/release",
    response_model=AgentTaskActionResponse,
    summary="Release a claimed task",
    description=(
        "`claimed → pending`: give the task back without using an attempt. Still allowed "
        "after the lease expired."
    ),
    responses=_errors(401, 404, 409, 422, 503),
)
def release_task(task_id: TaskId, agent: Agent, gateway: Gateway) -> AgentTaskActionResponse:
    return AgentTaskActionResponse.from_view(gateway.release(agent, task_id))


@router.post(
    "/tasks/{task_id}/lease",
    response_model=AgentTaskActionResponse,
    summary="Extend a task lease",
    description=(
        "Extend this agent's lease on a claimed or running task to now + "
        "`duration_seconds` (default: the configured lease; 60-3600). The lease never "
        "moves backwards (`changed: false` if it would). Only the holder may extend, and "
        "only before the lease expires (`409 task_lease_expired`). Audited as "
        "`task.lease_extended`. Heartbeats do not extend leases."
    ),
    responses=_errors(401, 404, 409, 422, 503),
)
def extend_lease(
    task_id: TaskId,
    agent: Agent,
    gateway: Gateway,
    body: Annotated[ExtendLeaseRequest | None, Body()] = None,
) -> AgentTaskActionResponse:
    duration = body.duration_seconds if body else None
    return AgentTaskActionResponse.from_view(
        gateway.extend_lease(agent, task_id, duration=duration)
    )


@router.post(
    "/tasks/{task_id}/status",
    response_model=AgentTaskActionResponse,
    summary="Report a task's outcome",
    description=(
        "`running → completed` or `running → failed` for a task this agent runs. The "
        "scan must still be running. A failure carries a predefined `failure_category` "
        "and an optional short `failure_code`; free text is rejected. Repeating the same "
        "report is a no-op. After the lease expired: `409 task_lease_expired`."
    ),
    responses=_errors(400, 401, 404, 409, 422, 503),
)
def report_status(
    task_id: TaskId, body: TaskStatusUpdateRequest, agent: Agent, gateway: Gateway
) -> AgentTaskActionResponse:
    if body.status == "completed":
        view = gateway.complete(agent, task_id)
    else:
        assert body.failure_category is not None  # noqa: S101 - enforced by the model
        view = gateway.fail(
            agent, task_id, category=body.failure_category, failure_code=body.failure_code
        )
    return AgentTaskActionResponse.from_view(view)


@router.post(
    "/tasks/{task_id}/assets",
    response_model=AssetBatchResponse,
    summary="Upload discovered assets",
    description=(
        "Upload a batch (1-500) of asset metadata for a running `discover_assets` task "
        "this agent holds, on a PostgreSQL or MySQL source. The batch is only staged: the "
        "inventory changes when `assets/complete` is accepted. Repeating a batch is safe. "
        "`409`: `stale_attempt`, `asset_limit_exceeded` (100,000 per task), "
        "`results_not_accepted`, `task_lease_expired`, or the task or scan is not running."
    ),
    responses=_errors(400, 401, 404, 409, 413, 422, 503),
)
def upload_assets(
    task_id: TaskId, body: AssetBatchRequest, agent: Agent, ingestion: Ingestion
) -> AssetBatchResponse:
    receipt = ingestion.store_batch(
        agent, task_id, attempt=body.attempt, assets=[a.to_record() for a in body.assets]
    )
    return AssetBatchResponse(received=receipt.received, staged=receipt.staged)


@router.post(
    "/tasks/{task_id}/assets/complete",
    response_model=AgentTaskActionResponse,
    summary="Complete a discovery with its assets",
    description=(
        "Accept the uploaded assets as the source's inventory and complete the task, in one "
        "transaction. Replaces `status: completed` for `discover_assets` tasks. "
        "`asset_count` must equal the number of assets received "
        "(`409 asset_count_mismatch`). The scan completes when all its tasks have. "
        "Repeating the same request answers `changed: false`."
    ),
    responses=_errors(400, 401, 404, 409, 413, 422, 503),
)
def complete_assets(
    task_id: TaskId, body: CompleteAssetsRequest, agent: Agent, ingestion: Ingestion
) -> AgentTaskActionResponse:
    view = ingestion.complete(
        agent,
        task_id,
        attempt=body.attempt,
        asset_count=body.asset_count,
        truncated=body.truncated,
    )
    return AgentTaskActionResponse.from_view(view)
