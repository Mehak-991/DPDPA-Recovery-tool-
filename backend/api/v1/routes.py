"""v1 scan and task management endpoints (``/api/v1``).

The routes are thin. Each one authenticates the caller, then calls the existing
orchestrator services or the Day 10 coordinator with the tenant from the access token,
and converts the result into a response model. There is no business logic and no
repository access here.

Tenant isolation: the services filter every query by ``tenant_id``, so another tenant's
scan or task is reported as ``404`` (it is indistinguishable from a missing one).
"""

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Path, Query, Response, status
from sqlalchemy.orm import Session, sessionmaker

from backend.agent_gateway import assign_task_to_agent
from backend.api.auth import (
    SCOPE_SCANS_READ,
    SCOPE_SCANS_WRITE,
    SCOPE_TASKS_READ,
    SCOPE_TASKS_WRITE,
    Principal,
    require_scope,
)
from backend.api.errors import ErrorResponse
from backend.api.v1.schemas import (
    AssignTaskRequest,
    CreateScanRequest,
    ScanCancelledResponse,
    ScanCreatedResponse,
    ScanPage,
    ScanResponse,
    ScanStartedResponse,
    TaskActionResponse,
    TaskPage,
    TaskResponse,
)
from backend.orchestrator.coordinator import ScanTaskCoordinator
from backend.orchestrator.pagination import DEFAULT_PAGE_SIZE, MAX_OFFSET, MAX_PAGE_SIZE
from backend.store.database import get_session_factory
from backend.store.models.enums import ScanStatus, TaskStatus, TaskType

API_V1_PREFIX = "/api/v1"


def get_coordinator(
    session_factory: Annotated[sessionmaker[Session], Depends(get_session_factory)],
) -> ScanTaskCoordinator:
    return ScanTaskCoordinator(session_factory)


Coordinator = Annotated[ScanTaskCoordinator, Depends(get_coordinator)]
ScansReader = Annotated[Principal, Depends(require_scope(SCOPE_SCANS_READ))]
ScansWriter = Annotated[Principal, Depends(require_scope(SCOPE_SCANS_WRITE))]
TasksReader = Annotated[Principal, Depends(require_scope(SCOPE_TASKS_READ))]
TasksWriter = Annotated[Principal, Depends(require_scope(SCOPE_TASKS_WRITE))]
ScanId = Annotated[uuid.UUID, Path(description="Scan id (UUID).")]
TaskId = Annotated[uuid.UUID, Path(description="Task id (UUID).")]
Limit = Annotated[
    int,
    Query(ge=1, le=MAX_PAGE_SIZE, description=f"Page size, 1-{MAX_PAGE_SIZE}."),
]
Offset = Annotated[int, Query(ge=0, le=MAX_OFFSET, description=f"Items to skip, 0-{MAX_OFFSET}.")]


def _errors(*codes: int) -> dict[int | str, dict[str, Any]]:
    descriptions = {
        400: "Invalid request (for example an unknown or inaccessible data source).",
        401: "Missing, invalid or expired access token.",
        403: "Authenticated, but the token lacks the required scope or tenant.",
        404: "Not found, or not accessible to the caller's tenant.",
        409: "The lifecycle transition is not allowed in the current state.",
        422: "Request validation failed (bad UUID, enum value, field or bounds).",
        503: "Temporarily unavailable (database busy or authentication not configured).",
    }
    return {c: {"model": ErrorResponse, "description": descriptions[c]} for c in codes}


router = APIRouter(prefix=API_V1_PREFIX)

# --------------------------------------------------------------------------- scans


@router.post(
    "/scans",
    tags=["scans"],
    status_code=status.HTTP_201_CREATED,
    response_model=ScanCreatedResponse,
    summary="Create a scan",
    description=(
        "Create a `pending` scan of one of the tenant's data sources together with its "
        "initial `discover_assets` task, in one transaction. The tenant comes from the "
        "access token. Requires `scans:write`."
    ),
    responses=_errors(400, 401, 403, 422, 503),
)
def create_scan(
    body: CreateScanRequest, principal: ScansWriter, coord: Coordinator, response: Response
) -> ScanCreatedResponse:
    result = coord.create_scan(
        tenant_id=principal.tenant_id, source_id=body.source_id, actor=principal.actor
    )
    response.headers["Location"] = f"{API_V1_PREFIX}/scans/{result.scan.scan_id}"
    return ScanCreatedResponse.from_view(result)


@router.get(
    "/scans",
    tags=["scans"],
    response_model=ScanPage,
    summary="List scans",
    description=(
        "Scans of the caller's tenant, newest first (`created_at` desc, then `id` desc). "
        "Filter by one or more `status` values (repeat the parameter) and/or `source_id`. "
        "Paginate with `limit`/`offset`; `total` counts all matches. Requires `scans:read`."
    ),
    responses=_errors(401, 403, 422, 503),
)
def list_scans(
    principal: ScansReader,
    coord: Coordinator,
    status_filter: Annotated[
        list[ScanStatus] | None,
        Query(alias="status", description="Only scans in these statuses."),
    ] = None,
    source_id: Annotated[
        uuid.UUID | None, Query(description="Only scans of this data source.")
    ] = None,
    limit: Limit = DEFAULT_PAGE_SIZE,
    offset: Offset = 0,
) -> ScanPage:
    page = coord.scans.list_scans(
        tenant_id=principal.tenant_id,
        statuses=status_filter,
        source_id=source_id,
        limit=limit,
        offset=offset,
    )
    return ScanPage(
        items=[ScanResponse.from_view(v) for v in page.items],
        total=page.total,
        limit=page.limit,
        offset=page.offset,
    )


@router.get(
    "/scans/{scan_id}",
    tags=["scans"],
    response_model=ScanResponse,
    summary="Get a scan",
    description="Scan details and lifecycle status. Requires `scans:read`.",
    responses=_errors(401, 403, 404, 422, 503),
)
def get_scan(scan_id: ScanId, principal: ScansReader, coord: Coordinator) -> ScanResponse:
    return ScanResponse.from_view(
        coord.scans.get_scan_status(scan_id, tenant_id=principal.tenant_id)
    )


@router.post(
    "/scans/{scan_id}/start",
    tags=["scans"],
    response_model=ScanStartedResponse,
    summary="Start a scan",
    description=(
        "`pending → running`, making sure the scan's initial tasks exist, in one "
        "transaction (Day 10 coordinator). Agents can start and complete tasks only of a "
        "running scan. Starting a running scan answers `409 scan_already_running`; a "
        "finished scan answers `409`. Requires `scans:write`."
    ),
    responses=_errors(401, 403, 404, 409, 422, 503),
)
def start_scan(scan_id: ScanId, principal: ScansWriter, coord: Coordinator) -> ScanStartedResponse:
    result = coord.start_scan(scan_id, tenant_id=principal.tenant_id, actor=principal.actor)
    return ScanStartedResponse.from_view(result)


@router.post(
    "/scans/{scan_id}/cancel",
    tags=["scans"],
    response_model=ScanCancelledResponse,
    summary="Cancel a scan",
    description=(
        "Cancel a pending or running scan and, in the same transaction, its pending, "
        "claimed and running tasks. Completed, failed and cancelled tasks are not "
        "touched. Repeating the call is safe (`changed: false`). A completed or failed "
        "scan cannot be cancelled (`409`). Requires `scans:write`."
    ),
    responses=_errors(401, 403, 404, 409, 422, 503),
)
def cancel_scan(
    scan_id: ScanId, principal: ScansWriter, coord: Coordinator
) -> ScanCancelledResponse:
    result = coord.cancel_scan(scan_id, tenant_id=principal.tenant_id, actor=principal.actor)
    return ScanCancelledResponse.from_view(result)


# --------------------------------------------------------------------------- tasks


@router.get(
    "/scans/{scan_id}/tasks",
    tags=["tasks"],
    response_model=TaskPage,
    summary="List a scan's tasks",
    description=(
        "Tasks of one scan of the caller's tenant, highest priority first (then "
        "`created_at`, `id`). Filter by one or more `status` and `task_type` values "
        "(repeat the parameter). Parameter values are never returned, only their keys. "
        "Requires `tasks:read`."
    ),
    responses=_errors(401, 403, 404, 422, 503),
)
def list_scan_tasks(
    scan_id: ScanId,
    principal: TasksReader,
    coord: Coordinator,
    status_filter: Annotated[
        list[TaskStatus] | None,
        Query(alias="status", description="Only tasks in these statuses."),
    ] = None,
    task_type: Annotated[
        list[TaskType] | None, Query(description="Only tasks of these types.")
    ] = None,
    limit: Limit = DEFAULT_PAGE_SIZE,
    offset: Offset = 0,
) -> TaskPage:
    page = coord.tasks.page_scan_tasks(
        scan_id,
        tenant_id=principal.tenant_id,
        statuses=status_filter,
        task_types=task_type,
        limit=limit,
        offset=offset,
    )
    return TaskPage(
        items=[TaskResponse.from_view(v) for v in page.items],
        total=page.total,
        limit=page.limit,
        offset=page.offset,
    )


@router.get(
    "/tasks/{task_id}",
    tags=["tasks"],
    response_model=TaskResponse,
    summary="Get a task",
    description="Safe task metadata. Requires `tasks:read`.",
    responses=_errors(401, 403, 404, 422, 503),
)
def get_task(task_id: TaskId, principal: TasksReader, coord: Coordinator) -> TaskResponse:
    return TaskResponse.from_view(coord.tasks.get_task(task_id, tenant_id=principal.tenant_id))


@router.post(
    "/tasks/{task_id}/assign",
    tags=["tasks"],
    response_model=TaskActionResponse,
    summary="Assign a task to an agent",
    description=(
        "Reserve a `pending` task for one registered agent, so that only this agent may "
        "claim it. `agent_id` must be an approved, non-revoked agent of the caller's "
        "tenant, otherwise `400 agent_not_assignable`. Assigning it again to the same "
        "agent is a no-op (`changed: false`). Tasks that are not pending answer `409`. "
        "The agent is not contacted. Requires `tasks:write`."
    ),
    responses=_errors(400, 401, 403, 404, 409, 422, 503),
)
def assign_task(
    task_id: TaskId, body: AssignTaskRequest, principal: TasksWriter, coord: Coordinator
) -> TaskActionResponse:
    view = assign_task_to_agent(
        coord.tasks,
        task_id,
        tenant_id=principal.tenant_id,
        agent_id=body.agent_id,
        actor=principal.actor,
    )
    return TaskActionResponse.from_view(view)


@router.post(
    "/tasks/{task_id}/cancel",
    tags=["tasks"],
    response_model=TaskActionResponse,
    summary="Cancel a task",
    description=(
        "Cancel a pending, claimed or running task. Repeating it is safe "
        "(`changed: false`). Completed or failed tasks answer `409`. Requires "
        "`tasks:write`."
    ),
    responses=_errors(401, 403, 404, 409, 422, 503),
)
def cancel_task(task_id: TaskId, principal: TasksWriter, coord: Coordinator) -> TaskActionResponse:
    view = coord.tasks.cancel_task(task_id, tenant_id=principal.tenant_id, actor=principal.actor)
    return TaskActionResponse.from_view(view)
