"""v1 asset inventory (``/api/v1/data-sources/{source_id}/assets``), read-only, for human
operators with the ``assets:read`` scope.

The tenant comes only from the verified token. A data source of another tenant is answered
exactly like one that does not exist. Assets are written only by Scanner Agents, through
``/api/v1/agent``.
"""

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Path, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session, sessionmaker

from backend.api.auth import SCOPE_ASSETS_READ, Principal, require_scope
from backend.api.errors import ApiError, ErrorResponse
from backend.api.v1.schemas import UtcDatetime
from backend.orchestrator.task_service import ScanTaskService
from backend.store import asset_repository
from backend.store.asset_repository import ASSET_PATH_PATTERN, LatestInventory
from backend.store.database import get_session_factory
from backend.store.models import AssetType, DataAsset
from backend.store.models.discovery_staging import MAX_ASSET_PATH_LENGTH

API_V1_PREFIX = "/api/v1"
DEFAULT_ASSET_PAGE = 100
MAX_ASSET_PAGE = 500
_TS = "2026-12-27T09:30:00Z"


class AssetResponse(BaseModel):
    """One asset. ``path`` contains only names the agent considered safe: a part such as
    ``~1f0c9a7b22d4e6f8`` is an opaque reference to a name it did not send."""

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "id": "0b8f6f0e-7a52-4a43-9a51-1c2d3e4f5a6b",
                    "path": "public.customers",
                    "asset_type": "table",
                    "size_bytes": 81920,
                    "source_modified_at": None,
                    "first_recorded_at": _TS,
                    "last_seen_at": _TS,
                    "missing_since": None,
                }
            ]
        }
    )

    id: uuid.UUID
    path: str
    asset_type: AssetType
    size_bytes: int | None
    source_modified_at: UtcDatetime | None
    first_recorded_at: UtcDatetime
    last_seen_at: UtcDatetime | None
    missing_since: UtcDatetime | None = Field(
        description="Set when a later complete discovery no longer listed the asset."
    )

    @classmethod
    def from_row(cls, row: DataAsset) -> "AssetResponse":
        return cls(
            id=row.id,
            path=row.path,
            asset_type=row.asset_type,
            size_bytes=row.size_bytes,
            source_modified_at=row.source_modified_at,
            first_recorded_at=row.created_at,
            last_seen_at=row.last_seen_at,
            missing_since=row.missing_since,
        )


class LatestInventoryResponse(BaseModel):
    """The latest accepted discovery. ``truncated``: the source has more assets than the
    agent was allowed to list."""

    scan_id: uuid.UUID
    completed_at: UtcDatetime
    asset_count: int
    truncated: bool

    @classmethod
    def from_view(cls, view: LatestInventory) -> "LatestInventoryResponse":
        return cls(
            scan_id=view.scan_id,
            completed_at=view.completed_at,
            asset_count=view.asset_count,
            truncated=view.truncated,
        )


class AssetPage(BaseModel):
    items: list[AssetResponse]
    total: int = Field(description="Number of matching assets across all pages.")
    limit: int
    next_after: str | None = Field(
        description="Pass as `after` to get the next page; null on the last page."
    )
    latest_inventory: LatestInventoryResponse | None = Field(
        description="Null until a discovery of this source was accepted."
    )


AssetsReader = Annotated[Principal, Depends(require_scope(SCOPE_ASSETS_READ))]
SessionFactory = Annotated[sessionmaker[Session], Depends(get_session_factory)]

_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Missing, invalid or expired access token."},
    403: {"model": ErrorResponse, "description": "Missing scope or tenant."},
    404: {"model": ErrorResponse, "description": "Not found, or not accessible to the tenant."},
    422: {"model": ErrorResponse, "description": "Request validation failed."},
    503: {"model": ErrorResponse, "description": "Temporarily unavailable."},
}

router = APIRouter(prefix=f"{API_V1_PREFIX}/data-sources", tags=["assets"])


@router.get(
    "/{source_id}/assets",
    response_model=AssetPage,
    summary="List a data source's assets",
    description=(
        "The recorded inventory in path order. Assets that disappeared are left out unless "
        "`include_missing=true`. Requires `assets:read`. Not audited."
    ),
    responses=_ERRORS,
)
def list_assets(
    source_id: Annotated[uuid.UUID, Path(description="Data source id (UUID).")],
    principal: AssetsReader,
    session_factory: SessionFactory,
    include_missing: bool = False,
    limit: Annotated[int, Query(ge=1, le=MAX_ASSET_PAGE)] = DEFAULT_ASSET_PAGE,
    after: Annotated[
        str | None,
        Query(
            max_length=MAX_ASSET_PATH_LENGTH,
            pattern=ASSET_PATH_PATTERN,
            description="`next_after` of the previous page.",
        ),
    ] = None,
) -> AssetPage:
    with ScanTaskService(session_factory)._transaction(principal.tenant_id) as session:
        if asset_repository.get_source(session, source_id, principal.tenant_id) is None:
            raise ApiError(
                status.HTTP_404_NOT_FOUND, "data_source_not_found", "Data source not found"
            )
        rows, total = asset_repository.page_assets(
            session,
            source_id,
            principal.tenant_id,
            include_missing=include_missing,
            after=after,
            limit=limit + 1,
        )
        latest = asset_repository.latest_inventory(session, source_id, principal.tenant_id)
        items = [AssetResponse.from_row(row) for row in rows[:limit]]
    return AssetPage(
        items=items,
        total=total,
        limit=limit,
        next_after=items[-1].path if len(rows) > limit else None,
        latest_inventory=LatestInventoryResponse.from_view(latest) if latest else None,
    )
