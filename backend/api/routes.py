"""Top-level service routes: root, health and readiness (no authentication)."""

from typing import Annotated, Any, Final

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse

from backend import __version__
from backend.api.health import DatabaseProbe, get_database_probe
from backend.common.config import get_settings

router = APIRouter(tags=["system"])

Probe = Annotated[DatabaseProbe, Depends(get_database_probe)]
_NO_STORE: Final = {"Cache-Control": "no-store"}


@router.get("/")
def root() -> dict[str, Any]:
    settings = get_settings()
    body: dict[str, Any] = {"name": settings.app_name, "version": __version__}
    if not settings.is_production:  # the docs are not served in production
        body["docs"] = "/docs"
    return body


@router.get("/health", responses={503: {"description": "The database is unavailable"}})
def health(probe: Probe) -> JSONResponse:
    """The service can work: the process answers and the database is reachable."""
    if probe.check().reachable:
        return JSONResponse({"status": "ok"}, headers=_NO_STORE)
    return JSONResponse({"status": "unavailable"}, status_code=503, headers=_NO_STORE)


@router.get("/ready", responses={503: {"description": "Do not send traffic to this instance"}})
def ready(probe: Probe) -> JSONResponse:
    """The instance may receive traffic: database reachable and schema at this code's
    revision. For load balancers and deployment checks."""
    status = probe.check()
    return JSONResponse(
        {
            "status": "ready" if status.ready else "not_ready",
            "checks": {"database": status.database, "schema": status.schema},
        },
        status_code=200 if status.ready else 503,
        headers=_NO_STORE,
    )
