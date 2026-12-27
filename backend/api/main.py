"""FastAPI application entry point for the Central Discovery Core.

Development:  uv run uvicorn backend.api.main:app --reload
Production:   python -m backend.api   (see backend/api/__main__.py)

In production (``APP_ENV=production``) the application refuses to be created with an
incomplete or unsafe configuration, and serves neither ``/docs`` nor ``/openapi.json``.
"""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Final

from fastapi import FastAPI

from backend import __version__
from backend.api.agent_auth import AgentMtlsConfig
from backend.api.auth import TokenVerifier
from backend.api.errors import install_error_handling
from backend.api.limits import BodySizeLimitMiddleware
from backend.api.routes import router
from backend.api.v1.agent_channel import router as agent_channel_router
from backend.api.v1.agents import router as agents_router
from backend.api.v1.assets import router as assets_router
from backend.api.v1.routes import router as v1_router
from backend.common.config import Settings, get_settings
from backend.common.observability import configure_logging
from backend.common.production import UnsafeConfigurationError, database_tls_is_unverified

logger = logging.getLogger(__name__)

SERVICE: Final = "core-api"


def configure_api_logging(settings: Settings) -> None:
    """Send the application's and uvicorn's logs through one ``LOG_FORMAT`` handler at
    ``LOG_LEVEL``. Safe to call twice."""
    configure_logging(settings.log_format, service=SERVICE, level=settings.log_level)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        server_logger = logging.getLogger(name)
        server_logger.handlers.clear()
        server_logger.propagate = True
        server_logger.setLevel(logging.NOTSET)


def _require_production_settings(settings: Settings) -> None:
    """What the API needs beyond the rules every Core process enforces. Without these it
    would start but reject every caller."""
    problems = []
    if not settings.database_url:
        problems.append("DATABASE_URL is required")
    try:
        TokenVerifier(settings)
    except ValueError:
        problems.append(
            "AUTH_ISSUER, AUTH_AUDIENCE and AUTH_JWKS_URL (or AUTH_PUBLIC_KEY) are required, "
            "with asymmetric AUTH_ALGORITHMS"
        )
    try:
        AgentMtlsConfig.from_settings(settings)
    except ValueError:
        problems.append("AGENT_MTLS_CERT_HEADER and AGENT_MTLS_VERIFY_HEADER are invalid")
    if problems:
        raise UnsafeConfigurationError(problems)


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    configure_api_logging(settings)
    if not settings.is_production:
        logger.warning("APP_ENV is not production: strict checks are off and API docs are public")
    else:
        if not settings.agent_mtls_trusted_proxies:
            logger.warning("AGENT_MTLS_TRUSTED_PROXIES is not set: agent endpoints answer 503")
        if settings.database_url and database_tls_is_unverified(settings.database_url):
            logger.warning("DATABASE_URL does not verify the server; prefer sslmode=verify-full")
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    if settings.is_production:
        _require_production_settings(settings)
    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        description="Central Discovery Core API for the DPDPA Data Discovery Tool.",
        debug=settings.debug,
        lifespan=_lifespan,
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None if settings.is_production else "/redoc",
        openapi_url=None if settings.is_production else "/openapi.json",
    )
    app.add_middleware(BodySizeLimitMiddleware)  # inside the request-id middleware
    install_error_handling(app)
    app.include_router(router)
    app.include_router(v1_router)
    app.include_router(agents_router)
    app.include_router(assets_router)
    app.include_router(agent_channel_router)
    return app


app = create_app()
