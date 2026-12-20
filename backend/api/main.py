"""FastAPI application entry point for the Central Discovery Core.

Run with:  uv run uvicorn backend.api.main:app --reload
"""

from fastapi import FastAPI

from backend import __version__
from backend.api.errors import install_error_handling
from backend.api.routes import router
from backend.api.v1.agent_channel import router as agent_channel_router
from backend.api.v1.agents import router as agents_router
from backend.api.v1.routes import router as v1_router
from backend.common.config import get_settings


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        description="Central Discovery Core API for the DPDPA Data Discovery Tool.",
        debug=settings.debug,
    )
    install_error_handling(app)
    app.include_router(router)
    app.include_router(v1_router)
    app.include_router(agents_router)
    app.include_router(agent_channel_router)
    return app


app = create_app()
