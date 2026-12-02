"""FastAPI application entry point for the Central Discovery Core.

Run with:  uv run uvicorn backend.api.main:app --reload
"""

from fastapi import FastAPI

from backend import __version__
from backend.api.routes import router
from backend.common.config import get_settings


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        description="Central Discovery Core API for the DPDPA Data Discovery Tool.",
        debug=settings.debug,
    )
    app.include_router(router)
    return app


app = create_app()
