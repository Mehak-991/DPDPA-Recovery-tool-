"""Top-level service routes (root and health)."""

from typing import Any

from fastapi import APIRouter

from backend import __version__
from backend.common.config import get_settings

router = APIRouter(tags=["system"])


@router.get("/")
def root() -> dict[str, Any]:
    settings = get_settings()
    return {"name": settings.app_name, "version": __version__, "docs": "/docs"}


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
