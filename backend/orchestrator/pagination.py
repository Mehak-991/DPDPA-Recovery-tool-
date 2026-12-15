"""Bounded limit/offset pagination shared by the orchestrator list queries."""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from backend.orchestrator.errors import OrchestratorError

DEFAULT_PAGE_SIZE: Final = 50
MAX_PAGE_SIZE: Final = 100
MAX_OFFSET: Final = 10_000


class InvalidPageError(OrchestratorError, ValueError):
    """``limit`` or ``offset`` is outside the allowed bounds."""

    code = "invalid_page"


def check_page(limit: int, offset: int) -> tuple[int, int]:
    """Validate the bounds (booleans are not integers here)."""
    for name, value, low, high in (
        ("limit", limit, 1, MAX_PAGE_SIZE),
        ("offset", offset, 0, MAX_OFFSET),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise InvalidPageError(f"{name} must be an integer between {low} and {high}")
    return limit, offset


@dataclass(frozen=True, slots=True)
class Page[T]:
    """One page of results plus the total number of matching rows."""

    items: Sequence[T]
    total: int
    limit: int
    offset: int
