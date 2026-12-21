"""Runtime error types and the failure vocabulary reported to the Core.

Every message is safe to log: no credential, connection string, host, user, object key,
sampled value or raw third-party exception text. Third-party exceptions are never
chained (``raise ... from None``); only their class name is kept (``cause_type``).
"""

import re
from typing import Final

# Mirrors the Core's ``FailureCategory`` (backend/store/models/enums.py). The agent does
# not import backend code; a unit test keeps the two lists in step.
FAILURE_CATEGORIES: Final = frozenset(
    {
        "configuration",
        "connection",
        "authentication",
        "authorization",
        "not_found",
        "asset_discovery",
        "schema_discovery",
        "sampling",
        "unsupported_operation",
        "dispatch",
        "timeout",
        "agent_error",
        "internal",
    }
)
_CODE_RE: Final = re.compile(r"[A-Za-z0-9_.:-]{1,64}", re.ASCII)


def safe_code(code: object) -> str | None:
    """``code`` if it is a short, safe failure code; otherwise ``None``."""
    return code if isinstance(code, str) and _CODE_RE.fullmatch(code) else None


class RuntimeConfigurationError(ValueError):
    """The agent runtime is not (correctly) configured. Names settings, never values."""


class TaskFailure(Exception):
    """A handler's predefined failure: a Core ``FailureCategory`` and a short code.

    This is the only failure information that ever leaves the agent.
    """

    def __init__(self, category: str, code: str, *, cause_type: str | None = None) -> None:
        if category not in FAILURE_CATEGORIES:
            category, code = "internal", "invalid_failure_category"
        super().__init__(f"{category}:{code}")
        self.category = category
        self.code = safe_code(code) or "unspecified"
        self.cause_type = cause_type
