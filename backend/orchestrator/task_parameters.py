"""Allow-listed, validated task parameters (non-sensitive metadata and references only).

A task's ``parameters`` may contain only the keys below, each with a strictly validated
value, and only the keys permitted for the task type. Anything else is rejected:
unknown keys, free text, nested objects, raw S3 object keys (they contain ``/``),
connection strings, credentials and sampled values.

=====================  ========================================================  ==========
Key                    Value                                                     Task types
=====================  ========================================================  ==========
``asset_refs``         list (1-1000) of log-safe asset ids: ``schema.table`` or   extract, sample,
                       an S3 ``key_ref`` (``obj:<12 hex>[.ext]``)                classify, store
``schemas``            list (1-50) of SQL identifiers to discover                discover
``max_rows``           int 1-1000 (the samplers' hard cap)                       sample
``max_object_bytes``   int 1-67108864 (the S3 connector's hard cap)              sample
``incremental``        bool                                                      discover
``detector_version``   ``[A-Za-z0-9_.:+-]{1,50}``                                classify
=====================  ========================================================  ==========
"""

import re
from collections.abc import Callable, Mapping
from typing import Any, Final

from backend.orchestrator.errors import InvalidTaskConfigurationError
from backend.store.models.enums import TaskType

MAX_ASSET_REFS: Final = 1000
MAX_SCHEMAS: Final = 50
HARD_MAX_ROWS: Final = 1000
HARD_MAX_OBJECT_BYTES: Final = 64 * 1024 * 1024

# schema.table (validated SQL identifiers) or an S3 key_ref fingerprint.
_ASSET_REF = re.compile(
    r"(?:[A-Za-z_][A-Za-z0-9_$]{0,62}\.)?[A-Za-z_][A-Za-z0-9_$]{0,62}"
    r"|obj:[0-9a-f]{12}(?:\.[a-z0-9]{1,16})?",
    re.ASCII,
)
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_$]{0,62}", re.ASCII)
_DETECTOR_VERSION = re.compile(r"[A-Za-z0-9_.:+-]{1,50}", re.ASCII)


def _string_list(key: str, value: Any, pattern: re.Pattern[str], max_items: int) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= max_items:
        raise InvalidTaskConfigurationError(f"{key} must be a list of 1-{max_items} items")
    for item in value:
        if not isinstance(item, str) or not pattern.fullmatch(item):
            raise InvalidTaskConfigurationError(f"{key} contains an invalid reference")
    if len(set(value)) != len(value):
        raise InvalidTaskConfigurationError(f"{key} contains duplicates")
    return list(value)


def _bounded_int(key: str, value: Any, upper: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= upper:
        raise InvalidTaskConfigurationError(f"{key} must be an integer between 1 and {upper}")
    return value


def _bool(key: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise InvalidTaskConfigurationError(f"{key} must be a boolean")
    return value


def _pattern(key: str, value: Any, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise InvalidTaskConfigurationError(f"{key} has an invalid format")
    return value


VALIDATORS: Final[dict[str, Callable[[Any], Any]]] = {
    "asset_refs": lambda v: _string_list("asset_refs", v, _ASSET_REF, MAX_ASSET_REFS),
    "schemas": lambda v: _string_list("schemas", v, _IDENTIFIER, MAX_SCHEMAS),
    "max_rows": lambda v: _bounded_int("max_rows", v, HARD_MAX_ROWS),
    "max_object_bytes": lambda v: _bounded_int("max_object_bytes", v, HARD_MAX_OBJECT_BYTES),
    "incremental": lambda v: _bool("incremental", v),
    "detector_version": lambda v: _pattern("detector_version", v, _DETECTOR_VERSION),
}

ALLOWED_KEYS: Final[dict[TaskType, frozenset[str]]] = {
    TaskType.DISCOVER_ASSETS: frozenset({"schemas", "incremental"}),
    TaskType.EXTRACT_METADATA: frozenset({"asset_refs"}),
    TaskType.SAMPLE_DATA: frozenset({"asset_refs", "max_rows", "max_object_bytes"}),
    TaskType.CLASSIFY_DATA: frozenset({"asset_refs", "detector_version"}),
    TaskType.STORE_FINDINGS: frozenset({"asset_refs"}),
}


def validate_parameters(
    task_type: TaskType, parameters: Mapping[str, Any] | None
) -> dict[str, Any]:
    """Return a clean copy of ``parameters`` or raise.

    Error messages name the offending *key*, never the value.

    Raises:
        InvalidTaskConfigurationError: not a mapping, unknown or disallowed key, or an
            invalid value.
    """
    if parameters is None:
        return {}
    if not isinstance(parameters, Mapping):
        raise InvalidTaskConfigurationError("parameters must be a mapping")
    allowed = ALLOWED_KEYS[task_type]
    clean: dict[str, Any] = {}
    for key, value in parameters.items():
        if not isinstance(key, str) or key not in VALIDATORS:
            raise InvalidTaskConfigurationError("parameters contain an unknown key")
        if key not in allowed:
            raise InvalidTaskConfigurationError(
                f"parameter {key!r} is not allowed for task type {task_type.value}"
            )
        clean[key] = VALIDATORS[key](value)
    return clean
