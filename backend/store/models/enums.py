"""Enumerations stored as constrained VARCHAR (CHECK constraints), not native PG enums,
so adding values later is a simple migration."""

from enum import StrEnum

from sqlalchemy import Enum as SAEnum


class SourceEnvironment(StrEnum):
    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"
    TEST = "test"


class ScanStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AssetType(StrEnum):
    TABLE = "table"
    VIEW = "view"
    COLLECTION = "collection"
    FILE = "file"
    OBJECT = "object"
    OTHER = "other"


class FindingStatus(StrEnum):
    OPEN = "open"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    RESOLVED = "resolved"


class FailureCategory(StrEnum):
    """Safe, enumerated failure reasons. Never free text or raw error messages.

    The first nine mirror the Scanner Agent's connector error categories
    (``agent.connectors.errors.ErrorCategory``) so agent failures map one-to-one.
    Defined in the store layer so the ``scan_tasks.failure_category`` CHECK constraint
    can use it; ``backend.orchestrator`` re-exports it unchanged.
    """

    CONFIGURATION = "configuration"
    CONNECTION = "connection"
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    NOT_FOUND = "not_found"
    ASSET_DISCOVERY = "asset_discovery"
    SCHEMA_DISCOVERY = "schema_discovery"
    SAMPLING = "sampling"
    UNSUPPORTED_OPERATION = "unsupported_operation"
    DISPATCH = "dispatch"
    TIMEOUT = "timeout"
    AGENT_ERROR = "agent_error"
    INTERNAL = "internal"


class TaskType(StrEnum):
    DISCOVER_ASSETS = "discover_assets"
    EXTRACT_METADATA = "extract_metadata"
    SAMPLE_DATA = "sample_data"
    CLASSIFY_DATA = "classify_data"
    STORE_FINDINGS = "store_findings"


class TaskStatus(StrEnum):
    PENDING = "pending"
    CLAIMED = "claimed"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AgentRegistrationStatus(StrEnum):
    """Trust decision about an agent identity. ``revoked`` is final."""

    PENDING = "pending"
    APPROVED = "approved"
    REVOKED = "revoked"


class AgentOperationalStatus(StrEnum):
    """Whether an approved agent may currently authenticate."""

    INACTIVE = "inactive"
    ACTIVE = "active"


class AgentHealth(StrEnum):
    """Operational health derived from server-side ``last_seen_at`` (Day 14).

    Distinct from the registration lifecycle: an approved, active agent can be
    unreachable, and a revoked or deactivated agent is never ``active``.
    """

    ACTIVE = "active"
    INACTIVE = "inactive"
    UNREACHABLE = "unreachable"


class AgentHealthReason(StrEnum):
    HEARTBEAT_OK = "heartbeat_ok"
    HEARTBEAT_LATE = "heartbeat_late"
    HEARTBEAT_MISSING = "heartbeat_missing"
    NEVER_SEEN = "never_seen"
    DEACTIVATED = "deactivated"
    REVOKED = "revoked"
    NOT_APPROVED = "not_approved"


class AgentRevocationReason(StrEnum):
    """Predefined revocation reasons (no free text, so nothing sensitive is stored)."""

    KEY_COMPROMISE = "key_compromise"
    DECOMMISSIONED = "decommissioned"
    SUPERSEDED = "superseded"
    ADMINISTRATIVE = "administrative"


def str_enum(enum_cls: type[StrEnum], name: str) -> SAEnum:
    """VARCHAR + CHECK constraint storing the enum *values* (e.g. 'completed')."""
    return SAEnum(
        enum_cls,
        name=name,
        native_enum=False,
        create_constraint=True,
        length=32,
        validate_strings=True,
        values_callable=lambda e: [m.value for m in e],
    )
