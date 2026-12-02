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
