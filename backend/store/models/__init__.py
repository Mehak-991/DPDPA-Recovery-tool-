"""Import every model here so Base.metadata is complete (used by Alembic autogenerate)."""

from backend.store.models.agent import Agent
from backend.store.models.audit_log import AuditLog, AuditLogImmutableError
from backend.store.models.data_asset import DataAsset
from backend.store.models.data_source import DataSource
from backend.store.models.discovery_staging import DiscoveryStaging
from backend.store.models.enums import (
    AgentHealth,
    AgentHealthReason,
    AgentOperationalStatus,
    AgentRegistrationStatus,
    AgentRevocationReason,
    AssetType,
    FailureCategory,
    FindingStatus,
    ScanStatus,
    SourceEnvironment,
    TaskStatus,
    TaskType,
)
from backend.store.models.field import Field
from backend.store.models.finding import Finding
from backend.store.models.scan import Scan
from backend.store.models.scan_task import ScanTask
from backend.store.models.tenant import Tenant

__all__ = [
    "Agent",
    "AgentHealth",
    "AgentHealthReason",
    "AgentOperationalStatus",
    "AgentRegistrationStatus",
    "AgentRevocationReason",
    "AssetType",
    "AuditLog",
    "AuditLogImmutableError",
    "DataAsset",
    "DataSource",
    "DiscoveryStaging",
    "FailureCategory",
    "Field",
    "Finding",
    "FindingStatus",
    "Scan",
    "ScanStatus",
    "ScanTask",
    "SourceEnvironment",
    "TaskStatus",
    "TaskType",
    "Tenant",
]
