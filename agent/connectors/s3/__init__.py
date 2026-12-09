"""Read-only Amazon S3 connector for the Scanner Agent (Day 6)."""

from agent.connectors.s3.change_detection import (
    ChangeDecision,
    ObjectVersion,
    ScanPlan,
    decide,
    plan_incremental_scan,
    snapshot_from_dict,
    snapshot_of,
    snapshot_to_dict,
)
from agent.connectors.s3.client import READ_ONLY_OPERATIONS, ReadOnlyS3Client, create_s3_client
from agent.connectors.s3.config import DEFAULT_MAX_OBJECT_BYTES, S3ConnectorConfig
from agent.connectors.s3.connector import S3Connector
from agent.connectors.s3.errors import (
    S3AccessDeniedError,
    S3BucketNotFoundError,
    S3ConfigurationError,
    S3ConnectorError,
    S3CredentialsError,
    S3NetworkError,
    S3ObjectNotFoundError,
    S3ReadOnlyViolationError,
)
from agent.connectors.s3.models import (
    ConnectionResult,
    ConnectionStatus,
    ObjectFormat,
    ObjectSample,
    ObjectSchema,
    ParseStatus,
    S3ObjectAsset,
    key_ref,
)
from agent.connectors.s3.posture import (
    BucketSecurityPosture,
    CheckStatus,
    PublicAccessBlockStatus,
)
from agent.connectors.s3.snapshot_store import (
    LocalSnapshotStore,
    SnapshotStoreError,
    default_snapshot_dir,
)

__all__ = [
    "DEFAULT_MAX_OBJECT_BYTES",
    "READ_ONLY_OPERATIONS",
    "BucketSecurityPosture",
    "ChangeDecision",
    "CheckStatus",
    "ConnectionResult",
    "ConnectionStatus",
    "LocalSnapshotStore",
    "ObjectFormat",
    "ObjectSample",
    "ObjectSchema",
    "ObjectVersion",
    "ParseStatus",
    "PublicAccessBlockStatus",
    "ReadOnlyS3Client",
    "S3AccessDeniedError",
    "S3BucketNotFoundError",
    "S3ConfigurationError",
    "S3Connector",
    "S3ConnectorConfig",
    "S3ConnectorError",
    "S3CredentialsError",
    "S3NetworkError",
    "S3ObjectAsset",
    "S3ObjectNotFoundError",
    "S3ReadOnlyViolationError",
    "ScanPlan",
    "SnapshotStoreError",
    "create_s3_client",
    "decide",
    "default_snapshot_dir",
    "key_ref",
    "plan_incremental_scan",
    "snapshot_from_dict",
    "snapshot_of",
    "snapshot_to_dict",
]
