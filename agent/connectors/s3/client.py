"""Boto3 S3 client creation and the read-only guard.

Credentials are resolved only by boto3's standard provider chain (environment, shared
config/credentials files with an optional profile, container credentials, IAM roles).
No access key is ever passed in code.

Every client the connector uses is wrapped in :class:`ReadOnlyS3Client`, which exposes
only an allow-list of read operations. Any other attribute (``put_object``,
``delete_object``, ``copy_object``, ``upload_file`` …) raises
:class:`S3ReadOnlyViolationError`, so a coding mistake cannot write to a client's
bucket even if the IAM role would allow it.

SDK debug-log protection lives in :mod:`agent.connectors.s3.log_safety` and is applied
by the connector, not as a side effect of creating a client.
"""

from typing import Any, Final

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ProfileNotFound

from agent.connectors.s3.config import S3ConnectorConfig
from agent.connectors.s3.errors import S3ConfigurationError, S3ReadOnlyViolationError

READ_ONLY_OPERATIONS: Final = frozenset(
    {
        "head_bucket",
        "list_objects_v2",
        "get_object",
        "head_object",
        "get_bucket_location",
        "get_bucket_encryption",
        "get_public_access_block",
    }
)
READ_ONLY_PAGINATORS: Final = frozenset({"list_objects_v2"})
USER_AGENT_EXTRA: Final = "dpdpa-scanner-agent"


class ReadOnlyS3Client:
    """Proxy exposing only read-only S3 operations of a boto3 client."""

    __slots__ = ("_client",)

    def __init__(self, client: Any) -> None:
        if isinstance(client, ReadOnlyS3Client):
            client = client._client
        object.__setattr__(self, "_client", client)

    def __getattr__(self, name: str) -> Any:
        if name in READ_ONLY_OPERATIONS:
            return getattr(self._client, name)
        raise S3ReadOnlyViolationError(
            f"S3 operation {name!r} is not allowed (read-only connector)"
        )

    def get_paginator(self, operation: str) -> Any:
        if operation not in READ_ONLY_PAGINATORS:
            raise S3ReadOnlyViolationError(
                f"S3 paginator {operation!r} is not allowed (read-only connector)"
            )
        return self._client.get_paginator(operation)

    def __repr__(self) -> str:
        return "ReadOnlyS3Client()"


def create_s3_client(config: S3ConnectorConfig) -> ReadOnlyS3Client:
    """Create a read-only S3 client from the standard AWS credential chain.

    Raises:
        S3ConfigurationError: the named profile does not exist, or the client cannot be
            created. No credential value is included in the message.
    """
    try:
        session = boto3.session.Session(profile_name=config.profile, region_name=config.region)
        client = session.client(
            "s3",
            config=Config(
                connect_timeout=config.connect_timeout,
                read_timeout=config.read_timeout,
                retries={"max_attempts": config.max_attempts, "mode": "standard"},
                user_agent_extra=USER_AGENT_EXTRA,
            ),
        )
    except ProfileNotFound:
        raise S3ConfigurationError("The configured AWS profile was not found") from None
    except BotoCoreError as exc:
        raise S3ConfigurationError(
            f"Could not create the S3 client ({type(exc).__name__})"
        ) from None
    return ReadOnlyS3Client(client)
