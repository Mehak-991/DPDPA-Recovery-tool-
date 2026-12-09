"""Structured exceptions for the S3 connector.

Messages contain only metadata: the bucket name, a short *key reference* (see
:func:`agent.connectors.s3.models.key_ref`) and a normalised error code. They never
contain object content, AWS credentials, request signatures or raw AWS error messages
(which can echo request parameters), so they are safe to log.
"""


class S3ConnectorError(Exception):
    """Base class for every S3 connector error."""

    code: str = "s3_error"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code


class S3ConfigurationError(S3ConnectorError, ValueError):
    """Invalid connector configuration (bucket name, limits, region)."""

    code = "invalid_configuration"


class S3CredentialsError(S3ConnectorError):
    """No credentials found, or AWS rejected them (InvalidAccessKeyId, bad signature)."""

    code = "invalid_credentials"


class S3AccessDeniedError(S3ConnectorError):
    """The credentials are valid but lack the required read permission."""

    code = "access_denied"


class S3BucketNotFoundError(S3ConnectorError):
    """The configured bucket does not exist (or is not visible to the caller)."""

    code = "bucket_not_found"


class S3ObjectNotFoundError(S3ConnectorError):
    """The object no longer exists (deleted between listing and reading)."""

    code = "object_not_found"


class S3NetworkError(S3ConnectorError):
    """Endpoint unreachable, connection or read timeout."""

    code = "network_error"


class S3ReadOnlyViolationError(S3ConnectorError):
    """Code attempted an S3 operation outside the connector's read-only allow-list."""

    code = "read_only_violation"
