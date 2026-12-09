"""Common connector error hierarchy.

Every connector adapter translates its native errors (``agent.extractor`` sampling
errors, ``S3ConnectorError``, SQLAlchemy / driver errors) into these classes, so callers
can handle failures by *category* regardless of the source type.

Safety rules for every message:

* never a sampled value, credential, password, connection string or raw driver /
  AWS message (those can echo hosts, users or parameters);
* object keys only as ``key_ref`` fingerprints, as the S3 connector already does;
* the original exception is **not** chained (``raise ... from None``). Its class name
  and a normalised code are kept on the error (``cause_type``, ``cause_code``) for
  debugging.

Messages taken from the project's *own* error classes (which are already value-free
by design) may be carried over as ``detail``. Raw third-party exception text never is.
"""

from enum import StrEnum


class ErrorCategory(StrEnum):
    CONFIGURATION = "configuration"
    CONNECTION = "connection"
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    NOT_FOUND = "not_found"
    ASSET_DISCOVERY = "asset_discovery"
    SCHEMA_DISCOVERY = "schema_discovery"
    SAMPLING = "sampling"
    UNSUPPORTED_OPERATION = "unsupported_operation"


class ConnectorError(Exception):
    """Base class. ``category`` drives handling; ``cause_*`` aid debugging."""

    category: ErrorCategory = ErrorCategory.CONNECTION

    def __init__(
        self,
        message: str,
        *,
        source_type: str | None = None,
        cause_type: str | None = None,
        cause_code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.source_type = source_type
        self.cause_type = cause_type
        self.cause_code = cause_code


class ConnectorConfigurationError(ConnectorError, ValueError):
    category = ErrorCategory.CONFIGURATION


class ConnectorConnectionError(ConnectorError):
    """Source unreachable, timeout, connection dropped."""

    category = ErrorCategory.CONNECTION


class ConnectorAuthenticationError(ConnectorError):
    """Credentials missing, invalid or expired."""

    category = ErrorCategory.AUTHENTICATION


class ConnectorAuthorizationError(ConnectorError):
    """Credentials valid but lacking the required read permission."""

    category = ErrorCategory.AUTHORIZATION


class ConnectorNotFoundError(ConnectorError):
    """Database, schema, table, column, bucket or object does not exist."""

    category = ErrorCategory.NOT_FOUND


class AssetDiscoveryError(ConnectorError):
    category = ErrorCategory.ASSET_DISCOVERY


class SchemaDiscoveryError(ConnectorError):
    category = ErrorCategory.SCHEMA_DISCOVERY


class ConnectorSamplingError(ConnectorError):
    category = ErrorCategory.SAMPLING


class UnsupportedOperationError(ConnectorError, NotImplementedError):
    """The connector does not offer this capability (see its ``capabilities``)."""

    category = ErrorCategory.UNSUPPORTED_OPERATION


class UnknownConnectorTypeError(ConnectorConfigurationError, LookupError):
    """No connector is registered for the requested source type."""


class DuplicateConnectorError(ConnectorConfigurationError):
    """A connector is already registered for this source type."""


ERROR_FOR_CATEGORY: dict[ErrorCategory, type[ConnectorError]] = {
    ErrorCategory.CONFIGURATION: ConnectorConfigurationError,
    ErrorCategory.CONNECTION: ConnectorConnectionError,
    ErrorCategory.AUTHENTICATION: ConnectorAuthenticationError,
    ErrorCategory.AUTHORIZATION: ConnectorAuthorizationError,
    ErrorCategory.NOT_FOUND: ConnectorNotFoundError,
    ErrorCategory.ASSET_DISCOVERY: AssetDiscoveryError,
    ErrorCategory.SCHEMA_DISCOVERY: SchemaDiscoveryError,
    ErrorCategory.SAMPLING: ConnectorSamplingError,
    ErrorCategory.UNSUPPORTED_OPERATION: UnsupportedOperationError,
}


def make_error(
    category: ErrorCategory,
    message: str,
    *,
    source_type: str | None = None,
    cause_type: str | None = None,
    cause_code: str | None = None,
) -> ConnectorError:
    """Construct the error class for ``category``."""
    return ERROR_FOR_CATEGORY[category](
        message, source_type=source_type, cause_type=cause_type, cause_code=cause_code
    )
