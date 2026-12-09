"""Connector registry: explicit registration, capability discovery, safe creation.

* **Explicit only.** :func:`build_default_registry` registers PostgreSQL, MySQL and S3
  by direct class reference. There are no entry points, plugin scanning or dynamic
  imports, and no external code is executed.
* **No side effects on import.** Importing this module, or building a registry, creates
  no database engine, connection or AWS client. Those exist only when :meth:`create` is
  called with explicitly supplied configuration and dependencies (an SQLAlchemy
  ``Engine`` for databases; an optional boto3 client and snapshot store for S3).
* **Validated.** Duplicate source types are rejected, unknown types raise
  :class:`UnknownConnectorTypeError`, the configuration type is checked before
  construction, and each connector's declared capabilities must match the operations it
  implements.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from agent.connectors.contract import (
    BaseConnector,
    Capability,
    ConnectorCapabilities,
    undeclared_or_missing,
)
from agent.connectors.database import DatabaseConnectorConfig, MySQLConnector, PostgresConnector
from agent.connectors.errors import (
    ConnectorConfigurationError,
    DuplicateConnectorError,
    UnknownConnectorTypeError,
)
from agent.connectors.s3 import S3ConnectorConfig
from agent.connectors.s3_adapter import S3SourceConnector


@dataclass(frozen=True, slots=True)
class ConnectorSpec:
    """Registration record for one source type."""

    source_type: str
    connector_class: type[BaseConnector]
    config_type: type
    description: str
    required_dependencies: tuple[str, ...] = ()
    optional_dependencies: tuple[str, ...] = ()

    @property
    def capabilities(self) -> ConnectorCapabilities:
        return self.connector_class.capabilities


class ConnectorRegistry:
    """Maps source types (``"postgresql"``, ``"mysql"``, ``"s3"``) to connector classes."""

    def __init__(self) -> None:
        self._specs: dict[str, ConnectorSpec] = {}

    def __repr__(self) -> str:
        return f"ConnectorRegistry({sorted(self._specs)})"

    def register(self, spec: ConnectorSpec) -> None:
        """Add a connector type.

        Raises:
            DuplicateConnectorError: the source type is already registered.
            ConnectorConfigurationError: the spec is inconsistent (type mismatch,
                capabilities that do not match the implemented operations).
        """
        key = spec.source_type
        if key in self._specs:
            raise DuplicateConnectorError(
                f"a connector is already registered for {key!r}", source_type=key
            )
        if not isinstance(key, str) or not key or key != key.strip().lower():
            raise ConnectorConfigurationError("source_type must be a lower-case name")
        if not (
            isinstance(spec.connector_class, type)
            and issubclass(spec.connector_class, BaseConnector)
        ):
            raise ConnectorConfigurationError(
                "connector_class must subclass BaseConnector", source_type=key
            )
        if getattr(spec.connector_class, "source_type", None) != key:
            raise ConnectorConfigurationError(
                f"connector_class.source_type does not match {key!r}", source_type=key
            )
        declared_missing, undeclared = undeclared_or_missing(spec.connector_class)
        if declared_missing or undeclared:
            raise ConnectorConfigurationError(
                f"{key} capabilities do not match its operations "
                f"(declared but missing: {sorted(c.value for c in declared_missing)}; "
                f"implemented but undeclared: {sorted(c.value for c in undeclared)})",
                source_type=key,
            )
        self._specs[key] = spec

    def get(self, source_type: str) -> ConnectorSpec:
        """Spec for ``source_type`` (case-insensitive)."""
        key = source_type.strip().lower() if isinstance(source_type, str) else ""
        spec = self._specs.get(key)
        if spec is None:
            shown = repr(source_type)[:40]
            raise UnknownConnectorTypeError(
                f"no connector registered for {shown}; supported: {', '.join(self.list_types())}"
            )
        return spec

    def is_registered(self, source_type: str) -> bool:
        try:
            self.get(source_type)
        except UnknownConnectorTypeError:
            return False
        return True

    def list_types(self) -> list[str]:
        return sorted(self._specs)

    def capabilities(self, source_type: str) -> ConnectorCapabilities:
        return self.get(source_type).capabilities

    def capability_matrix(self) -> dict[str, dict[str, bool]]:
        """``{source_type: {capability: bool}}`` for every registered type."""
        return {t: self._specs[t].capabilities.as_dict() for t in self.list_types()}

    def supporting(self, capability: Capability) -> list[str]:
        """Registered source types that support ``capability``."""
        return [t for t in self.list_types() if self._specs[t].capabilities.supports(capability)]

    def create(self, source_type: str, config: Any, **dependencies: Any) -> BaseConnector:
        """Instantiate a connector with explicit configuration and dependencies.

        Raises:
            UnknownConnectorTypeError: ``source_type`` is not registered.
            ConnectorConfigurationError: wrong config type, missing required dependency
                or unexpected dependency.
        """
        spec = self.get(source_type)
        if not isinstance(config, spec.config_type):
            raise ConnectorConfigurationError(
                f"{spec.source_type} needs a {spec.config_type.__name__} configuration",
                source_type=spec.source_type,
            )
        allowed = set(spec.required_dependencies) | set(spec.optional_dependencies)
        missing = [d for d in spec.required_dependencies if dependencies.get(d) is None]
        unexpected = sorted(set(dependencies) - allowed)
        if missing or unexpected:
            raise ConnectorConfigurationError(
                f"{spec.source_type} dependencies invalid "
                f"(missing: {missing or 'none'}; unexpected: {unexpected or 'none'})",
                source_type=spec.source_type,
            )
        # Constructors differ per connector (engine vs client/store), hence Callable[...].
        factory: Callable[..., BaseConnector] = spec.connector_class
        return factory(config, **dependencies)


BUILTIN_SPECS: tuple[ConnectorSpec, ...] = (
    ConnectorSpec(
        source_type="postgresql",
        connector_class=PostgresConnector,
        config_type=DatabaseConnectorConfig,
        description="PostgreSQL: TABLESAMPLE BERNOULLI read-only sampler",
        required_dependencies=("engine",),
    ),
    ConnectorSpec(
        source_type="mysql",
        connector_class=MySQLConnector,
        config_type=DatabaseConnectorConfig,
        description="MySQL / MariaDB: primary-key range read-only sampler",
        required_dependencies=("engine",),
    ),
    ConnectorSpec(
        source_type="s3",
        connector_class=S3SourceConnector,
        config_type=S3ConnectorConfig,
        description="Amazon S3: read-only CSV / JSON / JSON Lines / TXT objects",
        optional_dependencies=("client", "snapshot_store"),
    ),
)


def build_default_registry(extra: Mapping[str, ConnectorSpec] | None = None) -> ConnectorRegistry:
    """A new registry with the built-in connectors (and any ``extra`` specs).

    Creates no connections or clients; each call returns an independent registry.
    """
    registry = ConnectorRegistry()
    for spec in BUILTIN_SPECS:
        registry.register(spec)
    for spec in (extra or {}).values():
        registry.register(spec)
    return registry
