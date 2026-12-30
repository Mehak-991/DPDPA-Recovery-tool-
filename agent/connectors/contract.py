"""Common connector contract: capabilities, result models and the base class.

Design:

* :class:`BaseConnector` is a small abstract base. Every operation has a default that
  raises :class:`UnsupportedOperationError`, so a connector overrides **only** the
  operations it really offers and declares them in ``capabilities``. A connector is
  never forced to fake an operation that does not apply. The registry checks that
  declared capabilities and overridden methods agree.
* Results use source-neutral models (:class:`ConnectionCheck`, :class:`AssetRef`,
  :class:`AssetSchema`, :class:`SampleBatch`). Adapters build them from each native
  implementation's own result types.
* Raw content (sampled rows) and potentially sensitive identifiers (S3 object keys,
  file names) are excluded from ``repr()``. ``AssetRef.asset_id`` is always log-safe:
  ``schema.table`` for databases, a ``key_ref`` fingerprint for S3.
"""

from abc import ABC
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any, ClassVar

from agent.connectors.errors import UnsupportedOperationError


class Capability(StrEnum):
    TEST_CONNECTION = "test_connection"
    LIST_ASSETS = "list_assets"
    GET_SCHEMA = "get_schema"
    SAMPLE = "sample"
    STREAM = "stream"
    INCREMENTAL = "incremental"
    """Change detection between scans (only re-scan what changed)."""
    SECURITY_POSTURE = "security_posture"
    """Source-level security metadata (encryption, public-access settings, region)."""


@dataclass(frozen=True, slots=True)
class ConnectorCapabilities:
    """Programmatically discoverable capability set of a connector type."""

    supported: frozenset[Capability]

    def supports(self, capability: Capability) -> bool:
        return capability in self.supported

    def as_dict(self) -> dict[str, bool]:
        """``{"test_connection": True, ..., "security_posture": False}`` in enum order."""
        return {c.value: c in self.supported for c in Capability}

    @classmethod
    def of(cls, *capabilities: Capability) -> "ConnectorCapabilities":
        return cls(frozenset(capabilities))


class ConnectionState(StrEnum):
    OK = "ok"
    AUTHENTICATION_FAILED = "authentication_failed"
    ACCESS_DENIED = "access_denied"
    NOT_FOUND = "not_found"
    UNREACHABLE = "unreachable"
    WRITE_ACCESS = "write_access"
    """The account could change data, so it is refused (databases, Day 25)."""
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class ConnectionCheck:
    """Result of ``test_connection``. ``message`` is generic and safe to display."""

    source_type: str
    ok: bool
    state: ConnectionState
    message: str
    details: Mapping[str, str] = field(default_factory=dict)
    """Safe extra facts only (for example ``region``); never hosts, users or secrets."""


class AssetKind(StrEnum):
    TABLE = "table"
    VIEW = "view"
    """A view or materialised view: listed, but its rows belong to other tables."""
    OBJECT = "object"


@dataclass(frozen=True, slots=True)
class AssetRef:
    """One discoverable asset (table, view, object)."""

    source_type: str
    asset_id: str
    """Log-safe identifier: ``schema.table`` or an S3 ``key_ref`` fingerprint."""
    kind: AssetKind
    name: str = field(repr=False)
    """Display name (table name / file name). File names can be sensitive: not in repr."""
    container: str | None = None
    """Schema (databases) or bucket (S3)."""
    size_bytes: int | None = None
    etag: str | None = None
    last_modified: datetime | None = None
    native: Any = field(default=None, repr=False, compare=False)
    """The native asset object the adapter needs to act on it (opaque to callers)."""


@dataclass(frozen=True, slots=True)
class FieldInfo:
    name: str
    data_type: str | None = None
    nullable: bool | None = None
    primary_key: bool = False


class ResultStatus(StrEnum):
    OK = "ok"
    PARTIAL = "partial"
    """Content was cut by a limit; only complete records are used."""
    TRUNCATED_UNPARSEABLE = "truncated_unparseable"
    MALFORMED = "malformed"
    EMPTY = "empty"
    UNSUPPORTED = "unsupported"
    """The asset's format is not supported; nothing was read."""


@dataclass(frozen=True, slots=True)
class AssetSchema:
    """Structure of an asset: names, types and counts only, never values."""

    asset: AssetRef
    fields: tuple[FieldInfo, ...]
    status: ResultStatus = ResultStatus.OK
    format: str | None = None
    sampleable: bool = True
    """False when this connector cannot sample the asset (reason in ``notes``)."""
    notes: tuple[str, ...] = ()

    @property
    def field_names(self) -> tuple[str, ...]:
        return tuple(f.name for f in self.fields)


@dataclass(frozen=True, slots=True)
class SampleBatch:
    """Bounded in-memory sample of one asset, in classifier-ready shape.

    ``columns`` / ``rows`` go straight to ``agent.classifier.findings.build_findings``.
    Raw values: keep in memory only (``rows`` is excluded from ``repr()``).
    """

    asset: AssetRef
    columns: tuple[str, ...]
    rows: list[tuple[Any, ...]] = field(repr=False)
    status: ResultStatus
    method: str
    row_limit: int
    limited: bool
    """A row or byte cap stopped reading (more data may exist)."""
    complete: bool | None
    """True: the whole asset was read. False: only part of it. None: cannot be known
    (for example a probabilistic database sample of an unknown share of the table)."""
    notes: tuple[str, ...] = ()

    @property
    def row_count(self) -> int:
        return len(self.rows)


class BaseConnector(ABC):
    """Base for all connectors. Override only what the source supports."""

    source_type: ClassVar[str]
    capabilities: ClassVar[ConnectorCapabilities]

    def _unsupported(self, capability: Capability) -> UnsupportedOperationError:
        return UnsupportedOperationError(
            f"{self.source_type} connector does not support {capability.value}",
            source_type=self.source_type,
        )

    def supports(self, capability: Capability) -> bool:
        return self.capabilities.supports(capability)

    def test_connection(self) -> ConnectionCheck:
        raise self._unsupported(Capability.TEST_CONNECTION)

    def list_assets(self, *, limit: int | None = None) -> list[AssetRef]:
        raise self._unsupported(Capability.LIST_ASSETS)

    def get_schema(self, asset: AssetRef) -> AssetSchema:
        raise self._unsupported(Capability.GET_SCHEMA)

    def sample(self, asset: AssetRef, *, columns: Iterable[str] | None = None) -> SampleBatch:
        raise self._unsupported(Capability.SAMPLE)

    def stream(self, assets: Iterable[AssetRef]) -> Iterator[SampleBatch]:
        raise self._unsupported(Capability.STREAM)

    def security_posture(self) -> object:
        """Source-specific posture object (see the concrete connector)."""
        raise self._unsupported(Capability.SECURITY_POSTURE)


# Base method that implements each capability (used to check declarations).
CAPABILITY_METHODS: dict[Capability, str] = {
    Capability.TEST_CONNECTION: "test_connection",
    Capability.LIST_ASSETS: "list_assets",
    Capability.GET_SCHEMA: "get_schema",
    Capability.SAMPLE: "sample",
    Capability.STREAM: "stream",
    Capability.SECURITY_POSTURE: "security_posture",
}


def undeclared_or_missing(cls: type[BaseConnector]) -> tuple[set[Capability], set[Capability]]:
    """``(declared_but_not_implemented, implemented_but_not_declared)`` for ``cls``.

    ``INCREMENTAL`` has no single base method (its API is source-specific), so it is
    checked by the concrete connector's own tests.
    """
    declared = cls.capabilities.supported
    implemented = {
        cap
        for cap, method in CAPABILITY_METHODS.items()
        if getattr(cls, method) is not getattr(BaseConnector, method)
    }
    checked = set(CAPABILITY_METHODS)
    return (set(declared) & checked) - implemented, implemented - set(declared)
