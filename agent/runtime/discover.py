"""``discover_assets`` handler: list a source's assets, metadata only.

Reuses the existing connectors (``agent.connectors``) through their registry; nothing
here talks to a database or S3 directly.

* **PostgreSQL / MySQL:** ``list_assets`` inside the connector's read-only transaction
  with its statement timeout, on a short-lived engine (connect timeout, no pool) that
  is always disposed. Tables and views; never row contents. An account that could change
  data is refused (``authorization`` / ``write_access``), and queries are limited per second
  and source (``max_queries_per_second``, Day 25).
* **S3:** ``list_assets`` (``ListObjectsV2`` through the read-only client allow-list).
  With ``incremental`` and a configured snapshot store, the listing is compared with
  the stored snapshot to count new, changed and unchanged objects. Discovery only
  *reads* the snapshot; saving it belongs to the content scan, so objects that were
  never scanned are never marked as scanned.
* **Bounded:** at most ``max_assets`` assets; a larger source is reported as truncated
  (and incremental comparison is skipped, since a partial listing would misreport
  removals).
* **Safe output:** asset ids (``schema.table`` or the S3 ``key_ref`` fingerprint), kind,
  container (schema or bucket), size, ETag and last-modified. Never object keys, file
  names, row values, credentials or connection strings.
* **Sent to the Core (Day 20):** for PostgreSQL and MySQL, an :class:`Inventory` of table
  and view names made safe by :mod:`agent.runtime.asset_names`. Everything else stays here, and
  S3 results are never sent (S3 is not part of the pilot; ``bootstrap.py`` refuses it).

Parameters (validated again here): ``schemas`` (SQL identifiers; must lie within the
local definition's allow-list when one is set) and ``incremental`` (bool).
"""

import logging
import re
import uuid
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, ClassVar, Final

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.pool import NullPool

from agent.connectors.contract import AssetRef
from agent.connectors.database import DatabaseConnectorConfig
from agent.connectors.errors import ConnectorError, UnknownConnectorTypeError
from agent.connectors.registry import ConnectorRegistry, build_default_registry
from agent.connectors.s3 import S3ConnectorConfig
from agent.connectors.s3.errors import S3ConnectorError
from agent.connectors.s3.snapshot_store import LocalSnapshotStore
from agent.connectors.throttle import QueryThrottle
from agent.runtime.asset_names import AssetNamer
from agent.runtime.core_client import AssetUpload
from agent.runtime.credentials import (
    CredentialUnavailableError,
    DatabaseMaterial,
    S3Material,
    SourceMaterialProvider,
)
from agent.runtime.errors import TaskFailure, safe_code
from agent.runtime.handlers import Inventory, TaskContext, TaskOutcome

logger = logging.getLogger(__name__)

TASK_TYPE: Final = "discover_assets"
ALLOWED_PARAMETERS: Final = frozenset({"schemas", "incremental"})
CONNECT_TIMEOUT_SECONDS: Final = 10
READ_TIMEOUT_SECONDS: Final = 60
_IDENT_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_$]{0,62}", re.ASCII)

EngineFactory = Callable[[DatabaseMaterial], Engine]
S3ClientFactory = Callable[[S3ConnectorConfig], Any]


def default_engine(material: DatabaseMaterial) -> Engine:
    """Short-lived engine: no pool, bounded connect (and, for MySQL, read) time."""
    connect_args: dict[str, Any] = {"connect_timeout": CONNECT_TIMEOUT_SECONDS}
    if material.source_type == "mysql":
        connect_args["read_timeout"] = READ_TIMEOUT_SECONDS
    return create_engine(material.url(), poolclass=NullPool, connect_args=connect_args)


@dataclass(frozen=True, slots=True)
class DiscoveredAsset:
    asset_id: str
    kind: str
    container: str | None
    size_bytes: int | None = None
    etag: str | None = None
    last_modified: datetime | None = None

    @classmethod
    def of(cls, asset: AssetRef) -> "DiscoveredAsset":
        return cls(
            asset_id=asset.asset_id,
            kind=asset.kind.value,
            container=asset.container,
            size_bytes=asset.size_bytes,
            etag=asset.etag,
            last_modified=asset.last_modified,
        )


@dataclass(frozen=True, slots=True)
class DiscoveryResult:
    source_type: str
    assets: tuple[DiscoveredAsset, ...]
    truncated: bool
    changes: Mapping[str, int] | None = None
    """S3 incremental counts (``new``, ``unchanged``, ...), when computed."""

    def summary(self) -> dict[str, int]:
        counts = {"assets": len(self.assets), "truncated": int(self.truncated)}
        counts.update({f"incremental_{k}": v for k, v in (self.changes or {}).items()})
        return counts


def _failure(exc: ConnectorError) -> TaskFailure:
    code = safe_code(exc.cause_code) or exc.category.value
    return TaskFailure(exc.category.value, code, cause_type=exc.cause_type)


class DiscoverAssetsHandler:
    task_type: ClassVar[str] = TASK_TYPE

    def __init__(
        self,
        materials: SourceMaterialProvider,
        *,
        connectors: ConnectorRegistry | None = None,
        max_assets: int = 10_000,
        state_dir: Path | None = None,
        engine_factory: EngineFactory = default_engine,
        s3_client_factory: S3ClientFactory | None = None,
        source_types: Collection[str] | None = None,
    ) -> None:
        """``source_types`` limits the handler to these types (default: every registered
        connector)."""
        self._materials = materials
        self._connectors = connectors or build_default_registry()
        self._max_assets = max_assets
        self._state_dir = state_dir
        self._engine_factory = engine_factory
        self._s3_client_factory = s3_client_factory
        self._source_types = frozenset(source_types) if source_types is not None else None
        self._namer = AssetNamer(state_dir)
        self._throttles: dict[uuid.UUID, QueryThrottle] = {}

    def __repr__(self) -> str:
        return "DiscoverAssetsHandler()"

    def validate(self, parameters: Mapping[str, Any]) -> Mapping[str, Any]:
        if not isinstance(parameters, Mapping) or set(parameters) - ALLOWED_PARAMETERS:
            raise TaskFailure("configuration", "invalid_parameters")
        clean: dict[str, Any] = {}
        if "schemas" in parameters:
            schemas = parameters["schemas"]
            if (
                not isinstance(schemas, list)
                or not 1 <= len(schemas) <= 50
                or not all(isinstance(s, str) and _IDENT_RE.fullmatch(s) for s in schemas)
                or len(set(schemas)) != len(schemas)
            ):
                raise TaskFailure("configuration", "invalid_parameters")
            clean["schemas"] = tuple(schemas)
        if "incremental" in parameters:
            if not isinstance(parameters["incremental"], bool):
                raise TaskFailure("configuration", "invalid_parameters")
            clean["incremental"] = parameters["incremental"]
        return clean

    def run(self, context: TaskContext, parameters: Mapping[str, Any]) -> TaskOutcome:
        task = context.task
        if not self._connectors.is_registered(task.source_type):
            raise TaskFailure("unsupported_operation", "unsupported_source_type")
        if self._source_types is not None and task.source_type not in self._source_types:
            raise TaskFailure("unsupported_operation", "source_type_not_enabled")
        try:
            material = self._materials.resolve(task.source_id, task.source_type)
        except CredentialUnavailableError as exc:
            raise TaskFailure("configuration", f"credentials_{exc.reason}") from None
        context.check()
        try:
            if isinstance(material, DatabaseMaterial):
                result = self._discover_database(context, material, parameters)
            else:
                result = self._discover_s3(context, material, parameters)
        except UnknownConnectorTypeError:
            raise TaskFailure("unsupported_operation", "unsupported_source_type") from None
        except ConnectorError as exc:
            raise _failure(exc) from None
        context.check()
        logger.info(
            "Discovered %d %s asset(s)%s",
            len(result.assets),
            result.source_type,
            " (truncated)" if result.truncated else "",
        )
        inventory = self._inventory(result) if isinstance(material, DatabaseMaterial) else None
        return TaskOutcome(summary=result.summary(), result=result, inventory=inventory)

    def _inventory(self, result: DiscoveryResult) -> Inventory:
        uploads = []
        for asset in result.assets:
            if not asset.container:
                raise TaskFailure("asset_discovery", "schema_unknown")
            table = asset.asset_id.removeprefix(f"{asset.container}.")  # both may contain dots
            uploads.append(
                AssetUpload(
                    path=self._namer.path(asset.container, table),
                    asset_type=asset.kind,
                    size_bytes=asset.size_bytes,
                    source_modified_at=asset.last_modified,
                )
            )
        return Inventory(tuple(uploads), result.truncated)

    def _throttle(self, source_id: uuid.UUID, queries_per_second: float) -> QueryThrottle:
        """One throttle per source for the life of the agent, so tasks that follow each
        other share the limit."""
        throttle = self._throttles.get(source_id)
        if throttle is None or throttle.queries_per_second != queries_per_second:
            throttle = self._throttles[source_id] = QueryThrottle(queries_per_second)
        return throttle

    def _bounded(self, assets: list[AssetRef]) -> tuple[list[AssetRef], bool]:
        truncated = len(assets) > self._max_assets
        return assets[: self._max_assets], truncated

    def _discover_database(
        self, context: TaskContext, material: DatabaseMaterial, parameters: Mapping[str, Any]
    ) -> DiscoveryResult:
        requested: tuple[str, ...] | None = parameters.get("schemas")
        allowed = material.schemas
        if requested and allowed and not set(requested) <= set(allowed):
            raise TaskFailure("authorization", "schema_not_allowed")
        schemas = requested or allowed
        config = DatabaseConnectorConfig(schemas=schemas)
        engine = self._engine_factory(material)
        try:
            self._throttle(context.task.source_id, material.max_queries_per_second).attach(engine)
            connector = self._connectors.create(material.source_type, config, engine=engine)
            context.check()
            assets, truncated = self._bounded(connector.list_assets(limit=self._max_assets + 1))
        finally:
            engine.dispose()
        return DiscoveryResult(
            material.source_type, tuple(DiscoveredAsset.of(a) for a in assets), truncated
        )

    def _discover_s3(
        self, context: TaskContext, material: S3Material, parameters: Mapping[str, Any]
    ) -> DiscoveryResult:
        if parameters.get("schemas"):
            raise TaskFailure("configuration", "invalid_parameters")
        try:
            config = S3ConnectorConfig(
                bucket=material.bucket,
                prefix=material.prefix,
                region=material.region,
                profile=material.profile,
            )
        except S3ConnectorError:
            raise TaskFailure("configuration", "invalid_source_definition") from None
        dependencies: dict[str, Any] = {}
        if self._s3_client_factory is not None:
            dependencies["client"] = self._s3_client_factory(config)
        connector = self._connectors.create("s3", config, **dependencies)
        context.check()
        assets, truncated = self._bounded(connector.list_assets(limit=self._max_assets + 1))
        changes: Mapping[str, int] | None = None
        if parameters.get("incremental") and self._state_dir is not None and not truncated:
            store = LocalSnapshotStore(self._state_dir)
            plan = store.plan(config.bucket, config.prefix, [a.native for a in assets])
            changes = plan.counts()
        return DiscoveryResult(
            "s3", tuple(DiscoveredAsset.of(a) for a in assets), truncated, changes
        )
