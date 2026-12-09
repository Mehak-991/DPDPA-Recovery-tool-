"""Amazon S3 adapter over the existing :class:`S3Connector`.

Pure delegation. Everything security-relevant stays inside the wrapped connector and is
unchanged:

* boto3's standard credential chain (``create_s3_client``), or an injected client;
* the read-only operation allow-list (``ReadOnlyS3Client``);
* the per-object byte cap and row cap (``cap_hit`` → ``SampleBatch.limited``);
* incremental scanning and the local HMAC-keyed snapshot store;
* AWS SDK log redaction;
* the security posture (returned as the native ``BucketSecurityPosture``).

The adapter maps native results to the common models and native ``S3ConnectorError``s
to the common error categories. ``AssetRef.asset_id`` is the log-safe ``key_ref``
fingerprint; the real key travels only inside ``AssetRef.native`` (excluded from repr).
"""

import logging
from collections.abc import Iterable, Iterator
from typing import Any, ClassVar

from agent.connectors.contract import (
    AssetKind,
    AssetRef,
    AssetSchema,
    BaseConnector,
    Capability,
    ConnectionCheck,
    ConnectionState,
    ConnectorCapabilities,
    FieldInfo,
    ResultStatus,
    SampleBatch,
)
from agent.connectors.errors import (
    ConnectorConfigurationError,
    ConnectorError,
    ErrorCategory,
    make_error,
)
from agent.connectors.s3 import (
    ConnectionStatus,
    LocalSnapshotStore,
    ObjectSample,
    ObjectSchema,
    ParseStatus,
    S3AccessDeniedError,
    S3BucketNotFoundError,
    S3ConfigurationError,
    S3Connector,
    S3ConnectorConfig,
    S3ConnectorError,
    S3CredentialsError,
    S3NetworkError,
    S3ObjectAsset,
    S3ObjectNotFoundError,
    S3ReadOnlyViolationError,
    ScanPlan,
)
from agent.connectors.s3.posture import BucketSecurityPosture

logger = logging.getLogger(__name__)

S3_CAPABILITIES = ConnectorCapabilities.of(
    Capability.TEST_CONNECTION,
    Capability.LIST_ASSETS,
    Capability.GET_SCHEMA,
    Capability.SAMPLE,
    Capability.STREAM,
    Capability.INCREMENTAL,
    Capability.SECURITY_POSTURE,
)

_CATEGORY_FOR_ERROR: tuple[tuple[type[S3ConnectorError], ErrorCategory], ...] = (
    (S3ConfigurationError, ErrorCategory.CONFIGURATION),
    (S3CredentialsError, ErrorCategory.AUTHENTICATION),
    (S3AccessDeniedError, ErrorCategory.AUTHORIZATION),
    (S3BucketNotFoundError, ErrorCategory.NOT_FOUND),
    (S3ObjectNotFoundError, ErrorCategory.NOT_FOUND),
    (S3NetworkError, ErrorCategory.CONNECTION),
    (S3ReadOnlyViolationError, ErrorCategory.UNSUPPORTED_OPERATION),
)
_STATE_FOR_STATUS: dict[ConnectionStatus, ConnectionState] = {
    ConnectionStatus.OK: ConnectionState.OK,
    ConnectionStatus.INVALID_CREDENTIALS: ConnectionState.AUTHENTICATION_FAILED,
    ConnectionStatus.ACCESS_DENIED: ConnectionState.ACCESS_DENIED,
    ConnectionStatus.BUCKET_NOT_FOUND: ConnectionState.NOT_FOUND,
    ConnectionStatus.NETWORK_ERROR: ConnectionState.UNREACHABLE,
    ConnectionStatus.ERROR: ConnectionState.ERROR,
}
_STATUS_FOR_PARSE: dict[ParseStatus, ResultStatus] = {
    ParseStatus.OK: ResultStatus.OK,
    ParseStatus.PARTIAL: ResultStatus.PARTIAL,
    ParseStatus.TRUNCATED_UNPARSEABLE: ResultStatus.TRUNCATED_UNPARSEABLE,
    ParseStatus.MALFORMED: ResultStatus.MALFORMED,
    ParseStatus.EMPTY: ResultStatus.EMPTY,
    ParseStatus.UNSUPPORTED: ResultStatus.UNSUPPORTED,
}


def translate_s3_error(exc: S3ConnectorError, operation: ErrorCategory) -> ConnectorError:
    """Map an (already log-safe) S3 error to the common hierarchy, keeping its code."""
    category = next((c for t, c in _CATEGORY_FOR_ERROR if isinstance(exc, t)), operation)
    return make_error(
        category,
        f"s3 {operation.value} failed: {exc}",
        source_type="s3",
        cause_type=type(exc).__name__,
        cause_code=exc.code,
    )


class S3SourceConnector(BaseConnector):
    """Common-contract adapter for one bucket (and optional prefix)."""

    source_type: ClassVar[str] = "s3"
    capabilities: ClassVar[ConnectorCapabilities] = S3_CAPABILITIES

    def __init__(
        self,
        config: S3ConnectorConfig,
        *,
        client: Any = None,
        snapshot_store: LocalSnapshotStore | None = None,
    ) -> None:
        """``client`` defaults to boto3's standard credential chain (created by the
        wrapped connector, read-only wrapped); ``snapshot_store`` enables restart-safe
        incremental scans."""
        if not isinstance(config, S3ConnectorConfig):
            raise ConnectorConfigurationError(
                "config must be an S3ConnectorConfig", source_type=self.source_type
            )
        try:
            self.native = S3Connector(config, client)
        except S3ConnectorError as exc:
            raise translate_s3_error(exc, ErrorCategory.CONFIGURATION) from None
        self.snapshot_store = snapshot_store

    def __repr__(self) -> str:
        return "S3SourceConnector()"

    # ------------------------------------------------------------------ mapping

    def _asset(self, native: S3ObjectAsset) -> AssetRef:
        return AssetRef(
            source_type=self.source_type,
            asset_id=native.ref,
            kind=AssetKind.OBJECT,
            name=native.file_name,
            container=native.bucket,
            size_bytes=native.size_bytes,
            etag=native.etag,
            last_modified=native.last_modified,
            native=native,
        )

    def _native(self, asset: AssetRef) -> S3ObjectAsset:
        if asset.source_type != self.source_type or not isinstance(asset.native, S3ObjectAsset):
            raise ConnectorConfigurationError(
                f"asset {asset.asset_id} does not belong to this s3 connector",
                source_type=self.source_type,
            )
        return asset.native

    @staticmethod
    def _schema(asset: AssetRef, schema: ObjectSchema) -> AssetSchema:
        status = _STATUS_FOR_PARSE[schema.status]
        return AssetSchema(
            asset=asset,
            fields=tuple(FieldInfo(name=c) for c in schema.columns),
            status=status,
            format=schema.format.value,
            sampleable=status is not ResultStatus.UNSUPPORTED,
            notes=schema.notes,
        )

    def _batch(self, asset: AssetRef, sample: ObjectSample) -> SampleBatch:
        s = sample.schema
        status = _STATUS_FOR_PARSE[s.status]
        limited = s.cap_hit or s.row_cap_hit
        return SampleBatch(
            asset=asset,
            columns=sample.columns,
            rows=sample.rows,
            status=status,
            method=f"s3_get_object_range:{s.format.value}",
            row_limit=self.native.config.max_rows,
            limited=limited,
            complete=status in (ResultStatus.OK, ResultStatus.EMPTY) and not limited,
            notes=s.notes,
        )

    # ------------------------------------------------------------------ operations

    def test_connection(self) -> ConnectionCheck:
        result = self.native.test_connection()  # already structured and never raises
        state = _STATE_FOR_STATUS[result.status]
        details = {"region": result.region} if result.region else {}
        return ConnectionCheck(self.source_type, result.ok, state, result.message, details)

    def list_assets(self, *, limit: int | None = None) -> list[AssetRef]:
        try:
            return [self._asset(a) for a in self.native.list_assets(limit=limit)]
        except S3ConnectorError as exc:
            raise translate_s3_error(exc, ErrorCategory.ASSET_DISCOVERY) from None

    def get_schema(self, asset: AssetRef) -> AssetSchema:
        native = self._native(asset)
        try:
            return self._schema(asset, self.native.get_schema(native))
        except S3ConnectorError as exc:
            raise translate_s3_error(exc, ErrorCategory.SCHEMA_DISCOVERY) from None

    def sample(self, asset: AssetRef, *, columns: Iterable[str] | None = None) -> SampleBatch:
        """Bounded object read. ``columns`` is not supported for objects (whole records
        are parsed); passing it raises :class:`UnsupportedOperationError`."""
        if columns is not None:
            raise make_error(
                ErrorCategory.UNSUPPORTED_OPERATION,
                "s3 sample does not support column selection",
                source_type=self.source_type,
            )
        native = self._native(asset)
        try:
            return self._batch(asset, self.native.sample(native))
        except S3ConnectorError as exc:
            raise translate_s3_error(exc, ErrorCategory.SAMPLING) from None

    def stream(self, assets: Iterable[AssetRef]) -> Iterator[SampleBatch]:
        """One object at a time (bounded memory), with the same semantics as
        ``S3Connector.stream``: objects deleted since listing are skipped (and logged by
        key_ref), other errors propagate. Iterating per asset keeps every batch paired
        with its own asset even when one is skipped."""
        for asset in assets:
            native = self._native(asset)
            try:
                sample = self.native.sample(native)
            except S3ObjectNotFoundError:
                logger.info("Skipped %s: object no longer exists", asset.asset_id)
                continue
            except S3ConnectorError as exc:
                raise translate_s3_error(exc, ErrorCategory.SAMPLING) from None
            yield self._batch(asset, sample)

    def security_posture(self) -> BucketSecurityPosture:
        return self.native.security_posture()  # never raises for AWS errors

    # ------------------------------------------------------------------ incremental

    def _store(self) -> LocalSnapshotStore:
        if self.snapshot_store is None:
            raise ConnectorConfigurationError(
                "incremental scanning needs a snapshot_store", source_type=self.source_type
            )
        return self.snapshot_store

    def plan_incremental(self) -> ScanPlan:
        """Change detection against the durable local snapshot (``INCREMENTAL``)."""
        store = self._store()
        try:
            return self.native.plan_incremental_scan_from_store(store)
        except S3ConnectorError as exc:
            raise translate_s3_error(exc, ErrorCategory.ASSET_DISCOVERY) from None

    def save_snapshot(self, assets: Iterable[AssetRef]) -> int:
        """Persist state after a scan; pass only successfully scanned/unchanged assets."""
        store = self._store()
        try:
            return self.native.save_snapshot(store, [self._native(a) for a in assets])
        except S3ConnectorError as exc:
            raise translate_s3_error(exc, ErrorCategory.CONFIGURATION) from None
