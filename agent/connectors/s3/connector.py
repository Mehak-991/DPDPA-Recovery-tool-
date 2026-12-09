"""Read-only Amazon S3 connector for the Scanner Agent.

Operations (all read-only, via :class:`ReadOnlyS3Client`):

* :meth:`S3Connector.test_connection`: ``HeadBucket``; returns a structured result.
* :meth:`S3Connector.list_assets` / :meth:`iter_assets`: paginated ``ListObjectsV2``
  over the bucket and optional prefix. Metadata only, no content download.
* :meth:`S3Connector.sample` / :meth:`get_schema` / :meth:`stream`: bounded ``GetObject``
  with a ``Range`` header. At most ``max_object_bytes`` are used; ``cap_hit`` is set when
  the object is larger. Content is parsed in memory and returned to the caller only.
* :meth:`S3Connector.security_posture`: region, default encryption, public access block.
* :meth:`S3Connector.plan_incremental_scan`: ETag / last-modified change detection.

Logging and errors carry the bucket name, a :func:`key_ref` fingerprint instead of the
object key, counts and normalised error codes. Never object content, credentials or raw
AWS error messages.
"""

import logging
from collections.abc import Iterable, Iterator, Mapping
from datetime import UTC, datetime
from typing import Any, NoReturn

from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectionClosedError,
    ConnectTimeoutError,
    EndpointConnectionError,
    NoCredentialsError,
    PartialCredentialsError,
    ReadTimeoutError,
)

from agent.connectors.s3.change_detection import ObjectVersion, ScanPlan, plan_incremental_scan
from agent.connectors.s3.client import ReadOnlyS3Client, create_s3_client
from agent.connectors.s3.config import S3ConnectorConfig
from agent.connectors.s3.errors import (
    S3AccessDeniedError,
    S3BucketNotFoundError,
    S3ConnectorError,
    S3CredentialsError,
    S3NetworkError,
    S3ObjectNotFoundError,
)
from agent.connectors.s3.formats import format_for_extension, parse_content
from agent.connectors.s3.log_safety import (
    attach_redaction_filter,
    protect_sdk_debug_logs,
    remember_object_key,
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
from agent.connectors.s3.posture import BucketSecurityPosture, collect_posture, error_code
from agent.connectors.s3.snapshot_store import LocalSnapshotStore

logger = logging.getLogger(__name__)

_CREDENTIAL_CODES = frozenset(
    {
        "InvalidAccessKeyId",
        "SignatureDoesNotMatch",
        "ExpiredToken",
        "InvalidToken",
        "TokenRefreshRequired",
        "InvalidClientTokenId",
        "UnrecognizedClientException",
    }
)
_ACCESS_DENIED_CODES = frozenset({"AccessDenied", "403", "AllAccessDisabled", "AccountProblem"})
_BUCKET_MISSING_CODES = frozenset({"NoSuchBucket", "404", "NotFound"})
_NETWORK_ERRORS = (
    EndpointConnectionError,
    ConnectTimeoutError,
    ReadTimeoutError,
    ConnectionClosedError,
)

_STATUS_FOR_ERROR: dict[type[S3ConnectorError], ConnectionStatus] = {
    S3CredentialsError: ConnectionStatus.INVALID_CREDENTIALS,
    S3AccessDeniedError: ConnectionStatus.ACCESS_DENIED,
    S3BucketNotFoundError: ConnectionStatus.BUCKET_NOT_FOUND,
    S3NetworkError: ConnectionStatus.NETWORK_ERROR,
}
_MESSAGES: dict[ConnectionStatus, str] = {
    ConnectionStatus.OK: "Bucket is accessible",
    ConnectionStatus.INVALID_CREDENTIALS: "AWS credentials are missing, invalid or expired",
    ConnectionStatus.ACCESS_DENIED: "Access to the bucket was denied (check s3:ListBucket)",
    ConnectionStatus.BUCKET_NOT_FOUND: "The bucket does not exist or is not visible",
    ConnectionStatus.NETWORK_ERROR: "S3 endpoint could not be reached (network or timeout)",
    ConnectionStatus.ERROR: "S3 request failed",
}


def translate_error(exc: BaseException, *, bucket: str, ref: str | None = None) -> S3ConnectorError:
    """Map a boto/botocore exception to a log-safe :class:`S3ConnectorError`."""
    where = f"bucket {bucket}" + (f", object {ref}" if ref else "")
    if isinstance(exc, (NoCredentialsError, PartialCredentialsError)):
        return S3CredentialsError(f"No usable AWS credentials ({where})")
    if isinstance(exc, _NETWORK_ERRORS):
        return S3NetworkError(
            f"S3 endpoint unreachable or timed out ({where}; {type(exc).__name__})"
        )
    code = error_code(exc)
    if isinstance(exc, ClientError):
        if code in _CREDENTIAL_CODES:
            return S3CredentialsError(f"AWS rejected the credentials ({where}; {code})")
        if code in _ACCESS_DENIED_CODES:
            return S3AccessDeniedError(f"Access denied ({where}; {code})")
        if code == "NoSuchKey":
            return S3ObjectNotFoundError(f"Object not found ({where})")
        if code in _BUCKET_MISSING_CODES and ref is None:
            return S3BucketNotFoundError(f"Bucket not found ({where})")
        if code == "NoSuchBucket":
            return S3BucketNotFoundError(f"Bucket not found ({where})")
    return S3ConnectorError(f"S3 request failed ({where}; {code})", code=f"aws:{code}")


def _utc(value: object) -> datetime | None:
    if not isinstance(value, datetime):
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class S3Connector:
    """Read-only connector for one bucket (and optional prefix)."""

    def __init__(self, config: S3ConnectorConfig, client: Any = None) -> None:
        """``client`` defaults to one built from the standard AWS credential chain; any
        client passed in (e.g. a stubbed one in tests) is wrapped read-only."""
        self.config = config
        if config.protect_sdk_debug_logs:
            protect_sdk_debug_logs()
            remember_object_key(config.prefix)
        self._client = ReadOnlyS3Client(client) if client is not None else create_s3_client(config)

    # ------------------------------------------------------------------ helpers

    def _raise(self, exc: BaseException, ref: str | None = None) -> NoReturn:
        error = translate_error(exc, bucket=self.config.bucket, ref=ref)
        logger.warning("S3 %s: %s", error.code, error)
        raise error from None

    def _guard_logs(self, key: str | None = None) -> None:
        """Re-attach the SDK log redaction filter (covers loggers botocore created
        lazily since the last call) and register ``key`` for scrubbing."""
        if self.config.protect_sdk_debug_logs:
            attach_redaction_filter()
            if key:
                remember_object_key(key)

    # ------------------------------------------------------------------ connection

    def test_connection(self) -> ConnectionResult:
        """Check that the bucket is reachable with the current credentials."""
        bucket = self.config.bucket
        self._guard_logs()
        try:
            response = self._client.head_bucket(Bucket=bucket)
        except (ClientError, BotoCoreError) as exc:
            error = translate_error(exc, bucket=bucket)
            status = _STATUS_FOR_ERROR.get(type(error), ConnectionStatus.ERROR)
            logger.info("S3 connection test for bucket %s failed: %s", bucket, error.code)
            return ConnectionResult(False, status, bucket, _MESSAGES[status])
        headers = response.get("ResponseMetadata", {}).get("HTTPHeaders", {})
        region = response.get("BucketRegion") or headers.get("x-amz-bucket-region")
        logger.info("S3 connection test for bucket %s succeeded", bucket)
        return ConnectionResult(
            True, ConnectionStatus.OK, bucket, _MESSAGES[ConnectionStatus.OK], region
        )

    # ------------------------------------------------------------------ discovery

    def iter_assets(self) -> Iterator[S3ObjectAsset]:
        """Yield every object under the prefix, page by page. No content is read.

        Zero-byte "folder" markers (keys ending in ``/``) are skipped.
        """
        bucket = self.config.bucket
        self._guard_logs()
        params: dict[str, Any] = {
            "Bucket": bucket,
            "PaginationConfig": {"PageSize": self.config.page_size},
        }
        if self.config.prefix:
            params["Prefix"] = self.config.prefix
        pages = 0
        try:
            for page in self._client.get_paginator("list_objects_v2").paginate(**params):
                pages += 1
                for obj in page.get("Contents", []):
                    key = obj.get("Key")
                    if not isinstance(key, str) or (key.endswith("/") and not obj.get("Size")):
                        continue
                    yield S3ObjectAsset(
                        bucket=bucket,
                        key=key,
                        size_bytes=int(obj.get("Size", 0)),
                        etag=ObjectVersion.of(obj.get("ETag"), None).etag,
                        last_modified=_utc(obj.get("LastModified")),
                        storage_class=obj.get("StorageClass"),
                    )
        except (ClientError, BotoCoreError) as exc:
            self._raise(exc)
        logger.debug("Listed %d page(s) from bucket %s", pages, bucket)

    def list_assets(self, *, limit: int | None = None) -> list[S3ObjectAsset]:
        """All objects under the prefix (optionally the first ``limit``)."""
        assets: list[S3ObjectAsset] = []
        for asset in self.iter_assets():
            if limit is not None and len(assets) >= limit:
                break
            assets.append(asset)
        logger.info("Discovered %d object(s) in bucket %s", len(assets), self.config.bucket)
        return assets

    # ------------------------------------------------------------------ content

    def sample(self, asset: S3ObjectAsset) -> ObjectSample:
        """Read at most ``max_object_bytes`` of ``asset`` and parse it in memory.

        Unsupported extensions and zero-byte objects are not downloaded.

        Raises:
            S3ObjectNotFoundError, S3AccessDeniedError, S3CredentialsError,
            S3NetworkError, S3ConnectorError: log-safe errors (no key, no content).
        """
        ref = key_ref(asset.key)
        fmt = format_for_extension(asset.file_extension)
        if fmt is ObjectFormat.UNSUPPORTED or asset.size_bytes == 0:
            status = (
                ParseStatus.UNSUPPORTED if fmt is ObjectFormat.UNSUPPORTED else ParseStatus.EMPTY
            )
            if status is ParseStatus.UNSUPPORTED:
                logger.info("Skipped %s: unsupported format", ref)
            schema = ObjectSchema(
                bucket=asset.bucket,
                key_ref=ref,
                format=fmt,
                status=status,
                size_bytes=asset.size_bytes,
            )
            return ObjectSample(schema, [])

        limit = self.config.max_object_bytes
        data, total_size, content_type = self._read_prefix(asset.key, ref, limit)
        cap_hit = len(data) > limit or (total_size is not None and total_size > limit)
        data = data[:limit]
        parsed = parse_content(fmt, data, cap_hit=cap_hit, max_rows=self.config.max_rows)
        schema = ObjectSchema(
            bucket=asset.bucket,
            key_ref=ref,
            format=parsed.format or fmt,
            status=parsed.status,
            columns=parsed.columns,
            record_count=len(parsed.rows),
            size_bytes=total_size if total_size is not None else asset.size_bytes,
            bytes_read=len(data),
            cap_hit=cap_hit,
            row_cap_hit=parsed.row_cap_hit,
            content_type=content_type,
            decode_errors=parsed.decode_errors,
            notes=parsed.notes,
        )
        logger.info(
            "Sampled %s: %d byte(s) read, cap_hit=%s, status=%s, %d record(s)",
            ref,
            len(data),
            cap_hit,
            parsed.status.value,
            len(parsed.rows),
        )
        return ObjectSample(schema, parsed.rows)

    def _read_prefix(self, key: str, ref: str, limit: int) -> tuple[bytes, int | None, str | None]:
        """``GetObject`` for bytes ``0..limit`` (one byte more than the cap, to detect
        oversize objects even if the listed size is stale). The body read is bounded too,
        so an object is never fully downloaded."""
        self._guard_logs(key)
        try:
            response = self._client.get_object(
                Bucket=self.config.bucket, Key=key, Range=f"bytes=0-{limit}"
            )
        except ClientError as exc:
            if error_code(exc) == "InvalidRange":  # zero-byte object
                return b"", 0, None
            self._raise(exc, ref)
        except BotoCoreError as exc:
            self._raise(exc, ref)
        body = response["Body"]
        try:
            data: bytes = body.read(limit + 1)
        except (BotoCoreError, OSError) as exc:
            self._raise(exc, ref)
        finally:
            body.close()
        return data, _total_size(response), response.get("ContentType")

    def get_schema(self, asset: S3ObjectAsset) -> ObjectSchema:
        """Structure (format, columns / field paths, counts) without any values."""
        return self.sample(asset).schema

    def stream(self, assets: Iterable[S3ObjectAsset]) -> Iterator[ObjectSample]:
        """Sample objects one at a time (bounded memory). Objects deleted since listing
        are skipped with a log entry; other errors propagate."""
        for asset in assets:
            try:
                yield self.sample(asset)
            except S3ObjectNotFoundError:
                logger.info("Skipped %s: object no longer exists", key_ref(asset.key))

    # ------------------------------------------------------------------ posture & change

    def security_posture(self) -> BucketSecurityPosture:
        """Region, default encryption and public access block (never raises for AWS errors)."""
        self._guard_logs()
        return collect_posture(self._client, self.config.bucket)

    def plan_incremental_scan_from_store(self, store: LocalSnapshotStore) -> ScanPlan:
        """List objects and plan against the durable local snapshot (survives restarts)."""
        plan = store.plan(self.config.bucket, self.config.prefix, self.iter_assets())
        logger.info("Incremental plan for bucket %s: %s", self.config.bucket, plan.counts())
        return plan

    def save_snapshot(self, store: LocalSnapshotStore, assets: Iterable[S3ObjectAsset]) -> int:
        """Persist the scanned state. Pass only objects scanned successfully or skipped
        as unchanged, so failed objects are retried on the next run."""
        return store.save(self.config.bucket, self.config.prefix, assets)

    def plan_incremental_scan(self, previous: Mapping[str, ObjectVersion] | None) -> ScanPlan:
        """List objects and decide which need (re)scanning against ``previous``."""
        plan = plan_incremental_scan(previous, self.iter_assets())
        logger.info("Incremental plan for bucket %s: %s", self.config.bucket, plan.counts())
        return plan


def _total_size(response: Mapping[str, Any]) -> int | None:
    """Total object size from ``Content-Range: bytes 0-N/TOTAL`` (or ContentLength)."""
    content_range = response.get("ContentRange")
    if isinstance(content_range, str) and "/" in content_range:
        total = content_range.rsplit("/", 1)[1]
        if total.isdigit():
            return int(total)
    if content_range is None and isinstance(response.get("ContentLength"), int):
        # No Range applied (object smaller than the range): the whole object was returned.
        return int(response["ContentLength"])
    return None
