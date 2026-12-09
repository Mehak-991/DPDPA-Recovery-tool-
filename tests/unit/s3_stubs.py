"""Shared helpers for S3 connector tests: an UNSIGNED botocore client + Stubber.

No credentials are used, no request ever leaves the process (the Stubber answers every
call), and all object content is SYNTHETIC.
"""

import io
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

import botocore.session
from botocore import UNSIGNED
from botocore.config import Config
from botocore.response import StreamingBody
from botocore.stub import Stubber

from agent.connectors.s3 import S3Connector, S3ConnectorConfig, S3ObjectAsset

BUCKET = "synthetic-dpdpa-bucket"
T0 = datetime(2026, 12, 1, 10, 30, 0, tzinfo=UTC)


def raw_client() -> Any:
    session = botocore.session.Session()
    return session.create_client(
        "s3", region_name="ap-south-1", config=Config(signature_version=UNSIGNED)
    )


@contextmanager
def stubbed(**config: Any) -> Iterator[tuple[S3Connector, Stubber, Any]]:
    """Yield ``(connector, stubber, raw_client)``; asserts every stub was consumed."""
    client = raw_client()
    stubber = Stubber(client)
    connector = S3Connector(S3ConnectorConfig(bucket=BUCKET, **config), client)
    with stubber:
        yield connector, stubber, client
        stubber.assert_no_pending_responses()


def obj(key: str, size: int = 10, etag: str = '"etag-1"', ts: datetime = T0) -> dict[str, Any]:
    return {"Key": key, "Size": size, "ETag": etag, "LastModified": ts, "StorageClass": "STANDARD"}


def asset(key: str, size: int) -> S3ObjectAsset:
    return S3ObjectAsset(BUCKET, key, size, "etag-1", T0)


def get_object_response(
    data: bytes, *, total: int | None = None, content_type: str = "text/plain"
) -> dict[str, Any]:
    """A ranged GetObject response returning ``data`` (``total`` = full object size)."""
    total = len(data) if total is None else total
    response: dict[str, Any] = {
        "Body": StreamingBody(io.BytesIO(data), len(data)),
        "ContentLength": len(data),
        "ContentType": content_type,
    }
    if total > 0:
        response["ContentRange"] = f"bytes 0-{max(len(data) - 1, 0)}/{total}"
    return response


def expect_get(stubber: Stubber, key: str, limit: int, response: dict[str, Any]) -> None:
    stubber.add_response(
        "get_object", response, {"Bucket": BUCKET, "Key": key, "Range": f"bytes=0-{limit}"}
    )
