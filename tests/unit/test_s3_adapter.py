"""S3 adapter tests (Stubber; no network, no credentials). All content SYNTHETIC."""

import json
import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from botocore.exceptions import EndpointConnectionError

from agent.classifier.findings import build_findings
from agent.connectors.contract import AssetKind, AssetRef, ConnectionState, ResultStatus
from agent.connectors.errors import (
    ConnectorAuthenticationError,
    ConnectorAuthorizationError,
    ConnectorConfigurationError,
    ConnectorConnectionError,
    ConnectorNotFoundError,
    ErrorCategory,
    UnsupportedOperationError,
)
from agent.connectors.registry import build_default_registry
from agent.connectors.s3 import (
    DEFAULT_MAX_OBJECT_BYTES,
    BucketSecurityPosture,
    LocalSnapshotStore,
    S3ConnectorConfig,
    S3ReadOnlyViolationError,
    key_ref,
)
from agent.connectors.s3_adapter import S3SourceConnector
from tests.pii_sentinels import SENTINELS, assert_no_leak
from tests.unit.s3_stubs import BUCKET, T0, expect_get, get_object_response, obj, raw_client

SENTINEL_KEY = "customers/9876543210/kyc-zq7sentinel.csv"


@pytest.fixture(autouse=True)
def _enable_agent_loggers() -> Iterator[None]:
    for name in list(logging.root.manager.loggerDict):
        if name.startswith("agent"):
            logging.getLogger(name).disabled = False
    yield


class Harness:
    def __init__(self, tmp_path: Path | None = None, **config: Any) -> None:
        from botocore.stub import Stubber

        self.client = raw_client()
        self.stubber = Stubber(self.client)
        store = LocalSnapshotStore(tmp_path) if tmp_path else None
        connector = build_default_registry().create(
            "s3",
            S3ConnectorConfig(bucket=BUCKET, **config),
            client=self.client,
            snapshot_store=store,
        )
        assert isinstance(connector, S3SourceConnector)
        self.connector = connector

    def list_response(self, *keys: str, size: int = 10) -> None:
        self.stubber.add_response(
            "list_objects_v2",
            {"IsTruncated": False, "Contents": [obj(k, size=size) for k in keys]},
        )


@pytest.fixture
def h() -> Iterator[Harness]:
    harness = Harness()
    with harness.stubber:
        yield harness
        harness.stubber.assert_no_pending_responses()


def _asset(h: Harness, key: str, size: int) -> AssetRef:
    h.list_response(key, size=size)
    [asset] = h.connector.list_assets()
    return asset


def test_test_connection_maps_states(h: Harness) -> None:
    h.stubber.add_response("head_bucket", {"BucketRegion": "ap-south-1"}, {"Bucket": BUCKET})
    ok = h.connector.test_connection()
    assert ok.ok and ok.state is ConnectionState.OK and ok.details == {"region": "ap-south-1"}
    h.stubber.add_client_error("head_bucket", service_error_code="403", http_status_code=403)
    denied = h.connector.test_connection()
    assert not denied.ok and denied.state is ConnectionState.ACCESS_DENIED


def test_list_assets_gives_log_safe_refs(h: Harness) -> None:
    h.list_response(SENTINEL_KEY, "exports/b.json")
    assets = h.connector.list_assets()
    first = assets[0]
    assert first.source_type == "s3" and first.kind is AssetKind.OBJECT
    assert first.asset_id == key_ref(SENTINEL_KEY)
    assert first.container == BUCKET and first.size_bytes == 10
    assert first.etag == "etag-1" and first.last_modified == T0
    assert first.name == "kyc-zq7sentinel.csv"
    assert "9876543210" not in repr(first) and "zq7sentinel" not in repr(first)


def test_get_schema_and_sample(h: Harness) -> None:
    data = b"customer_email,mobile_no\na@example.com,9876543210\n"
    asset = _asset(h, "people.csv", len(data))
    expect_get(h.stubber, "people.csv", DEFAULT_MAX_OBJECT_BYTES, get_object_response(data))
    expect_get(h.stubber, "people.csv", DEFAULT_MAX_OBJECT_BYTES, get_object_response(data))
    schema = h.connector.get_schema(asset)
    assert schema.field_names == ("customer_email", "mobile_no")
    assert schema.format == "csv" and schema.status is ResultStatus.OK and schema.sampleable
    batch = h.connector.sample(asset)
    assert batch.rows == [("a@example.com", "9876543210")]
    assert (batch.limited, batch.complete, batch.status) == (False, True, ResultStatus.OK)
    assert batch.method == "s3_get_object_range:csv"
    findings = build_findings(batch.rows, batch.columns)
    assert {f.category.value for f in findings if f.is_reportable} >= {"email", "indian_mobile"}


def test_cap_hit_maps_to_limited_and_incomplete() -> None:
    h = Harness(max_object_bytes=16)
    with h.stubber:
        asset = _asset(h, "big.txt", 10_000)
        body = b"line of text\n" * 10
        expect_get(h.stubber, "big.txt", 16, get_object_response(body[:17], total=10_000))
        batch = h.connector.sample(asset)
    assert batch.limited is True and batch.complete is False
    assert batch.status is ResultStatus.PARTIAL


def test_unsupported_format_schema(h: Harness) -> None:
    asset = _asset(h, "scan.pdf", 100)
    schema = h.connector.get_schema(asset)  # no download stubbed: none happens
    assert schema.status is ResultStatus.UNSUPPORTED and not schema.sampleable


def test_column_selection_is_unsupported_for_objects(h: Harness) -> None:
    asset = _asset(h, "a.csv", 5)
    with pytest.raises(UnsupportedOperationError, match="column selection"):
        h.connector.sample(asset, columns=["email"])


def test_stream_keeps_batches_paired_and_skips_deleted(h: Harness) -> None:
    h.list_response("a.csv", "gone.csv", "c.csv", size=4)
    assets = h.connector.list_assets()
    expect_get(h.stubber, "a.csv", DEFAULT_MAX_OBJECT_BYTES, get_object_response(b"x\na\n"))
    h.stubber.add_client_error("get_object", service_error_code="NoSuchKey", http_status_code=404)
    expect_get(h.stubber, "c.csv", DEFAULT_MAX_OBJECT_BYTES, get_object_response(b"x\nc\n"))
    batches = list(h.connector.stream(assets))
    assert [b.asset.asset_id for b in batches] == [key_ref("a.csv"), key_ref("c.csv")]
    assert [b.rows for b in batches] == [[("a",)], [("c",)]]


@pytest.mark.parametrize(
    ("op", "code", "error"),
    [
        ("list", "NoSuchBucket", ConnectorNotFoundError),
        ("list", "AccessDenied", ConnectorAuthorizationError),
        ("list", "InvalidAccessKeyId", ConnectorAuthenticationError),
        ("sample", "NoSuchKey", ConnectorNotFoundError),
        ("sample", "AccessDenied", ConnectorAuthorizationError),
        ("sample", "SlowDown", None),
    ],
)
def test_errors_are_standardised(h: Harness, op: str, code: str, error: Any) -> None:
    if op == "list":
        h.stubber.add_client_error("list_objects_v2", service_error_code=code, http_status_code=403)
        call = h.connector.list_assets
        default = ErrorCategory.ASSET_DISCOVERY
    else:
        asset = _asset(h, SENTINEL_KEY, 5)
        h.stubber.add_client_error(
            "get_object",
            service_error_code=code,
            service_message=f"raw message about {SENTINEL_KEY}",
            http_status_code=404,
        )

        def call() -> Any:
            return h.connector.sample(asset)

        default = ErrorCategory.SAMPLING
    with pytest.raises(Exception) as exc_info:
        call()
    err = exc_info.value
    if error is not None:
        assert isinstance(err, error)
    else:
        assert err.category is default  # type: ignore[attr-defined]
    assert err.source_type == "s3"  # type: ignore[attr-defined]
    assert err.cause_type and err.cause_code  # type: ignore[attr-defined]
    assert "9876543210" not in str(err) and "raw message" not in str(err)
    assert err.__cause__ is None


def test_network_error_is_connection_category(h: Harness, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_: Any, **__: Any) -> Any:
        raise EndpointConnectionError(endpoint_url="https://s3.example.invalid")

    monkeypatch.setattr(h.client, "get_paginator", lambda *_: type("P", (), {"paginate": boom})())
    with pytest.raises(ConnectorConnectionError):
        h.connector.list_assets()


def test_security_posture_passthrough(h: Harness) -> None:
    for op in ("get_bucket_location", "get_bucket_encryption", "get_public_access_block"):
        h.stubber.add_client_error(op, service_error_code="AccessDenied", http_status_code=403)
    posture = h.connector.security_posture()
    assert isinstance(posture, BucketSecurityPosture)
    assert posture.failed_checks() == ["region", "encryption", "public_access_block"]


def test_incremental_with_snapshot_store(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    with h.stubber:
        h.list_response("a.csv", "b.csv")
        first = h.connector.plan_incremental()
        assert len(first.to_scan) == 2
        h.list_response("a.csv", "b.csv")
        h.connector.save_snapshot(h.connector.list_assets())
        h.list_response("a.csv", "b.csv")
        second = h.connector.plan_incremental()
    assert second.to_scan == [] and len(second.skipped) == 2


def test_incremental_without_store_is_configuration_error(h: Harness) -> None:
    with pytest.raises(ConnectorConfigurationError, match="snapshot_store"):
        h.connector.plan_incremental()


def test_read_only_guard_preserved(h: Harness) -> None:
    with pytest.raises(S3ReadOnlyViolationError):
        h.connector.native._client.put_object  # noqa: B018


def test_foreign_asset_rejected(h: Harness) -> None:
    db_asset = AssetRef("postgresql", "public.t", AssetKind.TABLE, "t", native=("public", "t"))
    with pytest.raises(ConnectorConfigurationError, match="does not belong"):
        h.connector.sample(db_asset)


def test_no_pii_or_keys_in_logs_or_results(h: Harness, caplog: pytest.LogCaptureFixture) -> None:
    body = ("value\n" + "".join(f"{s.value}\n" for s in SENTINELS)).encode()
    with caplog.at_level(logging.DEBUG):
        asset = _asset(h, SENTINEL_KEY, len(body))
        expect_get(h.stubber, SENTINEL_KEY, DEFAULT_MAX_OBJECT_BYTES, get_object_response(body))
        batch = h.connector.sample(asset)
    rendered = caplog.text + repr(batch) + repr(asset) + repr(h.connector)
    rendered += json.dumps([batch.columns, batch.notes, batch.method])
    assert_no_leak(rendered, "S3 adapter logs and results")
    assert "9876543210" not in rendered and "customers/" not in rendered
    assert batch.row_count == len(SENTINELS)  # values still reach the classifier in memory
