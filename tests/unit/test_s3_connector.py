"""S3 connector tests with botocore Stubber (no network, no credentials, SYNTHETIC data)."""

import json
from datetime import timedelta
from typing import Any

import pytest
from botocore.exceptions import EndpointConnectionError, NoCredentialsError, ReadTimeoutError

from agent.classifier.categories import PIICategory
from agent.classifier.findings import build_findings
from agent.connectors.s3 import (
    DEFAULT_MAX_OBJECT_BYTES,
    ChangeDecision,
    ConnectionStatus,
    ObjectFormat,
    ObjectVersion,
    ParseStatus,
    S3AccessDeniedError,
    S3BucketNotFoundError,
    S3CredentialsError,
    S3NetworkError,
    S3ObjectNotFoundError,
)
from tests.unit.s3_stubs import (
    BUCKET,
    T0,
    asset,
    expect_get,
    get_object_response,
    obj,
    stubbed,
)

# --------------------------------------------------------------------------- connection


def test_successful_connection() -> None:
    with stubbed() as (connector, stubber, _):
        stubber.add_response("head_bucket", {"BucketRegion": "ap-south-1"}, {"Bucket": BUCKET})
        result = connector.test_connection()
    assert result.ok and result.status is ConnectionStatus.OK
    assert result.region == "ap-south-1"


@pytest.mark.parametrize(
    ("code", "http", "status"),
    [
        ("403", 403, ConnectionStatus.ACCESS_DENIED),
        ("AccessDenied", 403, ConnectionStatus.ACCESS_DENIED),
        ("404", 404, ConnectionStatus.BUCKET_NOT_FOUND),
        ("NoSuchBucket", 404, ConnectionStatus.BUCKET_NOT_FOUND),
        ("InvalidAccessKeyId", 403, ConnectionStatus.INVALID_CREDENTIALS),
        ("SignatureDoesNotMatch", 403, ConnectionStatus.INVALID_CREDENTIALS),
        ("ExpiredToken", 400, ConnectionStatus.INVALID_CREDENTIALS),
        ("SlowDown", 503, ConnectionStatus.ERROR),
    ],
)
def test_connection_failures_are_structured(code: str, http: int, status: ConnectionStatus) -> None:
    with stubbed() as (connector, stubber, _):
        stubber.add_client_error(
            "head_bucket",
            service_error_code=code,
            service_message="Raw AWS message with request id SENTINEL-REQ-123",
            http_status_code=http,
        )
        result = connector.test_connection()
    assert not result.ok and result.status is status
    assert "SENTINEL-REQ-123" not in result.message


@pytest.mark.parametrize(
    ("exc", "status"),
    [
        (
            EndpointConnectionError(endpoint_url="https://s3.example.invalid"),
            ConnectionStatus.NETWORK_ERROR,
        ),
        (
            ReadTimeoutError(endpoint_url="https://s3.example.invalid"),
            ConnectionStatus.NETWORK_ERROR,
        ),
        (NoCredentialsError(), ConnectionStatus.INVALID_CREDENTIALS),
    ],
)
def test_connection_network_and_credential_errors(
    exc: Exception, status: ConnectionStatus, monkeypatch: pytest.MonkeyPatch
) -> None:
    with stubbed() as (connector, _, client):

        def boom(**_: Any) -> Any:
            raise exc

        monkeypatch.setattr(client, "head_bucket", boom)
        result = connector.test_connection()
    assert result.status is status and not result.ok


# --------------------------------------------------------------------------- discovery


def test_list_assets_metadata_without_download() -> None:
    with stubbed(prefix="exports/") as (connector, stubber, _):
        stubber.add_response(
            "list_objects_v2",
            {
                "IsTruncated": False,
                "KeyCount": 3,
                "Contents": [
                    obj("exports/", size=0),  # folder marker, skipped
                    obj("exports/Customers.CSV", size=2048, etag='"abc-2"'),
                    obj("exports/readme", size=5),
                ],
            },
            {"Bucket": BUCKET, "Prefix": "exports/", "MaxKeys": 1000},
        )
        assets = connector.list_assets()
    assert [a.key for a in assets] == ["exports/Customers.CSV", "exports/readme"]
    first = assets[0]
    assert first.bucket == BUCKET
    assert first.file_name == "Customers.CSV"
    assert first.file_extension == "csv"
    assert first.size_bytes == 2048
    assert first.etag == "abc-2"  # quotes stripped, opaque
    assert first.last_modified == T0 and first.last_modified.tzinfo is not None
    assert first.content_type is None  # not returned by ListObjectsV2
    assert assets[1].file_extension == ""


def test_list_assets_pagination() -> None:
    with stubbed(page_size=2) as (connector, stubber, _):
        stubber.add_response(
            "list_objects_v2",
            {
                "IsTruncated": True,
                "NextContinuationToken": "token-1",
                "Contents": [obj("a.csv"), obj("b.csv")],
            },
            {"Bucket": BUCKET, "MaxKeys": 2},
        )
        stubber.add_response(
            "list_objects_v2",
            {"IsTruncated": False, "Contents": [obj("c.json")]},
            {"Bucket": BUCKET, "MaxKeys": 2, "ContinuationToken": "token-1"},
        )
        assets = connector.list_assets()
    assert [a.key for a in assets] == ["a.csv", "b.csv", "c.json"]


def test_list_assets_empty_bucket() -> None:
    with stubbed() as (connector, stubber, _):
        stubber.add_response("list_objects_v2", {"IsTruncated": False, "KeyCount": 0})
        assert connector.list_assets() == []


@pytest.mark.parametrize(
    ("code", "error"),
    [
        ("NoSuchBucket", S3BucketNotFoundError),
        ("AccessDenied", S3AccessDeniedError),
        ("InvalidAccessKeyId", S3CredentialsError),
    ],
)
def test_list_assets_errors(code: str, error: type[Exception]) -> None:
    with stubbed() as (connector, stubber, _):
        stubber.add_client_error("list_objects_v2", service_error_code=code, http_status_code=403)
        with pytest.raises(error):
            connector.list_assets()


# --------------------------------------------------------------------------- sampling


def test_csv_sample_and_schema() -> None:
    data = b"name,email,mobile\nTest A,a@example.com,9876543210\n"
    with stubbed() as (connector, stubber, _):
        expect_get(
            stubber,
            "people.csv",
            DEFAULT_MAX_OBJECT_BYTES,
            get_object_response(data, content_type="text/csv"),
        )
        sample = connector.sample(asset("people.csv", len(data)))
    s = sample.schema
    assert (s.format, s.status) == (ObjectFormat.CSV, ParseStatus.OK)
    assert s.columns == ("name", "email", "mobile")
    assert s.content_type == "text/csv"
    assert (s.cap_hit, s.bytes_read, s.size_bytes, s.record_count) == (
        False,
        len(data),
        len(data),
        1,
    )
    assert sample.rows == [("Test A", "a@example.com", "9876543210")]


def test_json_schema_fields_without_values() -> None:
    data = json.dumps([{"customer": {"email": "a@example.com"}, "pan": "ABCPE1234F"}]).encode()
    with stubbed() as (connector, stubber, _):
        expect_get(stubber, "dump.json", DEFAULT_MAX_OBJECT_BYTES, get_object_response(data))
        schema = connector.get_schema(asset("dump.json", len(data)))
    assert schema.columns == ("customer.email", "pan")
    assert "a@example.com" not in repr(schema) and "ABCPE1234F" not in repr(schema)


def test_txt_sample() -> None:
    data = b"call 9876543210 tomorrow\nno identifiers\n"
    with stubbed() as (connector, stubber, _):
        expect_get(stubber, "notes.txt", DEFAULT_MAX_OBJECT_BYTES, get_object_response(data))
        sample = connector.sample(asset("notes.txt", len(data)))
    assert sample.columns == ("line",) and sample.row_count == 2
    assert sample.schema.format is ObjectFormat.TEXT


def test_unsupported_extension_not_downloaded() -> None:
    with stubbed() as (connector, _, _):  # no get_object stubbed: a call would fail
        sample = connector.sample(asset("scan.pdf", 1_000))
    assert sample.schema.status is ParseStatus.UNSUPPORTED
    assert sample.rows == [] and sample.schema.bytes_read == 0


def test_zero_byte_object_not_downloaded() -> None:
    with stubbed() as (connector, _, _):
        assert connector.sample(asset("empty.csv", 0)).schema.status is ParseStatus.EMPTY


def test_oversized_object_sets_cap_hit_and_reads_only_the_prefix() -> None:
    limit = 64
    total = 10_000
    full = b"line with text\n" * 700
    served = full[: limit + 1]  # what S3 returns for Range bytes=0-64
    with stubbed(max_object_bytes=limit) as (connector, stubber, _):
        expect_get(stubber, "big.txt", limit, get_object_response(served, total=total))
        sample = connector.sample(asset("big.txt", total))
    s = sample.schema
    assert s.cap_hit is True
    assert s.bytes_read == limit and s.size_bytes == total
    assert s.status is ParseStatus.PARTIAL
    assert all(r == ("line with text",) for r in sample.rows)


def test_object_exactly_at_limit_is_not_capped() -> None:
    data = b"a,b\n1,2\n"
    with stubbed(max_object_bytes=len(data)) as (connector, stubber, _):
        expect_get(stubber, "exact.csv", len(data), get_object_response(data))
        sample = connector.sample(asset("exact.csv", len(data)))
    assert sample.cap_hit is False and sample.schema.status is ParseStatus.OK


def test_cap_enforced_even_if_server_ignores_range() -> None:
    limit = 32
    data = b"x\n" * 500  # full object, as if Range were ignored
    with stubbed(max_object_bytes=limit) as (connector, stubber, _):
        response = get_object_response(data)
        response.pop("ContentRange")
        expect_get(stubber, "ignored.txt", limit, response)
        sample = connector.sample(asset("ignored.txt", 10))  # stale listed size
    assert sample.cap_hit is True
    assert sample.schema.bytes_read == limit


def test_truncated_json_reports_limitation() -> None:
    limit = 50
    doc = json.dumps([{"email": f"user{i}@example.com"} for i in range(50)]).encode()
    with stubbed(max_object_bytes=limit) as (connector, stubber, _):
        expect_get(
            stubber, "big.json", limit, get_object_response(doc[: limit + 1], total=len(doc))
        )
        schema = connector.get_schema(asset("big.json", len(doc)))
    assert schema.cap_hit
    assert schema.status is ParseStatus.TRUNCATED_UNPARSEABLE
    assert schema.columns == () and schema.record_count == 0


def test_malformed_csv_is_reported_not_raised() -> None:
    data = b'a,b\n1,2\n"3,4\n'
    with stubbed() as (connector, stubber, _):
        expect_get(stubber, "bad.csv", DEFAULT_MAX_OBJECT_BYTES, get_object_response(data))
        schema = connector.get_schema(asset("bad.csv", len(data)))
    assert schema.status is ParseStatus.MALFORMED


def test_invalid_range_on_empty_object() -> None:
    with stubbed() as (connector, stubber, _):
        stubber.add_client_error(
            "get_object", service_error_code="InvalidRange", http_status_code=416
        )
        sample = connector.sample(asset("now-empty.csv", 5))
    assert sample.schema.status is ParseStatus.EMPTY


@pytest.mark.parametrize(
    ("code", "error"),
    [("NoSuchKey", S3ObjectNotFoundError), ("AccessDenied", S3AccessDeniedError)],
)
def test_sample_errors(code: str, error: type[Exception]) -> None:
    with stubbed() as (connector, stubber, _):
        stubber.add_client_error("get_object", service_error_code=code, http_status_code=404)
        with pytest.raises(error):
            connector.sample(asset("x.csv", 5))


def test_sample_network_error(monkeypatch: pytest.MonkeyPatch) -> None:
    with stubbed() as (connector, _, client):

        def boom(**_: Any) -> Any:
            raise EndpointConnectionError(endpoint_url="https://s3.example.invalid")

        monkeypatch.setattr(client, "get_object", boom)
        with pytest.raises(S3NetworkError):
            connector.sample(asset("x.csv", 5))


def test_stream_skips_deleted_objects() -> None:
    data = b"a\n1\n"
    with stubbed() as (connector, stubber, _):
        stubber.add_client_error("get_object", service_error_code="NoSuchKey", http_status_code=404)
        expect_get(stubber, "b.csv", DEFAULT_MAX_OBJECT_BYTES, get_object_response(data))
        samples = list(connector.stream([asset("a.csv", 4), asset("b.csv", 4)]))
    assert len(samples) == 1 and samples[0].rows == [("1",)]


def test_sample_feeds_the_existing_classifier() -> None:
    data = b"customer_email,mobile_no\na@example.com,9876543210\nb@example.com,9123456780\n"
    with stubbed() as (connector, stubber, _):
        expect_get(stubber, "c.csv", DEFAULT_MAX_OBJECT_BYTES, get_object_response(data))
        sample = connector.sample(asset("c.csv", len(data)))
    findings = {(f.column, f.category): f for f in build_findings(sample.rows, sample.columns)}
    assert findings[("customer_email", PIICategory.EMAIL)].match_count == 2
    assert findings[("mobile_no", PIICategory.INDIAN_MOBILE)].match_count == 2


# --------------------------------------------------------------------------- incremental


def test_connector_incremental_plan() -> None:
    previous = {
        "same.csv": ObjectVersion.of("etag-1", T0),
        "edited.csv": ObjectVersion.of("etag-0", T0),
        "touched.csv": ObjectVersion.of("etag-1", T0 - timedelta(hours=1)),
    }
    with stubbed() as (connector, stubber, _):
        stubber.add_response(
            "list_objects_v2",
            {
                "IsTruncated": False,
                "Contents": [
                    obj("same.csv"),
                    obj("edited.csv"),
                    obj("touched.csv"),
                    obj("new.csv"),
                ],
            },
        )
        plan = connector.plan_incremental_scan(previous)
    decisions = {a.key: d for a, d in plan.decisions}
    assert decisions == {
        "same.csv": ChangeDecision.UNCHANGED,
        "edited.csv": ChangeDecision.ETAG_CHANGED,
        "touched.csv": ChangeDecision.MODIFIED,
        "new.csv": ChangeDecision.NEW,
    }
