"""Configuration, credential handling, read-only guard and leakage tests for S3.

All values are SYNTHETIC. Credentials used here are obviously fake sentinels and are
only placed in the process environment to prove they never reach logs or errors.
"""

import json
import logging
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from agent.connectors.s3 import (
    DEFAULT_MAX_OBJECT_BYTES,
    READ_ONLY_OPERATIONS,
    ReadOnlyS3Client,
    S3ConfigurationError,
    S3Connector,
    S3ConnectorConfig,
    S3ObjectNotFoundError,
    S3ReadOnlyViolationError,
    create_s3_client,
    key_ref,
)
from tests.pii_sentinels import SENTINELS, assert_no_leak
from tests.unit.s3_stubs import BUCKET, asset, expect_get, get_object_response, raw_client, stubbed

REPO_ROOT = Path(__file__).resolve().parents[2]
FAKE_KEY_ID = "zz-sentinel-fake-key-id-not-real"
FAKE_SECRET = "zz-sentinel-secret-not-real/0000000000000000"  # noqa: S105 - fake sentinel
FAKE_TOKEN = "zz-sentinel-session-token-not-real"  # noqa: S105 - fake sentinel


@pytest.fixture(autouse=True)
def _enable_agent_loggers() -> Iterator[None]:
    """Alembic's fileConfig (integration fixtures) disables existing loggers; undo it."""
    for name in list(logging.root.manager.loggerDict):
        if name.startswith("agent"):
            logging.getLogger(name).disabled = False
    yield


@pytest.fixture
def fake_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", FAKE_KEY_ID)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", FAKE_SECRET)
    monkeypatch.setenv("AWS_SESSION_TOKEN", FAKE_TOKEN)
    monkeypatch.delenv("AWS_PROFILE", raising=False)


def assert_no_credentials(text: str, where: str) -> None:
    for name, secret in (("key id", FAKE_KEY_ID), ("secret", FAKE_SECRET), ("token", FAKE_TOKEN)):
        if secret in text:
            pytest.fail(f"credential ({name}) leaked in {where}", pytrace=False)


# --------------------------------------------------------------------------- config


def test_config_defaults() -> None:
    cfg = S3ConnectorConfig(bucket=BUCKET)
    assert cfg.max_object_bytes == DEFAULT_MAX_OBJECT_BYTES == 5 * 1024 * 1024
    assert cfg.max_rows == 1000
    assert not hasattr(cfg, "aws_access_key_id") and not hasattr(cfg, "aws_secret_access_key")


@pytest.mark.parametrize(
    "kwargs",
    [
        {"bucket": "Upper_Case"},
        {"bucket": "ab"},
        {"bucket": "a..b"},
        {"bucket": "-leading"},
        {"bucket": BUCKET, "region": "not a region"},
        {"bucket": BUCKET, "max_object_bytes": 0},
        {"bucket": BUCKET, "max_object_bytes": 10**10},
        {"bucket": BUCKET, "max_rows": 5000},
        {"bucket": BUCKET, "profile": "  "},
    ],
)
def test_config_validation(kwargs: dict[str, Any]) -> None:
    with pytest.raises(S3ConfigurationError):
        S3ConnectorConfig(**kwargs)


def test_config_from_env_reads_no_credentials() -> None:
    env = {
        "S3_BUCKET": BUCKET,
        "S3_PREFIX": "exports/",
        "AWS_DEFAULT_REGION": "ap-south-1",
        "AWS_PROFILE": "scanner-readonly",
        "S3_MAX_OBJECT_BYTES": "1048576",
        "AWS_ACCESS_KEY_ID": FAKE_KEY_ID,
        "AWS_SECRET_ACCESS_KEY": FAKE_SECRET,
    }
    cfg = S3ConnectorConfig.from_env(env)
    assert (cfg.bucket, cfg.prefix, cfg.region, cfg.profile) == (
        BUCKET,
        "exports/",
        "ap-south-1",
        "scanner-readonly",
    )
    assert cfg.max_object_bytes == 1048576
    assert_no_credentials(repr(cfg), "repr(S3ConnectorConfig)")
    with pytest.raises(S3ConfigurationError, match="S3_BUCKET"):
        S3ConnectorConfig.from_env({})
    with pytest.raises(S3ConfigurationError, match="S3_MAX_OBJECT_BYTES"):
        S3ConnectorConfig.from_env({"S3_BUCKET": BUCKET, "S3_MAX_OBJECT_BYTES": "lots"})


# --------------------------------------------------------------------------- client


def test_client_uses_standard_credential_chain(fake_credentials: None) -> None:
    client = create_s3_client(S3ConnectorConfig(bucket=BUCKET, region="ap-south-1"))
    assert isinstance(client, ReadOnlyS3Client)
    raw = client._client  # test-only peek past the guard
    assert raw.meta.region_name == "ap-south-1"
    creds = raw._request_signer._credentials
    assert creds.access_key == FAKE_KEY_ID  # resolved from the environment by boto3
    assert_no_credentials(repr(client), "repr(ReadOnlyS3Client)")


def test_unknown_profile_is_a_safe_configuration_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "missing-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "missing-credentials"))
    with pytest.raises(S3ConfigurationError, match="profile was not found") as exc_info:
        create_s3_client(S3ConnectorConfig(bucket=BUCKET, profile="zz-sentinel-profile"))
    assert "zz-sentinel-profile" not in str(exc_info.value)


# --------------------------------------------------------------------------- read-only


@pytest.mark.parametrize(
    "operation",
    [
        "put_object",
        "delete_object",
        "delete_objects",
        "copy_object",
        "upload_file",
        "upload_fileobj",
        "put_bucket_policy",
        "put_bucket_acl",
        "put_object_acl",
        "create_multipart_upload",
        "restore_object",
        "generate_presigned_url",
    ],
)
def test_write_operations_are_blocked(operation: str) -> None:
    client = ReadOnlyS3Client(raw_client())
    with pytest.raises(S3ReadOnlyViolationError):
        getattr(client, operation)


def test_only_read_paginator_allowed() -> None:
    client = ReadOnlyS3Client(raw_client())
    assert client.get_paginator("list_objects_v2") is not None
    with pytest.raises(S3ReadOnlyViolationError):
        client.get_paginator("list_object_versions")


def test_allowed_operations_are_read_only() -> None:
    assert all(op.startswith(("get_", "head_", "list_")) for op in READ_ONLY_OPERATIONS)
    client = ReadOnlyS3Client(raw_client())
    for op in READ_ONLY_OPERATIONS:
        assert callable(getattr(client, op))


def test_connector_source_contains_no_write_calls() -> None:
    pattern = re.compile(
        r"\.(put_|delete_|copy_|upload_|create_|restore_|abort_|complete_)\w*\(", re.ASCII
    )
    for path in (REPO_ROOT / "agent" / "connectors" / "s3").glob("*.py"):
        assert not pattern.search(path.read_text(encoding="utf-8")), path.name


def test_connector_always_wraps_injected_clients() -> None:
    connector = S3Connector(S3ConnectorConfig(bucket=BUCKET), raw_client())
    with pytest.raises(S3ReadOnlyViolationError):
        connector._client.put_object  # noqa: B018


# --------------------------------------------------------------------------- leakage

SENTINEL_KEY = "customers/9876543210/aadhaar-7391-8264-0512.csv"


def _sentinel_objects() -> dict[str, bytes]:
    values = [s.value for s in SENTINELS]
    csv_body = "note,value\n" + "".join(f"row,{v}\n" for v in values)
    json_body = json.dumps([{"value": v, v: "keyed-by-value"} for v in values])
    txt_body = "".join(f"line with {v}\n" for v in values)
    return {
        SENTINEL_KEY: csv_body.encode(),
        "dump/sentinels.json": json_body.encode(),
        "logs/sentinels.txt": txt_body.encode(),
    }


def test_no_raw_pii_or_keys_in_logs_schema_or_repr(
    caplog: pytest.LogCaptureFixture, fake_credentials: None
) -> None:
    objects = _sentinel_objects()
    with caplog.at_level(logging.DEBUG), stubbed() as (connector, stubber, _):
        for key, body in objects.items():
            expect_get(stubber, key, DEFAULT_MAX_OBJECT_BYTES, get_object_response(body))
        samples = [connector.sample(asset(key, len(body))) for key, body in objects.items()]

    assert caplog.records
    rendered = caplog.text
    for sample in samples:
        rendered += repr(sample) + repr(sample.schema) + json.dumps(sample.schema.columns)
        rendered += json.dumps(sample.schema.notes)
    assert_no_leak(rendered, "S3 logs, schema and repr")
    assert_no_credentials(rendered, "S3 logs, schema and repr")
    assert "9876543210" not in rendered and "customers/" not in rendered  # object key
    assert key_ref(SENTINEL_KEY) in caplog.text  # logs refer to objects by fingerprint
    # Values are still available to the in-memory classifier:
    assert any(any(s.value in str(r) for s in SENTINELS) for r in samples[0].rows)


def test_errors_contain_no_key_content_or_credentials(
    caplog: pytest.LogCaptureFixture, fake_credentials: None
) -> None:
    with caplog.at_level(logging.DEBUG), stubbed() as (connector, stubber, _):
        stubber.add_client_error(
            "get_object",
            service_error_code="NoSuchKey",
            service_message=f"The key {SENTINEL_KEY} does not exist",
            http_status_code=404,
        )
        with pytest.raises(S3ObjectNotFoundError) as exc_info:
            connector.sample(asset(SENTINEL_KEY, 10))
    err = exc_info.value
    text = str(err) + repr(err) + caplog.text
    assert "9876543210" not in text and "customers/" not in text
    assert key_ref(SENTINEL_KEY) in str(err)
    assert err.__cause__ is None and err.__suppress_context__
    assert_no_credentials(text, "S3 error messages")


def test_asset_repr_hides_key() -> None:
    a = asset(SENTINEL_KEY, 10)
    assert "9876543210" not in repr(a)
    assert a.ref == key_ref(SENTINEL_KEY)
    assert key_ref(SENTINEL_KEY) == key_ref(SENTINEL_KEY) != key_ref("other.csv")
