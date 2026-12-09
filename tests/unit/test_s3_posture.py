"""Bucket security posture tests (botocore Stubber; SYNTHETIC)."""

from typing import Any

import pytest
from botocore.exceptions import EndpointConnectionError

from agent.connectors.s3 import CheckStatus, PublicAccessBlockStatus
from agent.connectors.s3.posture import (
    BucketSecurityPosture,
    PublicAccessBlockPosture,
    normalize_location,
)
from tests.unit.s3_stubs import BUCKET, stubbed

B = {"Bucket": BUCKET}
KMS_KEY = "arn:aws:kms:ap-south-1:000000000000:key/synthetic-key-id-0000"


@pytest.mark.parametrize(
    ("constraint", "region"),
    [(None, "us-east-1"), ("", "us-east-1"), ("EU", "eu-west-1"), ("ap-south-1", "ap-south-1")],
)
def test_normalize_location(constraint: object, region: str) -> None:
    assert normalize_location(constraint) == region


def _full_posture(stubber: Any, *, location: Any, encryption: Any, pab: Any) -> None:
    for op, value in (
        ("get_bucket_location", location),
        ("get_bucket_encryption", encryption),
        ("get_public_access_block", pab),
    ):
        if isinstance(value, str):
            stubber.add_client_error(op, service_error_code=value, http_status_code=403)
        else:
            stubber.add_response(op, value, B)


def test_region_encryption_and_public_access_block_configured() -> None:
    with stubbed() as (connector, stubber, _):
        _full_posture(
            stubber,
            location={"LocationConstraint": "ap-south-1"},
            encryption={
                "ServerSideEncryptionConfiguration": {
                    "Rules": [
                        {
                            "ApplyServerSideEncryptionByDefault": {
                                "SSEAlgorithm": "aws:kms",
                                "KMSMasterKeyID": KMS_KEY,
                            },
                            "BucketKeyEnabled": True,
                        }
                    ]
                }
            },
            pab={
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                }
            },
        )
        posture = connector.security_posture()
    assert posture.region.region == "ap-south-1"
    assert posture.encryption.status is CheckStatus.CONFIGURED
    assert posture.encryption.algorithms == ("aws:kms",)
    assert posture.encryption.bucket_key_enabled is True
    assert "synthetic-key-id" not in repr(posture)  # KMS key ids are never kept
    pab = posture.public_access_block
    assert pab.status is CheckStatus.CONFIGURED
    assert pab.block_status is PublicAccessBlockStatus.ALL_SETTINGS_ENABLED
    assert posture.encrypted_at_rest_flag() is True
    assert posture.failed_checks() == []


def test_us_east_1_and_legacy_eu_locations() -> None:
    for constraint, expected in ((None, "us-east-1"), ("EU", "eu-west-1")):
        with stubbed() as (connector, stubber, _):
            response = {} if constraint is None else {"LocationConstraint": constraint}
            _full_posture(
                stubber,
                location=response,
                encryption="AccessDenied",
                pab="AccessDenied",
            )
            assert connector.security_posture().region.region == expected


def test_missing_configurations_are_not_configured_not_public() -> None:
    with stubbed() as (connector, stubber, _):
        _full_posture(
            stubber,
            location={"LocationConstraint": "ap-south-1"},
            encryption="ServerSideEncryptionConfigurationNotFoundError",
            pab="NoSuchPublicAccessBlockConfiguration",
        )
        posture = connector.security_posture()
    assert posture.encryption.status is CheckStatus.NOT_CONFIGURED
    assert posture.public_access_block.status is CheckStatus.NOT_CONFIGURED
    # No bucket-level block does NOT mean public; account-level settings are unknown.
    assert posture.public_access_block.block_status is PublicAccessBlockStatus.NOT_CONFIGURED
    assert posture.encrypted_at_rest_flag() is None


def test_partially_blocked_is_not_reported_as_safe_or_public() -> None:
    with stubbed() as (connector, stubber, _):
        _full_posture(
            stubber,
            location={"LocationConstraint": "ap-south-1"},
            encryption={
                "ServerSideEncryptionConfiguration": {
                    "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
                }
            },
            pab={
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": False,
                    "RestrictPublicBuckets": False,
                }
            },
        )
        posture = connector.security_posture()
    pab = posture.public_access_block
    assert (pab.block_public_policy, pab.restrict_public_buckets) == (False, False)
    assert pab.block_status is PublicAccessBlockStatus.PARTIALLY_ENABLED
    assert posture.encryption.algorithms == ("AES256",)


def test_access_denied_is_unknown_and_does_not_raise() -> None:
    with stubbed() as (connector, stubber, _):
        _full_posture(
            stubber, location="AccessDenied", encryption="AccessDenied", pab="AccessDenied"
        )
        posture = connector.security_posture()
    assert posture.region.status is CheckStatus.UNKNOWN
    assert posture.region.error_code == "AccessDenied"
    assert posture.encryption.status is CheckStatus.UNKNOWN
    assert posture.public_access_block.status is CheckStatus.UNKNOWN
    assert posture.failed_checks() == ["region", "encryption", "public_access_block"]


def test_network_failure_in_one_check_is_isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    with stubbed() as (connector, stubber, client):
        stubber.add_response("get_bucket_location", {"LocationConstraint": "ap-south-1"}, B)
        stubber.add_response(
            "get_public_access_block",
            {
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                }
            },
            B,
        )

        def boom(**_: Any) -> Any:
            raise EndpointConnectionError(endpoint_url="https://s3.example.invalid")

        monkeypatch.setattr(client, "get_bucket_encryption", boom)
        posture = connector.security_posture()
    assert posture.encryption.status is CheckStatus.UNKNOWN
    assert posture.encryption.error_code == "EndpointConnectionError"
    assert posture.region.region == "ap-south-1"
    assert posture.public_access_block.block_status is PublicAccessBlockStatus.ALL_SETTINGS_ENABLED


@pytest.mark.parametrize(
    ("settings", "expected"),
    [
        ((True, True, True, True), PublicAccessBlockStatus.ALL_SETTINGS_ENABLED),
        ((True, False, True, True), PublicAccessBlockStatus.PARTIALLY_ENABLED),
        ((True, True, True, None), PublicAccessBlockStatus.PARTIALLY_ENABLED),  # missing = off
        ((False, False, False, False), PublicAccessBlockStatus.ALL_SETTINGS_DISABLED),
        ((None, None, None, None), PublicAccessBlockStatus.ALL_SETTINGS_DISABLED),
    ],
)
def test_block_status_from_settings(
    settings: tuple[bool | None, bool | None, bool | None, bool | None],
    expected: PublicAccessBlockStatus,
) -> None:
    pab = PublicAccessBlockPosture.from_settings(*settings)
    assert pab.status is CheckStatus.CONFIGURED
    assert pab.block_status is expected


def test_all_settings_disabled_and_unknown_statuses() -> None:
    with stubbed() as (connector, stubber, _):
        _full_posture(
            stubber,
            location={"LocationConstraint": "ap-south-1"},
            encryption="AccessDenied",
            pab={
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": False,
                    "IgnorePublicAcls": False,
                    "BlockPublicPolicy": False,
                    "RestrictPublicBuckets": False,
                }
            },
        )
        posture = connector.security_posture()
    assert posture.public_access_block.block_status is PublicAccessBlockStatus.ALL_SETTINGS_DISABLED
    with stubbed() as (connector, stubber, _):
        _full_posture(
            stubber, location="AccessDenied", encryption="AccessDenied", pab="AccessDenied"
        )
        pab = connector.security_posture().public_access_block
    assert pab.block_status is PublicAccessBlockStatus.UNKNOWN
    assert pab.error_code == "AccessDenied"


def test_posture_makes_no_exposure_verdict() -> None:
    # The result describes settings only: nothing on it claims "private" or "public".
    names = {n for n in dir(BucketSecurityPosture) if not n.startswith("_")}
    names |= {n for n in dir(PublicAccessBlockPosture) if not n.startswith("_")}
    assert not {
        n for n in names if "public_access_flag" in n or "is_private" in n or "is_public" in n
    }
    assert "all_blocked" not in names
    assert all(
        "private" not in s.value and "public" not in s.value for s in PublicAccessBlockStatus
    )
