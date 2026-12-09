"""Bucket-level security posture: region, default encryption, public access block.

Each check reports one of three states:

* ``configured``: the configuration was read;
* ``not_configured``: S3 says no configuration exists at bucket level;
* ``unknown``: it could not be read (access denied, network, other error). The
  normalised error code is kept; raw AWS messages are not.

Important interpretation rules:

* The public access block result is reported as an explicit
  :class:`PublicAccessBlockStatus` (``block_status``). It describes **only the
  bucket-level configuration** and is never a verdict on exposure:

  * ``all_settings_enabled`` is *not* a guarantee that the bucket is private. It does not
    cover objects reachable through access points with their own policies, CloudFront
    distributions, presigned URLs, or cross-account grants that are not "public" in
    S3's sense. It also says nothing about the account-level block, or about how the
    settings change after the check.
  * ``not_configured`` / ``all_settings_disabled`` do **not** mean the bucket is public:
    an account-level block may still apply, and the bucket policy and ACLs may grant
    nothing public.

  The connector therefore never derives ``data_assets.public_access`` from this check;
  it stays ``NULL`` (unknown) until bucket policy status, ACLs and the account-level
  block are evaluated.
* Only the encryption *algorithm* is recorded (``AES256``, ``aws:kms``,
  ``aws:kms:dsse``). KMS key identifiers are never read into the result.

Posture checks never raise for AWS or network errors, so they cannot fail an otherwise
successful discovery.
"""

import logging
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final

from botocore.exceptions import BotoCoreError, ClientError

logger = logging.getLogger(__name__)

US_EAST_1: Final = "us-east-1"
_LEGACY_LOCATIONS: Final = {"EU": "eu-west-1"}
_CODE_RE: Final = re.compile(r"[A-Za-z0-9.]{1,64}", re.ASCII)
_KNOWN_ALGORITHMS: Final = frozenset({"AES256", "aws:kms", "aws:kms:dsse"})


class CheckStatus(StrEnum):
    CONFIGURED = "configured"
    NOT_CONFIGURED = "not_configured"
    UNKNOWN = "unknown"


def error_code(exc: BaseException) -> str:
    """Normalised, log-safe error code for an AWS/botocore exception."""
    if isinstance(exc, ClientError):
        code = str(exc.response.get("Error", {}).get("Code", ""))
        return code if _CODE_RE.fullmatch(code) else "ClientError"
    return type(exc).__name__


def normalize_location(constraint: object) -> str:
    """``GetBucketLocation`` → region. ``None``/``""`` mean us-east-1; ``EU`` is legacy."""
    if constraint is None or constraint == "":
        return US_EAST_1
    value = str(constraint)
    return _LEGACY_LOCATIONS.get(value, value)


@dataclass(frozen=True, slots=True)
class RegionPosture:
    status: CheckStatus
    region: str | None = None
    error_code: str | None = None


@dataclass(frozen=True, slots=True)
class EncryptionPosture:
    status: CheckStatus
    algorithms: tuple[str, ...] = ()
    bucket_key_enabled: bool | None = None
    error_code: str | None = None


class PublicAccessBlockStatus(StrEnum):
    """What the **bucket-level** Public Access Block configuration says.

    A description of four settings, not a statement that the bucket is or is not
    publicly accessible (see the module docstring for what it does not cover).
    """

    ALL_SETTINGS_ENABLED = "all_settings_enabled"
    """All four bucket-level settings are true. Not a guarantee of privacy."""
    PARTIALLY_ENABLED = "partially_enabled"
    """Some, not all, of the four settings are true."""
    ALL_SETTINGS_DISABLED = "all_settings_disabled"
    """A configuration exists but all four settings are false."""
    NOT_CONFIGURED = "not_configured"
    """No bucket-level configuration exists. Not evidence of public access."""
    UNKNOWN = "unknown"
    """The configuration could not be read (for example, access denied)."""


@dataclass(frozen=True, slots=True)
class PublicAccessBlockPosture:
    status: CheckStatus
    """Retrieval outcome: configured / not_configured / unknown."""
    block_status: PublicAccessBlockStatus
    """Explicit meaning of the bucket-level settings (never an exposure verdict)."""
    block_public_acls: bool | None = None
    ignore_public_acls: bool | None = None
    block_public_policy: bool | None = None
    restrict_public_buckets: bool | None = None
    error_code: str | None = None

    @classmethod
    def from_settings(
        cls,
        block_public_acls: bool | None,
        ignore_public_acls: bool | None,
        block_public_policy: bool | None,
        restrict_public_buckets: bool | None,
    ) -> "PublicAccessBlockPosture":
        """Posture for a configuration that was read. A missing setting counts as off."""
        values = (
            block_public_acls,
            ignore_public_acls,
            block_public_policy,
            restrict_public_buckets,
        )
        enabled = sum(v is True for v in values)
        if enabled == len(values):
            block = PublicAccessBlockStatus.ALL_SETTINGS_ENABLED
        elif enabled:
            block = PublicAccessBlockStatus.PARTIALLY_ENABLED
        else:
            block = PublicAccessBlockStatus.ALL_SETTINGS_DISABLED
        return cls(CheckStatus.CONFIGURED, block, *values)

    @classmethod
    def not_configured(cls) -> "PublicAccessBlockPosture":
        return cls(CheckStatus.NOT_CONFIGURED, PublicAccessBlockStatus.NOT_CONFIGURED)

    @classmethod
    def unknown(cls, code: str) -> "PublicAccessBlockPosture":
        return cls(CheckStatus.UNKNOWN, PublicAccessBlockStatus.UNKNOWN, error_code=code)


@dataclass(frozen=True, slots=True)
class BucketSecurityPosture:
    bucket: str
    region: RegionPosture
    encryption: EncryptionPosture
    public_access_block: PublicAccessBlockPosture

    def encrypted_at_rest_flag(self) -> bool | None:
        """For ``data_assets.encrypted_at_rest``: True if default encryption is
        configured, otherwise None (unknown). Per-object encryption is not inspected."""
        return True if self.encryption.status is CheckStatus.CONFIGURED else None

    def failed_checks(self) -> list[str]:
        """Names of checks whose state is unknown (for reporting)."""
        return [
            name
            for name, check in (
                ("region", self.region),
                ("encryption", self.encryption),
                ("public_access_block", self.public_access_block),
            )
            if check.status is CheckStatus.UNKNOWN
        ]


def get_bucket_region(client: Any, bucket: str) -> RegionPosture:
    try:
        response = client.get_bucket_location(Bucket=bucket)
    except (ClientError, BotoCoreError) as exc:
        return RegionPosture(CheckStatus.UNKNOWN, error_code=error_code(exc))
    return RegionPosture(
        CheckStatus.CONFIGURED, normalize_location(response.get("LocationConstraint"))
    )


def get_bucket_encryption(client: Any, bucket: str) -> EncryptionPosture:
    try:
        response = client.get_bucket_encryption(Bucket=bucket)
    except ClientError as exc:
        code = error_code(exc)
        if code == "ServerSideEncryptionConfigurationNotFoundError":
            return EncryptionPosture(CheckStatus.NOT_CONFIGURED)
        return EncryptionPosture(CheckStatus.UNKNOWN, error_code=code)
    except BotoCoreError as exc:
        return EncryptionPosture(CheckStatus.UNKNOWN, error_code=error_code(exc))
    rules = response.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
    algorithms: list[str] = []
    bucket_key: bool | None = None
    for rule in rules:
        default = rule.get("ApplyServerSideEncryptionByDefault", {})
        algorithm = default.get("SSEAlgorithm")  # KMSMasterKeyID is deliberately ignored
        if isinstance(algorithm, str):
            algorithms.append(algorithm if algorithm in _KNOWN_ALGORITHMS else "other")
        if "BucketKeyEnabled" in rule:
            bucket_key = bool(rule["BucketKeyEnabled"])
    if not algorithms:
        return EncryptionPosture(CheckStatus.NOT_CONFIGURED)
    return EncryptionPosture(CheckStatus.CONFIGURED, tuple(dict.fromkeys(algorithms)), bucket_key)


def get_public_access_block(client: Any, bucket: str) -> PublicAccessBlockPosture:
    try:
        response = client.get_public_access_block(Bucket=bucket)
    except ClientError as exc:
        code = error_code(exc)
        if code == "NoSuchPublicAccessBlockConfiguration":
            return PublicAccessBlockPosture.not_configured()
        return PublicAccessBlockPosture.unknown(code)
    except BotoCoreError as exc:
        return PublicAccessBlockPosture.unknown(error_code(exc))
    cfg = response.get("PublicAccessBlockConfiguration", {})

    def flag(name: str) -> bool | None:
        value = cfg.get(name)
        return bool(value) if value is not None else None

    return PublicAccessBlockPosture.from_settings(
        flag("BlockPublicAcls"),
        flag("IgnorePublicAcls"),
        flag("BlockPublicPolicy"),
        flag("RestrictPublicBuckets"),
    )


def collect_posture(client: Any, bucket: str) -> BucketSecurityPosture:
    """Run all three checks; individual failures are reported, never raised."""
    posture = BucketSecurityPosture(
        bucket,
        get_bucket_region(client, bucket),
        get_bucket_encryption(client, bucket),
        get_public_access_block(client, bucket),
    )
    failed = posture.failed_checks()
    if failed:
        logger.warning(
            "Security posture partially unavailable for bucket %s: %s", bucket, ", ".join(failed)
        )
    return posture
