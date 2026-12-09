"""S3 connector configuration, kept separate from connector logic.

There are deliberately **no credential fields**. Credentials come from the standard AWS
provider chain used by boto3: environment variables (``AWS_ACCESS_KEY_ID`` / ...), the
shared config and credentials files (optionally a named ``profile``), container
credentials, and EC2/ECS/EKS IAM roles. Nothing here ever holds an access key.
"""

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from agent.connectors.s3.errors import S3ConfigurationError
from agent.extractor.sampler import HARD_MAX_SAMPLE_ROWS

DEFAULT_MAX_OBJECT_BYTES: Final = 5 * 1024 * 1024  # 5 MiB
HARD_MAX_OBJECT_BYTES: Final = 64 * 1024 * 1024  # an upper bound the config cannot exceed

# S3 bucket naming rules (general-purpose buckets): 3-63 chars, lower-case letters,
# digits, dots and hyphens, starting and ending with a letter or digit.
_BUCKET_RE: Final = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", re.ASCII)
_REGION_RE: Final = re.compile(r"[a-z]{2}(-[a-z]+)+-\d", re.ASCII)


@dataclass(frozen=True, slots=True)
class S3ConnectorConfig:
    """Where to read and how much. Validated on construction."""

    bucket: str
    prefix: str = ""
    region: str | None = None
    """AWS region for the client. ``None`` lets boto3 resolve it (env / profile)."""
    profile: str | None = None
    """Named profile from the shared AWS config. ``None`` uses the default chain."""
    max_object_bytes: int = DEFAULT_MAX_OBJECT_BYTES
    """Per-object read limit. Larger objects are read only up to this many bytes."""
    max_rows: int = HARD_MAX_SAMPLE_ROWS
    """Rows (CSV records, JSON records, text lines) kept per object sample."""
    page_size: int = 1000
    connect_timeout: int = 10
    read_timeout: int = 30
    max_attempts: int = 3
    protect_sdk_debug_logs: bool = True
    """Keep botocore / urllib3 request-detail DEBUG logs (which contain object keys) off
    unless explicitly configured; see ``agent.connectors.s3.log_safety``."""

    def __post_init__(self) -> None:
        if not isinstance(self.bucket, str) or not _BUCKET_RE.fullmatch(self.bucket):
            raise S3ConfigurationError("bucket must be a valid S3 bucket name")
        if ".." in self.bucket:
            raise S3ConfigurationError("bucket must be a valid S3 bucket name")
        if not isinstance(self.prefix, str) or len(self.prefix) > 1024:
            raise S3ConfigurationError("prefix must be a string of at most 1024 characters")
        if self.region is not None and not _REGION_RE.fullmatch(self.region):
            raise S3ConfigurationError("region must look like an AWS region, e.g. ap-south-1")
        if self.profile is not None and not self.profile.strip():
            raise S3ConfigurationError("profile must not be empty")
        _positive_int("max_object_bytes", self.max_object_bytes, HARD_MAX_OBJECT_BYTES)
        _positive_int("max_rows", self.max_rows, HARD_MAX_SAMPLE_ROWS)
        _positive_int("page_size", self.page_size, 1000)
        _positive_int("connect_timeout", self.connect_timeout, 300)
        _positive_int("read_timeout", self.read_timeout, 300)
        _positive_int("max_attempts", self.max_attempts, 10)
        if not isinstance(self.protect_sdk_debug_logs, bool):
            raise S3ConfigurationError("protect_sdk_debug_logs must be a bool")

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "S3ConnectorConfig":
        """Build from ``S3_BUCKET``, ``S3_PREFIX``, ``S3_MAX_OBJECT_BYTES``, ``S3_MAX_ROWS``,
        ``S3_PROTECT_SDK_DEBUG_LOGS`` (``false``/``0`` to disable),
        ``AWS_REGION`` / ``AWS_DEFAULT_REGION`` and ``AWS_PROFILE``.

        Credential variables are left to boto3 and are never read here.
        """
        env = os.environ if environ is None else environ
        bucket = env.get("S3_BUCKET")
        if not bucket:
            raise S3ConfigurationError("S3_BUCKET is not set")
        return cls(
            bucket=bucket,
            prefix=env.get("S3_PREFIX", ""),
            region=env.get("AWS_REGION") or env.get("AWS_DEFAULT_REGION") or None,
            profile=env.get("AWS_PROFILE") or None,
            max_object_bytes=_int_env(env, "S3_MAX_OBJECT_BYTES", DEFAULT_MAX_OBJECT_BYTES),
            max_rows=_int_env(env, "S3_MAX_ROWS", HARD_MAX_SAMPLE_ROWS),
            protect_sdk_debug_logs=_bool_env(env, "S3_PROTECT_SDK_DEBUG_LOGS", True),
        )


def _positive_int(name: str, value: object, upper: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= upper:
        raise S3ConfigurationError(f"{name} must be an int between 1 and {upper}")


def _int_env(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError:
        raise S3ConfigurationError(f"{name} must be an integer") from None


def _bool_env(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name)
    if raw is None or raw == "":
        return default
    value = raw.strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    raise S3ConfigurationError(f"{name} must be true or false")
