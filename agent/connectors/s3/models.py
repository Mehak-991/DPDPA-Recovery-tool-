"""Value objects returned by the S3 connector.

Object keys can themselves be sensitive (``customers/9876543210/kyc.csv``). They are
kept on the objects because callers need them to read the object, but they are excluded
from ``repr()``. Logs and error messages use :func:`key_ref` instead: the file extension
plus a short SHA-256 fingerprint of the key, which is stable but not reversible.

Sampled rows are raw content: they are in memory only and excluded from ``repr()``.
"""

import hashlib
import posixpath
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any


def key_ref(key: str) -> str:
    """Log-safe reference to an object key, e.g. ``obj:3f2a9c1b04d5.csv``."""
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
    ext = file_extension(key)
    return f"obj:{digest}{'.' + ext if ext else ''}"


def file_name(key: str) -> str:
    return posixpath.basename(key)


def file_extension(key: str) -> str:
    """Lower-case extension without the dot (``""`` if none). Only the last suffix."""
    name = file_name(key)
    if name.startswith(".") and name.count(".") == 1:
        return ""  # dotfile such as ".env", not an extension
    _, dot, ext = name.rpartition(".")
    return ext.lower() if dot and ext and len(ext) <= 16 else ""


@dataclass(frozen=True, slots=True)
class S3ObjectAsset:
    """Metadata of one object, from listing. No content is downloaded to build it."""

    bucket: str
    key: str = field(repr=False)
    size_bytes: int
    etag: str | None
    """Opaque change identifier (quotes stripped). Not necessarily an MD5."""
    last_modified: datetime | None
    """Timezone-aware UTC."""
    content_type: str | None = None
    """Not returned by ListObjectsV2; filled when the object is read or headed."""
    storage_class: str | None = None

    @property
    def file_name(self) -> str:
        return file_name(self.key)

    @property
    def file_extension(self) -> str:
        return file_extension(self.key)

    @property
    def ref(self) -> str:
        return key_ref(self.key)


class ObjectFormat(StrEnum):
    CSV = "csv"
    JSON = "json"
    JSON_LINES = "jsonl"
    TEXT = "txt"
    UNSUPPORTED = "unsupported"


class ParseStatus(StrEnum):
    OK = "ok"
    """Parsed completely."""
    PARTIAL = "partial"
    """The object exceeded the byte limit; only complete records before the cut are used."""
    TRUNCATED_UNPARSEABLE = "truncated_unparseable"
    """The byte limit cut a single JSON document; incomplete JSON is not used as data."""
    MALFORMED = "malformed"
    """The content could not be parsed in its declared format."""
    EMPTY = "empty"
    UNSUPPORTED = "unsupported"
    """Extension not supported; the object was not downloaded."""


@dataclass(frozen=True, slots=True)
class ObjectSchema:
    """Structure of one object. Field names and counts only, never values."""

    bucket: str
    key_ref: str
    format: ObjectFormat
    status: ParseStatus
    columns: tuple[str, ...] = ()
    """CSV headers, JSON field paths (``customer.email``), or ``("line",)`` for text."""
    record_count: int = 0
    """Records/lines parsed from the bytes read (after the row limit)."""
    size_bytes: int | None = None
    bytes_read: int = 0
    cap_hit: bool = False
    row_cap_hit: bool = False
    content_type: str | None = None
    encoding: str = "utf-8"
    decode_errors: bool = False
    """Some bytes were not valid UTF-8 and were replaced."""
    notes: tuple[str, ...] = ()
    """Value-free explanations, e.g. ``"3 CSV rows had a different column count"``."""


@dataclass(frozen=True, slots=True)
class ObjectSample:
    """Bounded in-memory sample of one object, ready for the classifier.

    ``columns`` / ``rows`` have the same shape the database samplers produce, so they
    can be passed straight to ``agent.classifier.findings.build_findings``.
    """

    schema: ObjectSchema
    rows: list[tuple[Any, ...]] = field(repr=False)

    @property
    def columns(self) -> tuple[str, ...]:
        return self.schema.columns

    @property
    def cap_hit(self) -> bool:
        return self.schema.cap_hit

    @property
    def row_count(self) -> int:
        return len(self.rows)


class ConnectionStatus(StrEnum):
    OK = "ok"
    INVALID_CREDENTIALS = "invalid_credentials"
    ACCESS_DENIED = "access_denied"
    BUCKET_NOT_FOUND = "bucket_not_found"
    NETWORK_ERROR = "network_error"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class ConnectionResult:
    """Outcome of ``test_connection``. ``message`` is generic and safe to show."""

    ok: bool
    status: ConnectionStatus
    bucket: str
    message: str
    region: str | None = None
