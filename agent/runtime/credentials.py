"""Source material (connection settings and credentials), resolved on the agent only.

The Core never sends connection details: a task names only its ``source_id`` (UUID)
and ``source_type``. The agent resolves them locally through a
:class:`SourceMaterialProvider`. Credentials exist only in memory for the duration of
one task and are excluded from ``repr`` and from every error message.

Implementations:

* :class:`UnconfiguredSourceMaterialProvider`: fails closed for every source (used
  when no sources file is configured).
* :class:`LocalSourceMaterialProvider`: a local JSON file of **non-secret** settings per
  source UUID. Database passwords come from environment variables named in the file
  (restricted to ``DPDPA_SRC_*``); S3 uses the standard AWS credential chain (an
  optional named profile, never keys in the file). Inline secrets are rejected.

Production vault contract (for a future ``VaultSourceMaterialProvider``): implement
``resolve(source_id, source_type)`` to return a :class:`DatabaseMaterial` or
:class:`S3Material`, keyed by the source UUID (the Core's ``data_sources.vault_ref``
names the secret's location inside the client environment). Raise
:class:`CredentialUnavailableError` with one of :data:`REASONS` on any failure, never
include secret values or vault paths in messages, and never cache secrets beyond the
task. The runtime calls ``resolve`` once per task, after the task has been started.

Sources file format::

    {
      "sources": {
        "1f4b2c6d-8e9a-4b3c-9d7e-5a6b7c8d9e0f": {
          "type": "postgresql", "host": "db.internal", "port": 5432,
          "database": "crm", "username": "dpdpa_reader",
          "password_env": "DPDPA_SRC_CRM_PASSWORD",
          "schemas": ["public"], "sslmode": "verify-full",
          "max_queries_per_second": 5
        },
        "7a1c...": {"type": "s3", "bucket": "acme-exports", "prefix": "hr/",
                    "region": "ap-south-1", "profile": "dpdpa-readonly"}
      }
    }
"""

import json
import os
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Protocol

from sqlalchemy.engine import URL

from agent.connectors.throttle import DEFAULT_QUERIES_PER_SECOND, valid_rate

REASONS: Final = (
    "not_configured",
    "unknown_source",
    "type_mismatch",
    "invalid_definition",
    "secret_missing",
)
DATABASE_TYPES: Final = {"postgresql": "postgresql+psycopg", "mysql": "mysql+pymysql"}
MAX_SOURCES_FILE_BYTES: Final = 1024 * 1024
_SECRET_ENV_RE: Final = re.compile(r"DPDPA_SRC_[A-Z0-9_]{1,64}", re.ASCII)
_HOST_RE: Final = re.compile(r"[A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:]{2,45}\]", re.ASCII)
_NAME_RE: Final = re.compile(r"[A-Za-z0-9_.$-]{1,128}", re.ASCII)
_IDENT_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_$]{0,62}", re.ASCII)
_SSLMODES: Final = frozenset({"disable", "prefer", "require", "verify-ca", "verify-full"})
_SECRET_KEYS: Final = frozenset(
    {"password", "secret", "token", "access_key", "secret_key", "aws_secret_access_key",
     "aws_access_key_id", "url", "dsn", "connection_string", "session_token"}
)  # fmt: skip
_DB_KEYS: Final = frozenset(
    {
        "type",
        "host",
        "port",
        "database",
        "username",
        "password_env",
        "schemas",
        "sslmode",
        "max_queries_per_second",
    }
)
_S3_KEYS: Final = frozenset({"type", "bucket", "prefix", "region", "profile"})


class CredentialUnavailableError(Exception):
    """Source material could not be resolved. ``reason`` is one of :data:`REASONS`."""

    def __init__(self, reason: str) -> None:
        if reason not in REASONS:
            reason = "invalid_definition"
        super().__init__(f"source material unavailable ({reason})")
        self.reason = reason


@dataclass(frozen=True, slots=True)
class DatabaseMaterial:
    source_type: str
    host: str
    port: int
    database: str
    username: str
    password: str = field(repr=False)
    schemas: tuple[str, ...] | None = None
    """Local allow-list: discovery never goes beyond these schemas."""
    sslmode: str | None = None
    max_queries_per_second: float = DEFAULT_QUERIES_PER_SECOND

    def url(self) -> URL:
        """SQLAlchemy URL; its ``repr``/``str`` mask the password."""
        query = (
            {"sslmode": self.sslmode} if self.sslmode and self.source_type == "postgresql" else {}
        )
        return URL.create(
            DATABASE_TYPES[self.source_type],
            username=self.username,
            password=self.password,
            host=self.host,
            port=self.port,
            database=self.database,
            query=query,
        )


@dataclass(frozen=True, slots=True)
class S3Material:
    bucket: str
    prefix: str = ""
    region: str | None = None
    profile: str | None = None
    source_type: str = "s3"


SourceMaterial = DatabaseMaterial | S3Material


class SourceMaterialProvider(Protocol):
    def resolve(self, source_id: uuid.UUID, source_type: str) -> SourceMaterial:
        """Material for one source, or :class:`CredentialUnavailableError`."""
        ...


class UnconfiguredSourceMaterialProvider:
    """Fails closed: no secrets manager or sources file is configured."""

    def resolve(self, source_id: uuid.UUID, source_type: str) -> SourceMaterial:
        raise CredentialUnavailableError("not_configured")


class LocalSourceMaterialProvider:
    """Non-secret definitions from a local file; secrets from ``DPDPA_SRC_*`` env vars.

    The file is parsed and validated once (``invalid_definition`` on any problem). The
    secret is read from the environment at resolve time and never stored here.
    """

    def __init__(self, path: Path, *, env: Mapping[str, str] | None = None) -> None:
        self._env = os.environ if env is None else env
        try:
            raw = path.read_bytes()
        except OSError:
            raise CredentialUnavailableError("not_configured") from None
        if len(raw) > MAX_SOURCES_FILE_BYTES:
            raise CredentialUnavailableError("invalid_definition")
        try:
            data = json.loads(raw)
        except ValueError:
            raise CredentialUnavailableError("invalid_definition") from None
        sources = data.get("sources") if isinstance(data, dict) else None
        if not isinstance(sources, dict):
            raise CredentialUnavailableError("invalid_definition")
        self._definitions: dict[uuid.UUID, dict[str, Any]] = {}
        for key, definition in sources.items():
            try:
                source_id = uuid.UUID(key)
            except (ValueError, TypeError):
                raise CredentialUnavailableError("invalid_definition") from None
            self._definitions[source_id] = _check_definition(definition)

    def __repr__(self) -> str:
        return f"LocalSourceMaterialProvider({len(self._definitions)} sources)"

    def resolve(self, source_id: uuid.UUID, source_type: str) -> SourceMaterial:
        definition = self._definitions.get(source_id)
        if definition is None:
            raise CredentialUnavailableError("unknown_source")
        if definition["type"] != source_type:
            raise CredentialUnavailableError("type_mismatch")
        if definition["type"] == "s3":
            return S3Material(
                bucket=definition["bucket"],
                prefix=definition.get("prefix", ""),
                region=definition.get("region"),
                profile=definition.get("profile"),
            )
        password = self._env.get(definition["password_env"])
        if not password:
            raise CredentialUnavailableError("secret_missing")
        schemas = definition.get("schemas")
        return DatabaseMaterial(
            source_type=definition["type"],
            host=definition["host"],
            port=definition["port"],
            database=definition["database"],
            username=definition["username"],
            password=password,
            schemas=tuple(schemas) if schemas else None,
            sslmode=definition.get("sslmode"),
            max_queries_per_second=definition.get(
                "max_queries_per_second", DEFAULT_QUERIES_PER_SECOND
            ),
        )


def _check_definition(definition: Any) -> dict[str, Any]:
    if not isinstance(definition, dict):
        raise CredentialUnavailableError("invalid_definition")
    if any(isinstance(k, str) and k.lower() in _SECRET_KEYS for k in definition):
        raise CredentialUnavailableError("invalid_definition")  # inline secrets refused
    kind = definition.get("type")
    if kind == "s3":
        allowed = _S3_KEYS
        bucket = definition.get("bucket")
        if not isinstance(bucket, str) or not re.fullmatch(r"[a-z0-9.-]{3,63}", bucket):
            raise CredentialUnavailableError("invalid_definition")
        for key in ("prefix", "region", "profile"):
            value = definition.get(key)
            if value is not None and (not isinstance(value, str) or len(value) > 1024):
                raise CredentialUnavailableError("invalid_definition")
    elif kind in DATABASE_TYPES:
        allowed = _DB_KEYS
        port = definition.get("port")
        checks = (
            isinstance(definition.get("host"), str) and _HOST_RE.fullmatch(definition["host"]),
            isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535,
            isinstance(definition.get("database"), str)
            and _NAME_RE.fullmatch(definition["database"]),
            isinstance(definition.get("username"), str)
            and _NAME_RE.fullmatch(definition["username"]),
            isinstance(definition.get("password_env"), str)
            and _SECRET_ENV_RE.fullmatch(definition["password_env"]),
        )
        if not all(checks):
            raise CredentialUnavailableError("invalid_definition")
        schemas = definition.get("schemas")
        if schemas is not None and (
            not isinstance(schemas, list)
            or not 1 <= len(schemas) <= 50
            or not all(isinstance(s, str) and _IDENT_RE.fullmatch(s) for s in schemas)
        ):
            raise CredentialUnavailableError("invalid_definition")
        sslmode = definition.get("sslmode")
        if sslmode is not None and sslmode not in _SSLMODES:
            raise CredentialUnavailableError("invalid_definition")
        if "max_queries_per_second" in definition and not valid_rate(
            definition["max_queries_per_second"]
        ):
            raise CredentialUnavailableError("invalid_definition")
    else:
        raise CredentialUnavailableError("invalid_definition")
    if set(definition) - allowed:
        raise CredentialUnavailableError("invalid_definition")
    return dict(definition)
