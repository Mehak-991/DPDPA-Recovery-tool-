"""Create and list tenants and data sources.

Each creation and its audit event are committed together. Audit events carry identifiers,
types and flags, never names or references. Credentials are never accepted: ``vault_ref``
is only a pointer to a secret in the client's environment, and values that look like a
connection string are refused.
"""

import re
import unicodedata
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.orchestrator.errors import OrchestratorError
from backend.orchestrator.task_service import ScanTaskService
from backend.store.models import AuditLog, DataSource, SourceEnvironment, Tenant

PILOT_SOURCE_TYPES: Final = ("mysql", "postgresql")
MAX_LABEL_LENGTH: Final = 200
_OPERATOR_RE: Final = re.compile(r"[A-Za-z0-9_.@+-]{1,100}", re.ASCII)
_REGION_RE: Final = re.compile(r"[A-Za-z0-9-]{1,64}", re.ASCII)
_VAULT_REF_RE: Final = re.compile(r"([a-z][a-z0-9+.-]{1,30}):([A-Za-z0-9_./:#-]{1,480})", re.ASCII)
_CONNECTION_SCHEMES: Final = re.compile(
    r"(postgres|mysql|mariadb|jdbc|odbc|mongodb|redis|mssql|oracle|https?$|ftp|s3$|file$)"
)
_CONFLICTS: Final = {
    "uq_tenants_name": ("tenant_name_taken", "A tenant with this name already exists"),
    "pk_tenants": ("tenant_id_taken", "A tenant with this id already exists"),
    "uq_data_sources_tenant_id_name": (
        "source_name_taken",
        "This tenant already has a data source with this name",
    ),
    "fk_data_sources_tenant_id_tenants": ("tenant_not_found", "Tenant not found"),
}


class ProvisioningError(OrchestratorError):
    """A refused request. The message never repeats a submitted value."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class TenantInfo:
    tenant_id: uuid.UUID
    name: str


@dataclass(frozen=True, slots=True)
class SourceInfo:
    source_id: uuid.UUID
    name: str
    type: str
    environment: str
    region: str | None
    vault_ref_set: bool


def _label(what: str, value: str) -> str:
    value = unicodedata.normalize("NFC", value).strip()
    if (
        not 1 <= len(value) <= MAX_LABEL_LENGTH
        or not value.isprintable()
        or "://" in value
        or "@" in value
    ):
        raise ProvisioningError(
            "invalid_name",
            f"The {what} name must be 1-{MAX_LABEL_LENGTH} printable characters and must not "
            "contain a URL or '@'",
        )
    return value


def _uuid(value: str | uuid.UUID, what: str) -> uuid.UUID:
    try:
        parsed = value if isinstance(value, uuid.UUID) else uuid.UUID(value)
    except ValueError:
        parsed = uuid.UUID(int=0)
    if parsed.int == 0:
        raise ProvisioningError("invalid_id", f"The {what} id must be a UUID")
    return parsed


def _vault_ref(value: str | None) -> str | None:
    if value is None:
        return None
    match = _VAULT_REF_RE.fullmatch(value)
    # "vault://path" is accepted; "//user:password..." is not.
    looks_like_url = match is not None and match[2].startswith("//") and ":" in match[2]
    if match is None or _CONNECTION_SCHEMES.match(match[1]) or looks_like_url:
        raise ProvisioningError(
            "invalid_vault_ref",
            "The vault reference must look like scheme:path (for example vault:kv/crm#reader). "
            "It names a secret; it must never be a password or a connection string",
        )
    return value


class ProvisioningService:
    def __init__(
        self, session_factory: Callable[[], Session], *, actor: str, operator: str | None = None
    ) -> None:
        """``actor`` is the operating system user. ``operator`` is what that person says
        their name is: recorded for reference, never treated as proven."""
        if operator is not None and not _OPERATOR_RE.fullmatch(operator):
            raise ProvisioningError(
                "invalid_operator", "The operator must be 1-100 letters, digits or _ . @ + -"
            )
        self._transaction = ScanTaskService(session_factory)._transaction
        self._actor = actor
        self._extra: dict[str, Any] = {"declared_operator": operator} if operator else {}

    def _record(self, session: Session, row: Tenant | DataSource, event: AuditLog) -> None:
        """Insert the row and its audit event, or refuse with a clean error."""
        session.add(row)
        try:
            session.flush()
        except IntegrityError as exc:
            diag = getattr(exc.orig, "diag", None)
            conflict = _CONFLICTS.get(getattr(diag, "constraint_name", None) or "")
            if conflict is None:
                raise
            raise ProvisioningError(*conflict) from None
        session.add(event)

    # ------------------------------------------------------------------ tenants

    def create_tenant(self, name: str, tenant_id: str | uuid.UUID | None = None) -> TenantInfo:
        """``tenant_id`` lets the id match the tenant claim of the identity provider."""
        name = _label("tenant", name)
        new_id = _uuid(tenant_id, "tenant") if tenant_id is not None else uuid.uuid4()
        with self._transaction() as session:
            self._record(
                session,
                Tenant(id=new_id, name=name),
                AuditLog(
                    tenant_id=new_id,
                    actor=self._actor,
                    action="tenant.created",
                    resource_type="tenant",
                    resource_id=str(new_id),
                    event_metadata=dict(self._extra),
                ),
            )
        return TenantInfo(new_id, name)

    def list_tenants(self) -> list[TenantInfo]:
        with self._transaction() as session:
            rows = session.execute(select(Tenant.id, Tenant.name).order_by(Tenant.name))
            return [TenantInfo(r[0], r[1]) for r in rows]

    # ------------------------------------------------------------------ sources

    def add_source(
        self,
        tenant_id: str | uuid.UUID,
        name: str,
        source_type: str,
        environment: str,
        *,
        region: str | None = None,
        vault_ref: str | None = None,
    ) -> SourceInfo:
        tenant = _uuid(tenant_id, "tenant")
        name = _label("data source", name)
        if source_type not in PILOT_SOURCE_TYPES:
            raise ProvisioningError(
                "source_type_not_enabled",
                f"The data source type must be one of: {', '.join(PILOT_SOURCE_TYPES)}",
            )
        if environment not in SourceEnvironment._value2member_map_:
            raise ProvisioningError(
                "invalid_environment",
                f"The environment must be one of: {', '.join(e.value for e in SourceEnvironment)}",
            )
        if region is not None and not _REGION_RE.fullmatch(region):
            raise ProvisioningError("invalid_region", "The region must be letters, digits or '-'")
        vault_ref = _vault_ref(vault_ref)
        source_id = uuid.uuid4()
        with self._transaction() as session:
            self._record(
                session,
                DataSource(
                    id=source_id,
                    tenant_id=tenant,
                    name=name,
                    type=source_type,
                    environment=SourceEnvironment(environment),
                    region=region,
                    vault_ref=vault_ref,
                ),
                AuditLog(
                    tenant_id=tenant,
                    actor=self._actor,
                    action="data_source.created",
                    resource_type="data_source",
                    resource_id=str(source_id),
                    event_metadata={
                        "source_type": source_type,
                        "environment": environment,
                        "vault_ref_set": vault_ref is not None,
                        **self._extra,
                    },
                ),
            )
        return SourceInfo(source_id, name, source_type, environment, region, vault_ref is not None)

    def list_sources(self, tenant_id: str | uuid.UUID) -> list[SourceInfo]:
        """The tenant's sources. A vault reference is reported as set or not, never shown."""
        tenant = _uuid(tenant_id, "tenant")
        with self._transaction() as session:
            if session.get(Tenant, tenant) is None:
                raise ProvisioningError("tenant_not_found", "Tenant not found")
            rows = session.scalars(
                select(DataSource).where(DataSource.tenant_id == tenant).order_by(DataSource.name)
            )
            return [
                SourceInfo(
                    r.id, r.name, r.type, r.environment.value, r.region, r.vault_ref is not None
                )
                for r in rows
            ]
