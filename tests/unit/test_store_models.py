"""Schema-level tests on the ORM metadata. No database connection required."""

import uuid

import pytest
from sqlalchemy import CheckConstraint, ForeignKeyConstraint, Table, UniqueConstraint, Uuid
from sqlalchemy.dialects.postgresql import JSONB

from backend.store.base import Base
from backend.store.models import (
    Agent,
    AuditLog,
    AuditLogImmutableError,
    DataAsset,
    DataSource,
    Field,
    Finding,
    Scan,
    ScanTask,
    Tenant,
)
from backend.store.models.audit_log import _reject_mutation

EXPECTED_TABLES = {
    "tenants",
    "data_sources",
    "scans",
    "data_assets",
    "fields",
    "findings",
    "audit_log",
    "scan_tasks",
    "agents",
    "discovery_staging",
}
ALL_MODELS = [Tenant, DataSource, Scan, DataAsset, Field, Finding, AuditLog, ScanTask, Agent]


def _table(model: type[Base]) -> Table:
    table = model.__table__
    assert isinstance(table, Table)
    return table


def _fk_targets(model: type[Base]) -> dict[str, tuple[str, str | None]]:
    """column name -> (referenced 'table.column', ondelete)."""
    return {fk.parent.name: (fk.target_fullname, fk.ondelete) for fk in _table(model).foreign_keys}


def test_all_models_registered_on_metadata() -> None:
    assert set(Base.metadata.tables) == EXPECTED_TABLES


@pytest.mark.parametrize("model", ALL_MODELS, ids=lambda m: m.__name__)
def test_primary_key_is_single_uuid_column(model: type[Base]) -> None:
    pk_cols = list(_table(model).primary_key.columns)
    assert [c.name for c in pk_cols] == ["id"]
    assert isinstance(pk_cols[0].type, Uuid)
    assert pk_cols[0].server_default is not None  # gen_random_uuid() fallback


@pytest.mark.parametrize("model", ALL_MODELS, ids=lambda m: m.__name__)
def test_client_side_uuid_default(model: type[Base]) -> None:
    default = _table(model).c.id.default
    assert default is not None
    assert isinstance(default.arg(None), uuid.UUID)  # type: ignore[attr-defined]


@pytest.mark.parametrize("model", ALL_MODELS, ids=lambda m: m.__name__)
def test_timestamps_are_timezone_aware(model: type[Base]) -> None:
    for col in _table(model).columns:
        if col.name.endswith("_at") or col.name == "timestamp":
            assert col.type.timezone, f"{model.__name__}.{col.name} must be timezone-aware"  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("model", "has_updated_at"),
    [
        (Tenant, True),
        (DataSource, True),
        (DataAsset, True),
        (Finding, True),
        (Scan, False),
        (Field, False),
        (AuditLog, False),
    ],
)
def test_created_and_updated_columns(model: type[Base], has_updated_at: bool) -> None:
    cols = _table(model).c
    if model is AuditLog:
        assert "timestamp" in cols
    else:
        assert "created_at" in cols
    assert ("updated_at" in cols) is has_updated_at


def test_foreign_keys_and_delete_rules() -> None:
    assert _fk_targets(DataSource) == {"tenant_id": ("tenants.id", "CASCADE")}
    assert _fk_targets(Scan) == {
        "tenant_id": ("tenants.id", "CASCADE"),
        "source_id": ("data_sources.id", "CASCADE"),
    }
    assert _fk_targets(DataAsset) == {
        "last_scan_id": ("scans.id", "SET NULL"),
        "tenant_id": ("tenants.id", "CASCADE"),
        "source_id": ("data_sources.id", "CASCADE"),
    }
    assert _fk_targets(Field) == {"asset_id": ("data_assets.id", "CASCADE")}
    assert _fk_targets(Finding) == {
        "tenant_id": ("tenants.id", "CASCADE"),
        "field_id": ("fields.id", "CASCADE"),
        "scan_id": ("scans.id", "SET NULL"),
    }
    # Audit history must never be removed implicitly.
    assert _fk_targets(AuditLog) == {"tenant_id": ("tenants.id", "RESTRICT")}


def test_relationships_are_bidirectional() -> None:
    pairs = [
        (Tenant.data_sources, DataSource.tenant),
        (DataSource.assets, DataAsset.source),
        (DataSource.scans, Scan.source),
        (DataAsset.fields, Field.asset),
        (Field.findings, Finding.field),
        (Scan.findings, Finding.scan),
    ]
    for parent_side, child_side in pairs:
        assert parent_side.property.back_populates == child_side.key
        assert child_side.property.back_populates == parent_side.key


@pytest.mark.parametrize(
    ("model", "required", "optional"),
    [
        (Tenant, {"name"}, set()),
        (
            DataSource,
            {"tenant_id", "name", "type", "environment"},
            {"region", "owner_email", "vault_ref", "last_scan_at"},
        ),
        (Scan, {"tenant_id", "source_id", "status"}, {"started_at", "completed_at"}),
        (
            DataAsset,
            {"tenant_id", "source_id", "path", "asset_type"},
            {"row_count", "size_bytes", "encrypted_at_rest", "public_access"},
        ),
        (Field, {"asset_id", "name"}, {"data_type", "json_path"}),
        (
            Finding,
            {
                "tenant_id",
                "field_id",
                "category",
                "confidence",
                "match_count",
                "sample_size",
                "detector_version",
                "status",
            },
            {"masked_sample", "scan_id"},
        ),
        (
            AuditLog,
            {"actor", "action", "resource_type", "timestamp", "metadata"},
            {"tenant_id", "resource_id"},
        ),
    ],
    ids=lambda v: v.__name__ if isinstance(v, type) else "",
)
def test_nullability(model: type[Base], required: set[str], optional: set[str]) -> None:
    cols = _table(model).c
    for name in required:
        assert cols[name].nullable is False, f"{model.__name__}.{name} should be NOT NULL"
    for name in optional:
        assert cols[name].nullable is True, f"{model.__name__}.{name} should be nullable"


def test_finding_unique_constraint_on_field_and_category() -> None:
    uniques = {
        tuple(c.name for c in con.columns)
        for con in _table(Finding).constraints
        if isinstance(con, UniqueConstraint)
    }
    assert ("field_id", "category") in uniques


def test_finding_check_constraints_present() -> None:
    names = {
        str(con.name) for con in _table(Finding).constraints if isinstance(con, CheckConstraint)
    }
    assert {"confidence_range", "match_count_within_sample"} <= {
        n.removeprefix("ck_findings_") for n in names
    }


def test_no_credential_columns_on_data_source() -> None:
    cols = set(_table(DataSource).c.keys())
    assert not cols & {"password", "secret", "connection_string", "credentials", "api_key"}
    assert "vault_ref" in cols  # reference to a secret, not the secret


def test_all_foreign_keys_are_named() -> None:
    for table in Base.metadata.sorted_tables:
        for con in table.constraints:
            if isinstance(con, ForeignKeyConstraint):
                assert con.name, f"unnamed FK on {table.name}"


# --- AuditLog ----------------------------------------------------------------


def test_audit_log_metadata_column_is_jsonb() -> None:
    col = _table(AuditLog).c["metadata"]
    assert isinstance(col.type, JSONB)
    assert AuditLog.event_metadata.property.columns[0] is col


def test_audit_log_defaults_metadata_to_empty_dict() -> None:
    col = _table(AuditLog).c["metadata"]
    assert col.default is not None
    assert col.default.arg(None) == {}  # type: ignore[attr-defined]


def test_audit_log_orm_guard_rejects_update_and_delete() -> None:
    entry = AuditLog(actor="system", action="test", resource_type="tenant")
    with pytest.raises(AuditLogImmutableError):
        _reject_mutation(None, None, entry)  # type: ignore[arg-type]


def test_audit_log_guard_is_registered_for_update_and_delete() -> None:
    from sqlalchemy import event

    assert event.contains(AuditLog, "before_update", _reject_mutation)
    assert event.contains(AuditLog, "before_delete", _reject_mutation)
