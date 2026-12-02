"""Schema behaviour against real PostgreSQL. All data is synthetic."""

import uuid

import pytest
from sqlalchemy import Engine, inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.store.base import Base
from backend.store.models import (
    AssetType,
    AuditLog,
    AuditLogImmutableError,
    DataAsset,
    DataSource,
    Field,
    Finding,
    FindingStatus,
    Scan,
    ScanStatus,
    Tenant,
)


def _graph(session: Session) -> tuple[Tenant, DataSource, DataAsset, Field, Scan]:
    # Explicit id: the uuid4 column default is only applied at flush time.
    tenant = Tenant(id=uuid.uuid4(), name=f"Example Org {uuid.uuid4().hex[:8]}")
    source = DataSource(tenant=tenant, name="crm-db", type="postgresql", region="ap-south-1")
    asset = DataAsset(
        source=source, tenant_id=tenant.id, path="public.customers", asset_type=AssetType.TABLE
    )
    field = Field(asset=asset, name="contact_email", data_type="varchar")
    scan = Scan(source=source, tenant_id=tenant.id)
    session.add_all([tenant, source, asset, field, scan])
    session.flush()
    return tenant, source, asset, field, scan


def _finding(tenant: Tenant, field: Field, scan: Scan | None, **kw: object) -> Finding:
    values: dict[str, object] = {
        "tenant_id": tenant.id,
        "field": field,
        "scan": scan,
        "category": "email",
        "confidence": 0.95,
        "match_count": 9,
        "sample_size": 10,
        "masked_sample": "j***@example.com",
        "detector_version": "test-0.1",
    }
    values.update(kw)
    return Finding(**values)


def test_migrated_schema_matches_models(engine: Engine) -> None:
    inspector = inspect(engine)
    assert set(Base.metadata.tables) <= set(inspector.get_table_names())
    with engine.connect() as conn:
        version = conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    assert version


def test_insert_full_graph_and_navigate_relationships(session: Session) -> None:
    tenant, _, _, field, scan = _graph(session)
    finding = _finding(tenant, field, scan)
    session.add(finding)
    session.flush()
    session.expire_all()

    loaded = session.get(Finding, finding.id)
    assert loaded is not None
    assert isinstance(loaded.id, uuid.UUID)
    assert loaded.status is FindingStatus.OPEN  # server/client default
    assert loaded.field.asset.source.tenant.id == tenant.id
    assert loaded.scan is not None and loaded.scan.status is ScanStatus.PENDING
    assert loaded.created_at.tzinfo is not None
    assert [s.name for s in session.get_one(Tenant, tenant.id).data_sources] == ["crm-db"]


def test_finding_unique_per_field_and_category(session: Session) -> None:
    tenant, _, _, field, scan = _graph(session)
    session.add(_finding(tenant, field, scan))
    session.flush()
    session.add(_finding(tenant, field, scan, confidence=0.5))
    with pytest.raises(IntegrityError, match="uq_findings_field_id_category"):
        session.flush()


def test_same_category_allowed_on_different_fields(session: Session) -> None:
    tenant, _, asset, field, scan = _graph(session)
    other = Field(asset=asset, name="backup_email")
    session.add_all([_finding(tenant, field, scan), _finding(tenant, other, scan)])
    session.flush()


def test_foreign_key_enforced(session: Session) -> None:
    session.add(
        Field(asset_id=uuid.uuid4(), name="orphan")  # asset does not exist
    )
    with pytest.raises(IntegrityError, match="fk_fields_asset_id_data_assets"):
        session.flush()


def test_required_field_enforced(session: Session) -> None:
    tenant = Tenant(name=f"Example Org {uuid.uuid4().hex[:8]}")
    session.add(tenant)
    session.flush()
    session.add(DataSource(tenant_id=tenant.id, name="no-type"))  # type is NOT NULL
    with pytest.raises(IntegrityError, match="not-null"):
        session.flush()


def test_confidence_check_constraint(session: Session) -> None:
    tenant, _, _, field, scan = _graph(session)
    session.add(_finding(tenant, field, scan, confidence=1.5))
    with pytest.raises(IntegrityError, match="ck_findings_confidence_range"):
        session.flush()


def test_enum_check_constraint_rejects_unknown_status(session: Session) -> None:
    tenant, source, *_ = _graph(session)
    with pytest.raises(IntegrityError, match="ck_scans_scan_status"):
        session.execute(
            text("INSERT INTO scans (tenant_id, source_id, status) VALUES (:t, :s, 'bogus')"),
            {"t": tenant.id, "s": source.id},
        )


def test_deleting_source_cascades_to_assets_fields_findings(session: Session) -> None:
    tenant, source, asset, field, scan = _graph(session)
    finding = _finding(tenant, field, scan)
    session.add(finding)
    session.flush()
    ids = (asset.id, field.id, finding.id)

    session.delete(source)
    session.flush()
    session.expire_all()

    assert session.get(DataAsset, ids[0]) is None
    assert session.get(Field, ids[1]) is None
    assert session.get(Finding, ids[2]) is None


def test_deleting_scan_keeps_finding(session: Session) -> None:
    tenant, _, _, field, scan = _graph(session)
    finding = _finding(tenant, field, scan)
    session.add(finding)
    session.flush()

    session.execute(text("DELETE FROM scans WHERE id = :id"), {"id": scan.id})
    session.expire_all()
    reloaded = session.get_one(Finding, finding.id)
    assert reloaded.scan_id is None


# --- AuditLog ----------------------------------------------------------------


def test_audit_log_insert_and_defaults(session: Session) -> None:
    tenant, *_ = _graph(session)
    entry = AuditLog(
        tenant_id=tenant.id,
        actor="system",
        action="data_source.created",
        resource_type="data_source",
        resource_id="synthetic-id",
        event_metadata={"source_type": "postgresql"},
    )
    session.add(entry)
    session.flush()
    session.expire_all()

    row = session.scalars(select(AuditLog).where(AuditLog.id == entry.id)).one()
    assert row.timestamp.tzinfo is not None
    assert row.event_metadata == {"source_type": "postgresql"}


def test_audit_log_orm_update_is_rejected(session: Session) -> None:
    entry = AuditLog(actor="system", action="login", resource_type="session")
    session.add(entry)
    session.flush()

    entry.action = "tampered"
    with pytest.raises(AuditLogImmutableError):
        session.flush()


def test_audit_log_orm_delete_is_rejected(session: Session) -> None:
    entry = AuditLog(actor="system", action="login", resource_type="session")
    session.add(entry)
    session.flush()

    session.delete(entry)
    with pytest.raises(AuditLogImmutableError):
        session.flush()


def test_tenant_with_audit_history_cannot_be_deleted(session: Session) -> None:
    tenant, *_ = _graph(session)
    session.add(AuditLog(tenant_id=tenant.id, actor="system", action="x", resource_type="tenant"))
    session.flush()

    with pytest.raises(IntegrityError, match="fk_audit_log_tenant_id_tenants"):
        session.execute(text("DELETE FROM tenants WHERE id = :id"), {"id": tenant.id})
