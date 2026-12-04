"""Safe finding storage against real PostgreSQL. All identifiers are SYNTHETIC sentinels.

Runs the full agent pipeline (detect → validate → mask → payload) over sentinel rows,
persists through ``save_finding`` and then checks that no sentinel appears in any
table, in any SQL parameter sent to the database, or in the logs.
"""

import logging
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import Connection, Engine, event, select, text
from sqlalchemy.orm import Session

from agent.classifier.findings import build_findings
from backend.store.base import Base
from backend.store.finding_repository import FindingRecord, save_finding
from backend.store.models import AssetType, DataAsset, DataSource, Field, Finding, Scan, Tenant
from tests.pii_sentinels import SENTINELS, VALID_SENTINELS, assert_no_leak

COLUMNS = ["identifier", "notes"]


@pytest.fixture
def sql_params(engine: Engine) -> Iterator[list[str]]:
    """Every statement and parameter set sent to the database during the test."""
    seen: list[str] = []

    def capture(conn: Connection, cursor: Any, statement: str, parameters: Any, *args: Any) -> None:
        seen.append(statement)
        seen.append(repr(parameters))

    event.listen(engine, "before_cursor_execute", capture)
    yield seen
    event.remove(engine, "before_cursor_execute", capture)


def _graph(session: Session) -> tuple[Tenant, Scan, dict[str, Field]]:
    tenant = Tenant(id=uuid.uuid4(), name=f"Example Org {uuid.uuid4().hex[:8]}")
    source = DataSource(tenant=tenant, name="synthetic-db", type="postgresql")
    asset = DataAsset(
        source=source, tenant_id=tenant.id, path="public.people", asset_type=AssetType.TABLE
    )
    fields = {name: Field(id=uuid.uuid4(), asset=asset, name=name) for name in COLUMNS}
    scan = Scan(id=uuid.uuid4(), source=source, tenant_id=tenant.id)
    session.add_all([tenant, source, asset, scan, *fields.values()])
    session.flush()
    return tenant, scan, fields


def _rows() -> list[tuple[str, str]]:
    mixed = " | ".join(s.value for s in SENTINELS)
    return [(s.value, f"note {s.value}; {mixed}") for s in SENTINELS]


def _persist(session: Session) -> list[Finding]:
    tenant, scan, fields = _graph(session)
    saved = []
    for finding in build_findings(_rows(), COLUMNS):
        if not finding.is_reportable:
            continue
        payload = finding.to_payload()  # what the agent would send to the Core
        saved.append(
            save_finding(
                session,
                tenant_id=tenant.id,
                field_id=fields[finding.column].id,
                scan_id=scan.id,
                record=FindingRecord.from_payload(payload),
            )
        )
    return saved


def test_persisted_findings_hold_only_masked_metadata(session: Session) -> None:
    saved = _persist(session)
    session.expire_all()

    categories = {f.category for f in saved}
    assert {s.category.value for s in VALID_SENTINELS} <= categories
    for finding in session.scalars(select(Finding).where(Finding.id.in_([f.id for f in saved]))):
        assert 0 < finding.match_count <= finding.sample_size
        assert finding.masked_sample is not None
        assert sum(ch.isdigit() for ch in finding.masked_sample) <= 4
        assert_no_leak(repr(finding), "repr(Finding)")


def test_no_sentinel_in_any_database_table(session: Session) -> None:
    _persist(session)
    dump: list[str] = []
    for table in Base.metadata.tables:
        rows = session.execute(text(f'SELECT row_to_json(t)::text FROM "{table}" t'))  # noqa: S608
        dump.extend(r[0] for r in rows)
    assert dump
    assert_no_leak("\n".join(dump), "database rows (all tables)")


def test_no_sentinel_in_sql_parameters(session: Session, sql_params: list[str]) -> None:
    _persist(session)
    assert sql_params
    assert_no_leak("\n".join(sql_params), "SQL statements / parameters")


def test_no_sentinel_in_logs(session: Session, caplog: pytest.LogCaptureFixture) -> None:
    for name in list(logging.root.manager.loggerDict):
        if name.startswith(("agent", "backend", "sqlalchemy")):
            logging.getLogger(name).disabled = False
    with caplog.at_level(logging.DEBUG):
        _persist(session)
    assert_no_leak(caplog.text, "captured logs")


def test_save_finding_upserts_per_field_and_category(session: Session) -> None:
    tenant, scan, fields = _graph(session)
    field_id = fields["identifier"].id
    first = save_finding(
        session,
        tenant_id=tenant.id,
        field_id=field_id,
        scan_id=scan.id,
        record=FindingRecord("email", 3, 10, 0.9, "regex-1", "t***@e***.com"),
    )
    second = save_finding(
        session,
        tenant_id=tenant.id,
        field_id=field_id,
        record=FindingRecord("email", 7, 20, 0.9, "regex-1", None),
    )
    assert first.id == second.id
    session.expire_all()
    stored = session.get_one(Finding, first.id)
    assert (stored.match_count, stored.sample_size, stored.masked_sample) == (7, 20, None)
    assert stored.scan_id is None
