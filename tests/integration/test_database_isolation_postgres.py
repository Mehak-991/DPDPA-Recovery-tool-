"""Day 25: the database itself enforces tenant isolation and the append-only audit log.

Unlike the other integration tests, the services here connect as the production logins:
``dpdpa_app`` (API) and ``dpdpa_ops`` (scheduler, admin command line). SYNTHETIC data only.
"""

# Fixtures are imported and requested by name, which ruff reports as redefinitions.
# ruff: noqa: F811

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, create_engine, select, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import DBAPIError, IntegrityError, ProgrammingError
from sqlalchemy.orm import Session, sessionmaker

from backend.admin.provisioning import ProvisioningService
from backend.agent_gateway import AgentGatewayService, LeaseRecoveryService
from backend.agent_gateway.ingestion import AssetIngestionService
from backend.agent_gateway.maintenance import run_maintenance_pass
from backend.agent_gateway.preflight import (
    DatabaseNotReady,
    login_is_restricted,
    wait_for_database,
)
from backend.agent_gateway.scheduler import MaintenanceScheduler
from backend.agent_registry import AgentAuthenticator
from backend.agent_registry.errors import (
    AgentAuthenticationError,
    AgentAuthFailure,
    DuplicateAgentIdentityError,
)
from backend.api.health import DatabaseProbe
from backend.common.config import Settings
from backend.orchestrator.coordinator import ScanTaskCoordinator
from backend.orchestrator.errors import SourceBusyError
from backend.orchestrator.settlement import ScanSettlementService
from backend.store import tenancy
from backend.store.asset_repository import AssetRecord
from backend.store.base import Base
from backend.store.models import (
    AssetType,
    DataAsset,
    DiscoveryStaging,
    Field,
    Finding,
    Scan,
    ScanStatus,
    ScanTask,
    TaskStatus,
)
from tests.agent_certs import make_cert
from tests.database_guard import drop_test_database
from tests.integration.conftest import REPO_ROOT, ROLES_SCRIPT, apply_roles
from tests.integration.test_agent_channel_postgres import (  # noqa: F401 - fixtures by name
    Org,
    app,
    bearer,
    factory,
    org,
    other,
    public,
    run_concurrently,
)

Factory = sessionmaker[Session]
TABLES = sorted(Base.metadata.tables)
DAY20 = "4c1e7a90d2f6"


def as_role(url: URL, role: str, **options: Any) -> Engine:
    """An engine whose connections have exactly the rights of ``role``."""
    return create_engine(url.update_query_dict({"options": f"-c role={role}"}), **options)


@pytest.fixture(autouse=True)
def _needs_roles(database_roles: bool) -> None:
    if not database_roles:
        pytest.skip("the test login is not a member of the Core's database logins")


@pytest.fixture
def app_db(test_db_url: URL) -> Iterator[Engine]:
    engine = as_role(test_db_url, "dpdpa_app")
    yield engine
    engine.dispose()


@pytest.fixture
def ops_db(test_db_url: URL) -> Iterator[Engine]:
    engine = as_role(test_db_url, "dpdpa_ops")
    yield engine
    engine.dispose()


def sessions(engine: Engine) -> Factory:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def fill(org: Org) -> None:
    """At least one row of ``org`` in every tenant table."""
    org.agent()
    scan_id = org.scan()
    with org.factory.begin() as s:
        task = s.scalars(select(ScanTask).filter_by(scan_id=scan_id)).one()
        asset = DataAsset(
            id=uuid.uuid4(), tenant_id=org.tenant_id, source_id=org.source_id,
            path=f"public.t{uuid.uuid4().hex[:6]}", asset_type=AssetType.TABLE,
        )  # fmt: skip
        s.add(asset)
        s.flush()
        field = Field(id=uuid.uuid4(), asset_id=asset.id, name="contact", data_type="text")
        s.add(field)
        s.flush()
        s.add_all(
            [
                Finding(
                    tenant_id=org.tenant_id, field_id=field.id, scan_id=scan_id,
                    category="email", confidence=0.9, match_count=1, sample_size=1,
                    detector_version="1",
                ),
                DiscoveryStaging(
                    task_id=task.id, attempt=1, path=asset.path, asset_type=AssetType.TABLE
                ),
            ]
        )  # fmt: skip


def count(session: Session, table: str) -> int:
    return int(session.scalar(text(f"SELECT count(*) FROM {table}")) or 0)  # noqa: S608


def denied(engine: Engine, statement: str) -> bool:
    with engine.connect() as conn, pytest.raises(DBAPIError) as info:
        conn.execute(text(statement))
    return getattr(info.value.orig, "sqlstate", None) == "42501"


# --------------------------------------------------------------------------- the schema


def test_every_table_is_protected(engine: Engine, app_db: Engine, ops_db: Engine) -> None:
    """A new table without a policy, or missing from roles.sql, fails here."""
    with engine.connect() as conn:
        protected = set(
            conn.scalars(
                text(
                    "SELECT c.relname FROM pg_class c JOIN pg_policy p ON p.polrelid = c.oid "
                    "WHERE c.relrowsecurity AND p.polname = 'tenant_isolation'"
                )
            )
        )
        owners = {
            row[0]: row[1]
            for row in conn.execute(
                text("SELECT tablename, tableowner FROM pg_tables WHERE schemaname = 'public'")
            )
        }
    assert protected == set(TABLES)
    assert {owners[t] for t in [*TABLES, "alembic_version"]} == {"dpdpa_owner"}
    for db in (app_db, ops_db):
        with db.connect() as conn:
            assert login_is_restricted(conn)
            for privilege, allowed in (
                ("SELECT", True), ("INSERT", True), ("UPDATE, DELETE, TRUNCATE", False),
            ):  # fmt: skip
                query = text("SELECT has_table_privilege('audit_log', :p)")
                assert conn.scalar(query, {"p": privilege}) is allowed
            assert not conn.scalar(text("SELECT has_schema_privilege('public', 'CREATE')"))
            for table in TABLES:
                query = text("SELECT has_table_privilege(:t, 'TRUNCATE, TRIGGER, REFERENCES')")
                assert not conn.scalar(query, {"t": table})


def test_the_audit_log_can_only_be_added_to(
    app_db: Engine, ops_db: Engine, org: Org, factory: Factory
) -> None:
    fill(org)
    for db in (app_db, ops_db):
        assert denied(db, "UPDATE audit_log SET actor = 'user:x'")
        assert denied(db, "DELETE FROM audit_log")
        assert denied(db, "TRUNCATE audit_log")
        assert denied(db, "ALTER TABLE audit_log DISABLE ROW LEVEL SECURITY")
        with db.connect() as conn:  # PostgreSQL only warns, and grants nothing
            conn.execute(text("GRANT UPDATE ON audit_log TO CURRENT_USER"))
            assert login_is_restricted(conn)
    with factory() as s:
        assert count(s, "audit_log") > 0


# --------------------------------------------------------------------------- isolation


def test_without_a_tenant_nothing_is_visible_or_writable(app_db: Engine, org: Org) -> None:
    fill(org)
    with sessions(app_db)() as s:
        assert {table: count(s, table) for table in TABLES} == dict.fromkeys(TABLES, 0)
        with pytest.raises(ProgrammingError, match="row-level security"):
            s.execute(
                text(
                    "INSERT INTO scans (id, tenant_id, source_id, status) "
                    "VALUES (gen_random_uuid(), :t, :s, 'pending')"
                ),
                {"t": org.tenant_id, "s": org.source_id},
            )


def test_queries_without_a_filter_see_one_tenant(
    app_db: Engine, org: Org, other: Org, factory: Factory
) -> None:
    fill(org)
    fill(other)
    with factory() as owner, sessions(app_db)() as s:
        tenancy.begin(s, org.tenant_id)
        assert list(s.scalars(text("SELECT id FROM tenants"))) == [org.tenant_id]
        for table in TABLES:
            assert 0 < count(s, table) < count(owner, table), table
            if table not in ("tenants", "fields", "discovery_staging"):
                found = set(s.scalars(text(f"SELECT tenant_id FROM {table}")))  # noqa: S608
                assert found == {org.tenant_id}, table
        (field,) = s.scalars(select(Field))
        assert s.get(DataAsset, field.asset_id) is not None
        (row,) = s.scalars(select(DiscoveryStaging))
        assert s.get(ScanTask, row.task_id) is not None


def test_other_tenants_rows_cannot_be_changed(
    app_db: Engine, org: Org, other: Org, factory: Factory
) -> None:
    fill(org)
    fill(other)
    with factory() as s:
        theirs = {
            "source": other.source_id,
            "asset": s.scalars(select(DataAsset.id).filter_by(tenant_id=other.tenant_id)).one(),
            "task": s.scalars(select(ScanTask.id).filter_by(tenant_id=other.tenant_id)).one(),
            "tenant": other.tenant_id,
            "mine": org.tenant_id,
        }
    changes = (
        "UPDATE scan_tasks SET priority = 1 WHERE id = :task",
        "UPDATE data_sources SET name = 'x' WHERE id = :source",
        "UPDATE fields SET name = 'x' WHERE asset_id = :asset",
        "DELETE FROM discovery_staging WHERE task_id = :task",
    )
    refused = (
        "INSERT INTO fields (id, asset_id, name) VALUES (gen_random_uuid(), :asset, 'x')",
        "INSERT INTO discovery_staging (task_id, attempt, path, asset_type) "
        "VALUES (:task, 9, 'a.b', 'table')",
        "INSERT INTO audit_log (id, tenant_id, actor, action, resource_type) "
        "VALUES (gen_random_uuid(), :tenant, 'user:x', 'x', 'x')",
        "UPDATE agents SET tenant_id = :tenant WHERE tenant_id = :mine",
    )
    for statement in changes:
        with sessions(app_db)() as s:
            tenancy.begin(s, org.tenant_id)
            result: Any = s.execute(text(statement), theirs)
            assert result.rowcount == 0, statement
    for statement in refused:
        with sessions(app_db)() as s, pytest.raises(ProgrammingError, match="row-level security"):
            tenancy.begin(s, org.tenant_id)
            s.execute(text(statement), theirs)


def test_the_tenant_does_not_outlive_its_transaction(test_db_url: URL, org: Org) -> None:
    engine = as_role(test_db_url, "dpdpa_app", pool_size=1, max_overflow=0)
    try:
        for finish in ("commit", "rollback"):
            with sessions(engine)() as s:
                tenancy.begin(s, org.tenant_id)
                pid = s.scalar(text("SELECT pg_backend_pid()"))
                assert count(s, "tenants") == 1
                getattr(s, finish)()
                assert count(s, "tenants") == 0
            with sessions(engine)() as s:  # the next user of the same connection
                assert s.scalar(text("SELECT pg_backend_pid()")) == pid
                assert count(s, "tenants") == 0
    finally:
        engine.dispose()


# --------------------------------------------------------------------------- tenant lookups


def test_each_lookup_belongs_to_one_login(app_db: Engine, ops_db: Engine, org: Org) -> None:
    assert denied(app_db, "SELECT * FROM tenant_directory()")
    assert denied(ops_db, "SELECT agent_tenant('00')")
    with sessions(ops_db)() as s:
        assert org.tenant_id in {row[0] for row in tenancy.tenant_directory(s)}
        assert count(s, "tenants") == 0  # the table itself stays closed


def test_agents_of_two_tenants_authenticate(app_db: Engine, org: Org, other: Org) -> None:
    authenticator = AgentAuthenticator(sessions(app_db))
    for owner in (org, other):
        agent_id, cert = owner.agent()
        principal = authenticator.authenticate(cert.der)
        assert (principal.agent_id, principal.tenant_id) == (agent_id, owner.tenant_id)
    _, inactive = org.agent(activate=False)
    for cert, reason in (
        (make_cert(), AgentAuthFailure.UNKNOWN_AGENT),
        (inactive, AgentAuthFailure.INACTIVE),
    ):
        with pytest.raises(AgentAuthenticationError) as info:
            authenticator.authenticate(cert.der)
        assert info.value.reason is reason


def test_a_certificate_of_another_tenant_cannot_be_registered(
    app_db: Engine, org: Org, other: Org
) -> None:
    """The other tenant's agent is invisible now, but the unique index still decides."""
    _, cert = other.agent()
    own = Org.__new__(Org)
    own.__dict__.update(org.__dict__)
    registry = type(org.registry)(sessions(app_db))
    with pytest.raises(DuplicateAgentIdentityError):
        registry.register_agent(
            tenant_id=org.tenant_id, name="copy", certificate_pem=cert.pem, actor="user:r"
        )


def stuck_task(owner: Org) -> uuid.UUID:
    """A task whose agent claimed it and disappeared."""
    _, cert = owner.agent()
    owner.scan()
    gateway = AgentGatewayService(owner.factory)
    view = gateway.claim_next(AgentAuthenticator(owner.factory).authenticate(cert.der))
    assert view is not None
    with owner.factory.begin() as s:
        task = s.get(ScanTask, view.task.task_id)
        assert task is not None
        task.lease_expires_at = datetime.now(UTC) - timedelta(minutes=1)
        task.claimed_at = datetime.now(UTC) - timedelta(minutes=9)
    return view.task.task_id


def status_of(factory: Factory, task_id: uuid.UUID) -> TaskStatus:
    with factory() as s:
        task = s.get(ScanTask, task_id)
        assert task is not None
        return task.status


@pytest.mark.parametrize("entry", ["once", "loop"])
def test_maintenance_reaches_every_tenant(
    ops_db: Engine, factory: Factory, org: Org, other: Org, entry: str
) -> None:
    tasks = [stuck_task(org), stuck_task(other)]
    settings = Settings(_env_file=None)
    if entry == "once":
        run_maintenance_pass(sessions(ops_db), settings=settings, recovery_limit=1000)
    else:
        report = MaintenanceScheduler(sessions(ops_db), settings=settings).run_pass()
        assert report.ok and report.health is not None and report.health.evaluated >= 2
    assert [status_of(factory, t) for t in tasks] == [TaskStatus.PENDING] * 2


def test_one_failing_tenant_does_not_stop_maintenance_of_the_others(
    ops_db: Engine, factory: Factory, org: Org, other: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    broken, healthy = stuck_task(org), stuck_task(other)
    original = LeaseRecoveryService._next_candidate

    def flaky(session: Session, now: Any, tenant_id: uuid.UUID, passed: Any) -> Any:
        if tenant_id == org.tenant_id:
            raise RuntimeError("boom")
        return original(session, now, tenant_id, passed)

    monkeypatch.setattr(LeaseRecoveryService, "_next_candidate", staticmethod(flaky))
    report = MaintenanceScheduler(sessions(ops_db), settings=Settings(_env_file=None)).run_pass()
    assert report.errors == ("recovery:RuntimeError",)  # reported, so the loop backs off
    assert status_of(factory, healthy) is TaskStatus.PENDING
    assert status_of(factory, broken) is TaskStatus.CLAIMED


def test_scan_and_admin_flow_with_the_production_logins(
    app_db: Engine, ops_db: Engine, factory: Factory
) -> None:
    admin = ProvisioningService(sessions(ops_db), actor="os:admin")
    tenant = admin.create_tenant(f"Example {uuid.uuid4().hex[:8]}").tenant_id
    source = admin.add_source(tenant, "crm", "postgresql", "test").source_id
    assert tenant in {t.tenant_id for t in admin.list_tenants()}
    assert [s.source_id for s in admin.list_sources(tenant)] == [source]

    api = sessions(app_db)
    org = Org.__new__(Org)
    org.tenant_id, org.source_id, org.factory = tenant, source, factory
    org.registry, org.coord = type(Org(factory).registry)(api), ScanTaskCoordinator(api)
    _, cert = org.agent()
    scan_id = org.scan()
    principal = AgentAuthenticator(api).authenticate(cert.der)
    gateway = AgentGatewayService(api)
    gateway.check_in(principal)
    claimed = gateway.claim_next(principal)
    assert claimed is not None
    task_id = claimed.task.task_id
    gateway.start(principal, task_id)
    ingestion = AssetIngestionService(gateway, ScanSettlementService(api))
    ingestion.store_batch(
        principal, task_id, attempt=1, assets=[AssetRecord("public.t1", AssetType.TABLE)]
    )
    ingestion.complete(principal, task_id, attempt=1, asset_count=1, truncated=False)
    with factory() as s:
        scan = s.get(Scan, scan_id)
        assert scan is not None and scan.status is ScanStatus.COMPLETED
        assert [a.path for a in s.scalars(select(DataAsset).filter_by(source_id=source))] == [
            "public.t1"
        ]


# --------------------------------------------------------------------------- start-up checks


def test_a_powerful_login_is_refused_where_it_matters(
    engine: Engine, app_db: Engine, ops_db: Engine
) -> None:
    assert wait_for_database(ops_db, timeout_seconds=0, restricted_login=True)
    with pytest.raises(DatabaseNotReady) as info:
        wait_for_database(engine, timeout_seconds=0, restricted_login=True)
    assert info.value.reason == "unsafe_login"
    good = DatabaseProbe(lambda: app_db, restricted_login=True).check()
    assert good.ready
    bad = DatabaseProbe(lambda: engine, restricted_login=True).check()
    assert (bad.database, bad.reachable, bad.ready) == ("unsafe_login", True, False)
    assert DatabaseProbe(lambda: engine).check().ready  # development


# --------------------------------------------------------------------------- one scan per source


def test_a_source_has_one_open_scan(app_db: Engine, org: Org, public: Any) -> None:
    coord = ScanTaskCoordinator(sessions(app_db))

    def create() -> uuid.UUID:
        view = coord.create_scan(tenant_id=org.tenant_id, source_id=org.source_id, actor="user:ops")
        return view.scan.scan_id

    results = run_concurrently(*[create] * 4)
    created = [r for r in results if isinstance(r, uuid.UUID)]
    assert len(created) == 1
    assert sum(isinstance(r, SourceBusyError) for r in results) == 3, results
    with org.factory() as s:
        assert len(list(s.scalars(select(Scan).filter_by(source_id=org.source_id)))) == 1

    ops = bearer(org.tenant_id, "scans:read scans:write")
    body = {"source_id": str(org.source_id)}
    busy = public.post("/api/v1/scans", json=body, headers=ops)
    assert (busy.status_code, busy.json()["error"]["code"]) == (409, "source_scan_in_progress")
    coord.start_scan(created[0], tenant_id=org.tenant_id, actor="user:ops")
    with pytest.raises(SourceBusyError):  # a running scan counts too
        create()
    coord.cancel_scan(created[0], tenant_id=org.tenant_id, actor="user:ops")
    assert public.post("/api/v1/scans", json=body, headers=ops).status_code == 201


# --------------------------------------------------------------------------- upgrade


@pytest.fixture
def spare_db(test_db_url: URL) -> Iterator[URL]:
    url = test_db_url.set(database="discovery_isolation_migration_test")
    admin = create_engine(test_db_url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        drop_test_database(conn, str(url.database))
        conn.execute(text(f'CREATE DATABASE "{url.database}"'))
    try:
        yield url
    finally:
        with admin.connect() as conn:
            drop_test_database(conn, str(url.database))
        admin.dispose()


def test_upgrading_a_database_owned_by_the_application(spare_db: URL) -> None:
    """The situation of the pilot database: dpdpa_app created and owns every table."""
    engine = create_engine(spare_db)
    app_url = spare_db.update_query_dict({"options": "-c role=dpdpa_app"})
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.attributes["database_url"] = app_url.render_as_string(hide_password=False)
    tenant, source, scan = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    ids = {"t": tenant, "s": source, "scan": scan}
    try:
        with engine.begin() as conn:
            conn.execute(text("GRANT USAGE, CREATE ON SCHEMA public TO dpdpa_app"))
        with pytest.raises(DBAPIError, match="not a Core database"):
            apply_roles_raising(engine)
        command.upgrade(cfg, DAY20)
        with pytest.raises(DBAPIError, match="alembic upgrade head"):
            apply_roles_raising(engine)
        with engine.begin() as conn:
            conn.execute(text("INSERT INTO tenants (id, name) VALUES (:t, 'Example')"), ids)
            conn.execute(
                text(
                    "INSERT INTO data_sources (id, tenant_id, name, type, environment) "
                    "VALUES (:s, :t, 'crm', 'postgresql', 'test')"
                ),
                ids,
            )
            for status in ("completed", "completed", "pending"):
                conn.execute(
                    text(
                        "INSERT INTO scans (id, tenant_id, source_id, status) "
                        "VALUES (gen_random_uuid(), :t, :s, :status)"
                    ),
                    {**ids, "status": status},
                )
            conn.execute(
                text("INSERT INTO scans (id, tenant_id, source_id) VALUES (:scan, :t, :s)"), ids
            )
        with pytest.raises(IntegrityError):  # two open scans: refused, nothing changed
            command.upgrade(cfg, "head")
        with engine.begin() as conn:
            conn.execute(text("UPDATE scans SET status = 'cancelled' WHERE id = :scan"), ids)
        command.upgrade(cfg, "head")
        before = snapshot(engine)

        # Until roles.sql has run, the application owns the tables and keeps working.
        with as_role(spare_db, "dpdpa_app").connect() as conn:
            assert conn.scalar(text("SELECT count(*) FROM scans")) == 4
            assert not login_is_restricted(conn)
        assert apply_roles(engine) and apply_roles(engine)  # repeating it is safe
        assert snapshot(engine) == before
        with as_role(spare_db, "dpdpa_app").connect() as conn:
            assert conn.scalar(text("SELECT count(*) FROM scans")) == 0
            assert login_is_restricted(conn)
            assert not conn.scalar(text("SELECT has_schema_privilege('public', 'CREATE')"))

        # From now on migrations belong to the owner.
        owner_url = spare_db.update_query_dict({"options": "-c role=dpdpa_owner"})
        cfg.attributes["database_url"] = owner_url.render_as_string(hide_password=False)
        command.downgrade(cfg, DAY20)
        assert snapshot(engine) == before
        command.upgrade(cfg, "head")
        assert apply_roles(engine) and snapshot(engine) == before
    finally:
        engine.dispose()


def snapshot(engine: Engine) -> dict[str, list[str]]:
    with engine.connect() as conn:
        return {
            table: sorted(conn.scalars(text(f"SELECT t::text FROM {table} t")))  # noqa: S608
            for table in TABLES
        }


def apply_roles_raising(engine: Engine) -> None:
    """roles.sql through SQLAlchemy, so a refusal is a DBAPIError."""
    with engine.connect() as conn:
        conn.exec_driver_sql(ROLES_SCRIPT.read_text(encoding="utf-8").replace("%", "%%"))
