"""Day 20: the admin command line, the inventory migration with existing data, and the whole
pilot flow (CLI, operator API, real agent runtime, inventory). Live PostgreSQL, and MySQL
when ``TEST_MYSQL_URL`` is configured. SYNTHETIC data only.
"""

# ruff: noqa: F811 - pytest fixtures imported from other test modules

import json
import logging
import re
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, select, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from agent.runtime import DiscoverAssetsHandler, LocalSourceMaterialProvider, RunResult
from backend.admin import __main__ as cli
from backend.orchestrator.settlement import ScanSettlementService
from backend.store.models import AuditLog, DataSource, Tenant
from tests.database_guard import drop_test_database
from tests.integration.conftest import REPO_ROOT, grant_read
from tests.integration.test_agent_channel_postgres import (  # noqa: F401 - fixtures by name
    Org,
    app,
    bearer,
    factory,
    org,
    public,
)
from tests.integration.test_agent_runtime_postgres import (  # noqa: F401
    PASSWORD_ENV,
    PII_SENTINEL,
    Agent,
    database_source,
    mysql_url,
    registry,
    write_sources,
)

Factory = sessionmaker[Session]
SECRET = "zz-Secret-Pw-5550001234"  # noqa: S105 - fake sentinel
MOBILE = "9876543210"
Run = Callable[..., tuple[int, str, str]]


@pytest.fixture
def run(engine: Engine, capsys: pytest.CaptureFixture[str]) -> Run:
    # The command line has the rights of dpdpa_ops, not of the API (see conftest.py).
    ops = sessionmaker(bind=engine, info={"role": "dpdpa_ops"})

    def call(*argv: str) -> tuple[int, str, str]:
        capsys.readouterr()
        code = cli.main(argv, session_factory=ops)
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return call


def unique(prefix: str) -> str:
    return f"{prefix} {uuid.uuid4().hex[:8]}"


def new_tenant(run: Run, *extra: str) -> uuid.UUID:
    code, out, err = run("tenant", "create", "--name", unique("Example"), *extra)
    assert code == 0, err
    return uuid.UUID(out.split(": ")[1].strip())


def add_source(run: Run, tenant: uuid.UUID, kind: str = "postgresql", *extra: str) -> Any:
    return run(
        "source", "add", "--tenant", str(tenant), "--name", unique("crm"), "--type", kind,
        "--environment", "test", *extra,
    )  # fmt: skip


def audit(factory: Factory, tenant: uuid.UUID) -> list[AuditLog]:
    with factory() as s:
        return list(s.scalars(select(AuditLog).filter_by(tenant_id=tenant)))


# --------------------------------------------------------------------------- admin CLI


def test_tenant_commands(run: Run, factory: Factory) -> None:
    name, wanted = unique("Acme"), uuid.uuid4()
    code, out, _ = run(
        "--operator", "asha", "tenant", "create", "--name", name, "--id", str(wanted)
    )
    assert code == 0 and str(wanted) in out
    assert f"{wanted}\t{name}" in run("tenant", "list")[1]
    (event,) = audit(factory, wanted)
    assert (event.action, event.actor) == ("tenant.created", cli.os_actor())
    assert event.event_metadata == {"declared_operator": "asha"}  # and no tenant name

    for argv, reason in (
        (("--name", name), "tenant_name_taken"),
        (("--name", unique("Other"), "--id", str(wanted)), "tenant_id_taken"),
        (("--name", unique("Other"), "--id", SECRET), "invalid_id"),
        (("--name", f"mysql://u:{SECRET}@h/db"), "invalid_name"),
    ):
        code, out, err = run("tenant", "create", *argv)
        assert (code, out) == (3, "") and reason in err
        assert SECRET not in err and name not in err
    assert len(audit(factory, wanted)) == 1


def test_source_commands(run: Run, factory: Factory) -> None:
    tenant, other = new_tenant(run), new_tenant(run)
    code, out, err = add_source(
        run, tenant, "postgresql", "--region", "ap-south-1", "--vault-ref", "vault:kv/zzref#r"
    )
    assert code == 0, err
    source_id = uuid.UUID(re.findall(r"created: (\S+)", out)[0])
    template = json.loads(out[out.index("{") : out.rindex("}") + 1])
    entry = template["sources"][str(source_id)]
    assert entry["sslmode"] == "verify-full"
    assert re.fullmatch(r"DPDPA_SRC_[0-9A-F]{8}_PASSWORD", entry["password_env"])
    assert "password" not in entry and "zzref" not in out

    code, out, _ = run("source", "list", "--tenant", str(tenant))
    assert str(source_id) in out and "vault-ref:set" in out and "zzref" not in out
    assert run("source", "list", "--tenant", str(other))[1] == ""  # tenant isolation
    with factory() as s:
        row = s.get(DataSource, source_id)
        assert row is not None and row.tenant_id == tenant and row.vault_ref == "vault:kv/zzref#r"
        name = row.name
    event = next(a for a in audit(factory, tenant) if a.action == "data_source.created")
    assert event.event_metadata == {
        "source_type": "postgresql", "environment": "test", "vault_ref_set": True,
    }  # fmt: skip

    def refuse(reason: str, **changes: str) -> None:
        options = {
            "tenant": str(tenant), "name": unique("x"), "type": "mysql", "environment": "test",
            **changes,
        }  # fmt: skip
        argv = [part for key, value in options.items() for part in (f"--{key}", value)]
        code, out, err = run("source", "add", *argv)
        assert (code, out) == (3, "") and reason in err and SECRET not in err

    refuse("source_name_taken", name=name)
    refuse("tenant_not_found", tenant=str(uuid.uuid4()))
    refuse("source_type_not_enabled", type="s3")
    refuse("invalid_environment", environment=SECRET)
    refuse("invalid_region", region=f"{SECRET}!")
    refuse("invalid_vault_ref", **{"vault-ref": SECRET})
    refuse("invalid_vault_ref", **{"vault-ref": f"postgresql://u:{SECRET}@h/db"})
    assert run("source", "list", "--tenant", str(uuid.uuid4()))[0] == 3
    assert len(run("source", "list", "--tenant", str(tenant))[1].splitlines()) == 1


def test_creation_and_audit_are_one_transaction(
    run: Run, factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    tenant_id = uuid.uuid4()
    monkeypatch.setattr(cli, "os_actor", lambda: "x" * 300)  # the audit insert fails
    code, out, err = run("tenant", "create", "--name", unique("A"), "--id", str(tenant_id))
    assert code == 4 and out == "" and "nothing was changed" in err
    with factory() as s:
        assert s.get(Tenant, tenant_id) is None


def test_database_problems_have_clean_exit_codes(
    capsys: pytest.CaptureFixture[str], empty_db: Engine
) -> None:
    down = create_engine(
        f"postgresql+psycopg://nobody:{SECRET}@127.0.0.1:1/none",
        connect_args={"connect_timeout": 2},
    )
    for engine, code, reason in (
        (create_engine("sqlite://"), 2, "not_postgresql"),
        (down, 4, "unreachable"),
        (empty_db, 4, "schema_outdated"),
    ):
        assert cli.main(["tenant", "list"], session_factory=sessionmaker(bind=engine)) == code
        captured = capsys.readouterr()
        assert reason in captured.err and SECRET not in captured.err + captured.out
        engine.dispose()


# --------------------------------------------------------------------------- migration


@pytest.fixture
def empty_db(test_db_url: URL) -> Iterator[Engine]:
    """A second, empty throwaway database next to the test database."""
    name = f"{test_db_url.database}_mig"
    admin = create_engine(test_db_url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        drop_test_database(conn, name)
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    engine = create_engine(test_db_url.set(database=name))
    yield engine
    engine.dispose()
    with admin.connect() as conn:
        drop_test_database(conn, name)
    admin.dispose()


def test_inventory_migration_keeps_existing_data_both_ways(empty_db: Engine) -> None:
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.attributes["database_url"] = empty_db.url.render_as_string(hide_password=False)
    tenant, source, scan, task, asset = (uuid.uuid4() for _ in range(5))
    ids = {"t": tenant, "s": source, "c": scan, "k": task, "a": asset}

    def counts() -> list[int]:
        with empty_db.connect() as conn:
            return [
                conn.execute(text(f"SELECT count(*) FROM {t}")).scalar_one()  # noqa: S608
                for t in ("tenants", "data_sources", "scans", "scan_tasks", "data_assets")
            ]

    command.upgrade(cfg, "9b6be5e34db2")
    with empty_db.begin() as conn:
        conn.execute(text("INSERT INTO tenants (id, name) VALUES (:t, 'T')"), ids)
        conn.execute(
            text(
                "INSERT INTO data_sources (id, tenant_id, name, type) "
                "VALUES (:s, :t, 'S', 'postgresql')"
            ),
            ids,
        )
        conn.execute(
            text(
                "INSERT INTO scans (id, tenant_id, source_id, status, started_at, completed_at) "
                "VALUES (:c, :t, :s, 'completed', now(), now())"
            ),
            ids,
        )
        conn.execute(
            text(
                "INSERT INTO scan_tasks (id, tenant_id, scan_id, task_type, status, "
                "assigned_agent_id, attempt_count, claimed_at, started_at, completed_at) "
                "VALUES (:k, :t, :c, 'discover_assets', 'completed', 'a', 1, now(), now(), now())"
            ),
            ids,
        )
        conn.execute(
            text(
                "INSERT INTO data_assets (id, tenant_id, source_id, path, asset_type) "
                "VALUES (:a, :t, :s, 'public.old', 'table')"
            ),
            ids,
        )
    before = counts()
    command.upgrade(cfg, "head")
    assert counts() == before == [1, 1, 1, 1, 1]
    with empty_db.begin() as conn:
        conn.execute(
            text("INSERT INTO discovery_staging (task_id, attempt, path, asset_type) "
                 "VALUES (:k, 1, 'public.x', 'table')"),
            ids,
        )  # fmt: skip
        conn.execute(
            text("UPDATE data_assets SET last_seen_at = now(), last_scan_id = :c WHERE id = :a"),
            ids,
        )
    for broken in (
        "UPDATE scan_tasks SET result_asset_count = 1 WHERE id = :k",
        "UPDATE scan_tasks SET result_asset_count = -1, result_truncated = false WHERE id = :k",
    ):
        with pytest.raises(IntegrityError), empty_db.begin() as conn:
            conn.execute(text(broken), ids)
    command.downgrade(cfg, "9b6be5e34db2")
    assert counts() == before
    command.upgrade(cfg, "head")
    assert counts() == before
    command.check(cfg)  # models and migrations agree


# --------------------------------------------------------------------------- the pilot flow


def pilot(
    run: Run, factory: Factory, public: TestClient, org: Org, app: Any, tmp_path: Path,
    url: URL, kind: str, schema: str, caplog: pytest.LogCaptureFixture,
) -> list[dict[str, Any]]:  # fmt: skip
    """CLI source, operator's scan, a failing then a working agent; returns the assets."""
    caplog.set_level(logging.DEBUG, logger="agent")
    caplog.set_level(logging.DEBUG, logger="backend")
    code, out, err = add_source(run, org.tenant_id, kind)
    assert code == 0, err
    source_id = uuid.UUID(re.findall(r"created: (\S+)", out)[0])
    ops = bearer(org.tenant_id, "scans:read scans:write assets:read")
    created = public.post("/api/v1/scans", json={"source_id": str(source_id)}, headers=ops)
    assert created.status_code == 201, created.text
    scan_id = created.json()["scan"]["id"]
    org.coord.start_scan(uuid.UUID(scan_id), tenant_id=org.tenant_id, actor="user:ops")

    _, cert = org.agent()
    sources = write_sources(
        tmp_path / "sources.json", {source_id: database_source(url, kind, [schema])}
    )

    def agent(definition: Path) -> Agent:
        materials = LocalSourceMaterialProvider(definition, env={PASSWORD_ENV: url.password or ""})
        return Agent(
            app, cert, registry(DiscoverAssetsHandler(materials, state_dir=tmp_path / "state"))
        )

    unreachable = write_sources(
        tmp_path / "down.json",
        {source_id: {**database_source(url, kind, [schema]), "host": "127.0.0.1", "port": 1}},
    )
    assert agent(unreachable).runtime.run_forever(max_tasks=1) is RunResult.FAILED
    settled = ScanSettlementService(factory).settle(tenant_id=org.tenant_id)
    assert dict(settled.outcomes) == {"retry_scheduled": 1}
    with factory.begin() as s:  # skip the retry delay
        s.execute(text("UPDATE scan_tasks SET next_retry_at = NULL WHERE scan_id = :i"),
                  {"i": scan_id})  # fmt: skip
    working = agent(sources)
    assert working.runtime.run_forever(max_tasks=1) is RunResult.COMPLETED

    assert public.get(f"/api/v1/scans/{scan_id}", headers=ops).json()["status"] == "completed"
    response = public.get(f"/api/v1/data-sources/{source_id}/assets", headers=ops)
    assert response.json()["latest_inventory"]["scan_id"] == scan_id
    with factory() as s:
        stored = json.dumps(
            [
                [str(v) for v in row]
                for table in ("audit_log", "data_assets", "scan_tasks", "discovery_staging")
                for row in s.execute(text(f"SELECT * FROM {table}"))  # noqa: S608
            ]
        )
    password = url.password or "?"
    for secret in (PII_SENTINEL, f"visits_{MOBILE}", password):
        assert secret not in stored and secret not in response.text and secret not in caplog.text
    items: list[dict[str, Any]] = response.json()["items"]
    return items


def check_pilot_items(items: list[dict[str, Any]], schema: str) -> None:
    paths = [i["path"] for i in items]
    assert f"{schema}.customers" in paths
    (hidden,) = [p for p in paths if "~" in p]
    assert re.fullmatch(re.escape(schema) + r"\.~[0-9a-f]{16}", hidden)


def test_pilot_flow_with_postgresql(
    run: Run, factory: Factory, public: TestClient, org: Org, app: Any, tmp_path: Path,
    source_db_url: URL, engine: Engine, caplog: pytest.LogCaptureFixture,
) -> None:  # fmt: skip
    schema = f"pilot_{uuid.uuid4().hex[:6]}"
    with engine.begin() as conn:
        conn.execute(text(f'CREATE SCHEMA "{schema}"'))
        conn.execute(text(f'CREATE TABLE "{schema}".customers (id int, email text)'))
        conn.execute(text(f'CREATE TABLE "{schema}"."visits_{MOBILE}" (id int)'))
        conn.execute(
            text(f'INSERT INTO "{schema}".customers VALUES (1, :e)'),  # noqa: S608
            {"e": PII_SENTINEL},
        )
        conn.execute(
            text(f'CREATE VIEW "{schema}".adults AS SELECT id FROM "{schema}".customers')  # noqa: S608
        )
    grant_read(engine, schema, source_db_url)
    try:
        items = pilot(
            run, factory, public, org, app, tmp_path, source_db_url, "postgresql", schema, caplog
        )
        assert len(items) == 3
        types = {i["path"]: i["asset_type"] for i in items}
        assert types[f"{schema}.adults"] == "view" and types[f"{schema}.customers"] == "table"
        check_pilot_items(items, schema)
    finally:
        with engine.begin() as conn:
            conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))


def test_pilot_flow_with_mysql(
    run: Run, factory: Factory, public: TestClient, org: Org, app: Any, tmp_path: Path,
    mysql_url: URL, source_mysql_url: URL, caplog: pytest.LogCaptureFixture,
) -> None:  # fmt: skip
    mysql = create_engine(mysql_url, connect_args={"connect_timeout": 3})
    tables = ("customers", f"visits_{MOBILE}")
    try:
        with mysql.begin() as conn:
            for table in tables:
                conn.execute(text(f"CREATE TABLE `{table}` (id int, email varchar(100))"))
            conn.execute(text("INSERT INTO customers VALUES (1, :e)"), {"e": PII_SENTINEL})
        schema = str(mysql_url.database)
        items = pilot(
            run, factory, public, org, app, tmp_path, source_mysql_url, "mysql", schema, caplog
        )
        check_pilot_items(items, schema)
    finally:
        with mysql.begin() as conn:
            for table in tables:
                conn.execute(text(f"DROP TABLE IF EXISTS `{table}`"))
        mysql.dispose()
