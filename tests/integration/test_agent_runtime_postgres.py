"""Day 15: the Scanner Agent runtime end to end against the real Core. SYNTHETIC data only.

The agent runtime (``agent.runtime``) drives the real FastAPI Core application through
an in-process transport that plays the TLS-terminating proxy: every request carries the
proxy's verified-client-certificate headers for an in-memory test certificate. Core
state lives in the throwaway PostgreSQL test database (see ``conftest.py``).

``discover_assets`` runs against a synthetic schema created in that same test database
(and, when ``TEST_MYSQL_URL`` is configured, a synthetic table in the test MySQL). The
source password reaches the agent only through a ``DPDPA_SRC_*`` variable in an
explicit environment mapping; the process environment is never modified.
"""

# ruff: noqa: F811 - pytest fixtures imported from the agent-channel tests

import json
import os
import threading
import time
import uuid
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, make_url, select, text, update
from sqlalchemy.engine import URL
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from agent.runtime import (
    AgentRuntime,
    CoreClient,
    DiscoverAssetsHandler,
    DiscoveryResult,
    LocalSourceMaterialProvider,
    RunResult,
    TaskHandlerRegistry,
)
from agent.runtime.handlers import TaskContext, TaskOutcome
from agent.runtime.transport import HttpResponse
from backend.agent_gateway import LeaseRecoveryService
from backend.store.models import AuditLog, DataSource, FailureCategory, ScanTask
from backend.store.models.enums import TaskStatus
from tests.agent_certs import TestCert
from tests.integration.conftest import grant_read
from tests.integration.test_agent_channel_postgres import (  # noqa: F401 - fixtures used by name
    PROXY,
    SENTINEL,
    Org,
    app,
    factory,
    mtls,
    org,
    task_row,
)

PII_SENTINEL = "zz-runtime-pii-sentinel@example.test"
PASSWORD_ENV = "DPDPA_SRC_RUNTIME_TEST"  # noqa: S105 - a variable name, not a secret
WAIT_SECONDS = 20.0


class InProcessTransport:
    """The agent's transport, delivered to the Core app as if through the mTLS proxy."""

    def __init__(self, client: TestClient, cert: TestCert) -> None:
        self._client = client
        self._headers = mtls(cert)
        self.lock = threading.Lock()  # TestClient is not shared across threads safely
        self.paths: list[str] = []

    def request(self, method: str, path: str, body: bytes | None) -> HttpResponse:
        headers = dict(self._headers)
        if body is not None:
            headers["Content-Type"] = "application/json"
        with self.lock:
            self.paths.append(path)
            response = self._client.request(method, path, content=body, headers=headers)
        return HttpResponse(response.status_code, response.content)


class Agent:
    """One runtime with its own identity (certificate) and connection to the Core."""

    def __init__(
        self,
        app: Any,
        cert: TestCert,
        handlers: TaskHandlerRegistry,
        **options: Any,
    ) -> None:
        self.http = TestClient(app, raise_server_exceptions=False, client=PROXY)
        self.transport = InProcessTransport(self.http, cert)
        options.setdefault("poll_seconds", 0.05)
        options.setdefault("report_retry_seconds", 0)
        self.runtime = AgentRuntime(CoreClient(self.transport), handlers, **options)


class BlockingHandler:
    """A ``discover_assets`` stand-in that runs until released or cancelled."""

    task_type = "discover_assets"

    def __init__(self) -> None:
        self.started = threading.Event()
        self.release = threading.Event()
        self.finished = threading.Event()
        self.runs = 0
        self.cancelled_with: str | None = None

    def validate(self, parameters: Mapping[str, Any]) -> Mapping[str, Any]:
        return dict(parameters)

    def run(self, context: TaskContext, parameters: Mapping[str, Any]) -> TaskOutcome:
        self.runs += 1
        self.started.set()
        try:
            while not self.release.wait(0.02):
                context.check()
        except BaseException:
            self.cancelled_with = context.cancel.reason
            raise
        finally:
            self.finished.set()
        return TaskOutcome(summary={"assets": 0})


def registry(*handlers: Any) -> TaskHandlerRegistry:
    reg = TaskHandlerRegistry()
    for handler in handlers:
        reg.register(handler)
    return reg


def task_actions(factory: sessionmaker[Session], task_id: uuid.UUID) -> list[str]:
    with factory() as s:
        return list(
            s.scalars(
                select(AuditLog.action)
                .where(AuditLog.resource_type == "scan_task", AuditLog.resource_id == str(task_id))
                .order_by(AuditLog.timestamp, AuditLog.id)
            )
        )


def audit_text(factory: sessionmaker[Session], tenant_id: uuid.UUID) -> str:
    with factory() as s:
        rows = s.scalars(select(AuditLog).where(AuditLog.tenant_id == tenant_id))
        return json.dumps([[r.action, r.event_metadata] for r in rows], default=str)


def scan_task_id(factory: sessionmaker[Session], scan_id: uuid.UUID) -> uuid.UUID:
    with factory() as s:
        ids = list(s.scalars(select(ScanTask.id).where(ScanTask.scan_id == scan_id)))
    assert len(ids) == 1  # the initial plan: one discover_assets task
    return ids[0]


def wait_for(condition: Any, what: str) -> None:
    deadline = time.monotonic() + WAIT_SECONDS
    while not condition():
        if time.monotonic() > deadline:
            pytest.fail(f"timed out waiting for {what}")
        time.sleep(0.02)


def in_thread(target: Any) -> tuple[threading.Thread, list[Any]]:
    out: list[Any] = []
    thread = threading.Thread(target=lambda: out.append(target()), daemon=True)
    thread.start()
    return thread, out


def write_sources(path: Path, sources: Mapping[uuid.UUID, Mapping[str, Any]]) -> Path:
    path.write_text(json.dumps({"sources": {str(k): v for k, v in sources.items()}}))
    return path


def database_source(url: URL, kind: str, schemas: list[str]) -> dict[str, Any]:
    return {
        "type": kind,
        "host": url.host,
        "port": url.port,
        "database": url.database,
        "username": url.username,
        "password_env": PASSWORD_ENV,
        "schemas": schemas,
        "max_queries_per_second": 100,
    }


# --------------------------------------------------------------------------- fixtures


@pytest.fixture
def synthetic_schema(engine: Engine) -> Iterator[str]:
    """A throwaway schema with two synthetic tables (one holds a PII-looking sentinel)."""
    schema = f"agent_rt_{uuid.uuid4().hex[:8]}"
    with engine.begin() as conn:
        conn.execute(text(f'CREATE SCHEMA "{schema}"'))
        conn.execute(text(f'CREATE TABLE "{schema}".customers (id int, email text)'))
        conn.execute(text(f'CREATE TABLE "{schema}".orders (id int, total numeric)'))
        conn.execute(
            text(f'INSERT INTO "{schema}".customers VALUES (1, :email)'),  # noqa: S608 - generated test identifier
            {"email": PII_SENTINEL},
        )
    yield schema
    with engine.begin() as conn:
        conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))


@pytest.fixture
def pg_materials(
    tmp_path: Path, engine: Engine, source_db_url: URL, org: Org, synthetic_schema: str
) -> LocalSourceMaterialProvider:
    grant_read(engine, synthetic_schema, source_db_url)
    sources = {org.source_id: database_source(source_db_url, "postgresql", [synthetic_schema])}
    return LocalSourceMaterialProvider(
        write_sources(tmp_path / "sources.json", sources),
        env={PASSWORD_ENV: source_db_url.password or ""},
    )


@pytest.fixture
def mysql_url() -> Iterator[URL]:
    raw = os.environ.get("TEST_MYSQL_URL")
    if not raw:
        pytest.skip("TEST_MYSQL_URL not configured: MySQL runtime test not run")
    url = make_url(raw)
    probe = create_engine(url, connect_args={"connect_timeout": 3})
    try:
        with probe.connect():
            pass
    except OperationalError as exc:
        pytest.skip(f"MySQL not reachable ({exc.orig.__class__.__name__}): not run")
    finally:
        probe.dispose()
    yield url


# --------------------------------------------------------------------------- lifecycle


def test_full_lifecycle_discovers_postgres_assets_and_reports_completion(
    app: Any, factory: sessionmaker[Session], org: Org, pg_materials: LocalSourceMaterialProvider,
    synthetic_schema: str,
) -> None:  # fmt: skip
    agent_id, cert = org.agent()
    scan_id = org.scan()
    task_id = scan_task_id(factory, scan_id)
    agent = Agent(app, cert, registry(DiscoverAssetsHandler(pg_materials)))

    assert agent.runtime.run_forever(max_tasks=1) is RunResult.COMPLETED

    row = task_row(factory, task_id)
    assert row.status is TaskStatus.COMPLETED
    assert row.assigned_agent_id == str(agent_id)
    assert row.failure_category is None
    actions = task_actions(factory, task_id)
    assert actions[:3] == ["task.created", "task.claimed", "task.started"]
    assert "task.lease_extended" in actions  # the lease was confirmed before execution
    assert actions[-1] == "task.completed"
    paths = agent.transport.paths
    assert paths[0] == "/api/v1/agent/check-in"
    assert paths.index(f"/api/v1/agent/tasks/{task_id}/start") < paths.index(
        f"/api/v1/agent/tasks/{task_id}/lease"
    )

    outcome = agent.runtime.last_outcome
    assert outcome is not None and isinstance(outcome.result, DiscoveryResult)
    assert outcome.summary == {"assets": 2, "truncated": 0}
    assert sorted(a.asset_id for a in outcome.result.assets) == [
        f"{synthetic_schema}.customers",
        f"{synthetic_schema}.orders",
    ]
    # Metadata only: no row content anywhere, and no asset names in the audit log.
    assert PII_SENTINEL not in repr(outcome.result)
    stored = audit_text(factory, org.tenant_id)
    assert PII_SENTINEL not in stored
    assert synthetic_schema not in stored


def test_missing_source_material_is_reported_as_a_sanitized_failure(
    app: Any, factory: sessionmaker[Session], org: Org, tmp_path: Path, test_db_url: URL
) -> None:
    _, cert = org.agent()
    task_id = scan_task_id(factory, org.scan())
    other_source = uuid.uuid4()  # the file knows a different source only
    materials = LocalSourceMaterialProvider(
        write_sources(
            tmp_path / "sources.json",
            {other_source: database_source(test_db_url, "postgresql", ["public"])},
        ),
        env={PASSWORD_ENV: f"pw-{SENTINEL}"},
    )
    agent = Agent(app, cert, registry(DiscoverAssetsHandler(materials)))

    assert agent.runtime.run_forever(max_tasks=1) is RunResult.FAILED

    row = task_row(factory, task_id)
    assert row.status in (TaskStatus.FAILED, TaskStatus.PENDING)  # pending if retried
    actions = task_actions(factory, task_id)
    assert "task.failed" in actions
    stored = audit_text(factory, org.tenant_id)
    assert "credentials_unknown_source" in stored
    assert "configuration" in stored
    assert f"pw-{SENTINEL}" not in stored


def test_wrong_source_password_fails_closed_without_leaking_it(
    app: Any, factory: sessionmaker[Session], org: Org, tmp_path: Path, test_db_url: URL,
    synthetic_schema: str,
) -> None:  # fmt: skip
    _, cert = org.agent()
    task_id = scan_task_id(factory, org.scan())
    wrong = f"wrong-{SENTINEL}"
    materials = LocalSourceMaterialProvider(
        write_sources(
            tmp_path / "sources.json",
            {org.source_id: database_source(test_db_url, "postgresql", [synthetic_schema])},
        ),
        env={PASSWORD_ENV: wrong},
    )
    agent = Agent(app, cert, registry(DiscoverAssetsHandler(materials)))

    assert agent.runtime.run_forever(max_tasks=1) is RunResult.FAILED
    assert "task.failed" in task_actions(factory, task_id)
    stored = audit_text(factory, org.tenant_id)
    assert wrong not in stored
    assert "authentication" in stored or "connection" in stored


def test_account_with_write_access_is_refused(
    app: Any, factory: sessionmaker[Session], org: Org, tmp_path: Path, test_db_url: URL,
    synthetic_schema: str,
) -> None:  # fmt: skip
    """The owner of the source's tables could change them, so nothing is discovered."""
    _, cert = org.agent()
    task_id = scan_task_id(factory, org.scan())
    materials = LocalSourceMaterialProvider(
        write_sources(
            tmp_path / "sources.json",
            {org.source_id: database_source(test_db_url, "postgresql", [synthetic_schema])},
        ),
        env={PASSWORD_ENV: test_db_url.password or ""},
    )
    agent = Agent(app, cert, registry(DiscoverAssetsHandler(materials)))

    assert agent.runtime.run_forever(max_tasks=1) is RunResult.FAILED
    row = task_row(factory, task_id)
    assert row.status is TaskStatus.FAILED  # not retried: only an administrator can fix it
    assert row.failure_category is FailureCategory.AUTHORIZATION
    assert "write_access" in audit_text(factory, org.tenant_id)


def test_mysql_discovery_through_the_runtime(
    app: Any, factory: sessionmaker[Session], org: Org, tmp_path: Path, mysql_url: URL,
    source_mysql_url: URL,
) -> None:  # fmt: skip
    table = f"agent_rt_{uuid.uuid4().hex[:8]}"
    mysql = create_engine(mysql_url, connect_args={"connect_timeout": 3})
    with mysql.begin() as conn:
        conn.execute(text(f"CREATE TABLE `{table}` (id int, email varchar(100))"))
        conn.execute(text(f"INSERT INTO `{table}` VALUES (1, :email)"), {"email": PII_SENTINEL})  # noqa: S608
    try:
        with factory.begin() as s:
            source = DataSource(
                id=uuid.uuid4(),
                tenant_id=org.tenant_id,
                name=f"mysql-{uuid.uuid4().hex[:8]}",
                type="mysql",
                vault_ref=f"vault://secret/dpdpa/{SENTINEL}",
            )
            s.add(source)
        scan = org.coord.create_scan(tenant_id=org.tenant_id, source_id=source.id, actor="user:ops")
        org.coord.start_scan(scan.scan.scan_id, tenant_id=org.tenant_id, actor="user:ops")
        task_id = scan_task_id(factory, scan.scan.scan_id)
        materials = LocalSourceMaterialProvider(
            write_sources(
                tmp_path / "sources.json",
                {source.id: database_source(source_mysql_url, "mysql", [str(mysql_url.database)])},
            ),
            env={PASSWORD_ENV: source_mysql_url.password or ""},
        )
        _, cert = org.agent()
        agent = Agent(app, cert, registry(DiscoverAssetsHandler(materials)))

        assert agent.runtime.run_forever(max_tasks=1) is RunResult.COMPLETED

        assert task_row(factory, task_id).status is TaskStatus.COMPLETED
        outcome = agent.runtime.last_outcome
        assert outcome is not None and isinstance(outcome.result, DiscoveryResult)
        assert f"{mysql_url.database}.{table}" in {a.asset_id for a in outcome.result.assets}
        assert PII_SENTINEL not in repr(outcome.result)
        assert PII_SENTINEL not in audit_text(factory, org.tenant_id)
    finally:
        with mysql.begin() as conn:
            conn.execute(text(f"DROP TABLE IF EXISTS `{table}`"))
        mysql.dispose()


# --------------------------------------------------------------------------- safety


def test_two_runtimes_never_execute_the_same_task(
    app: Any, factory: sessionmaker[Session], org: Org
) -> None:
    task_id = scan_task_id(factory, org.scan())
    handler = BlockingHandler()
    handler.release.set()  # finish immediately
    agents = [Agent(app, org.agent()[1], registry(handler)) for _ in range(2)]
    barrier = threading.Barrier(2)

    def go(agent: Agent) -> RunResult:
        barrier.wait()
        return agent.runtime.run_once()

    threads = [in_thread(lambda a=a: go(a)) for a in agents]
    for thread, _ in threads:
        thread.join(WAIT_SECONDS)
    results = sorted(out[0].value for _, out in threads)
    assert results == ["completed", "idle"]
    assert handler.runs == 1
    assert task_row(factory, task_id).status is TaskStatus.COMPLETED
    assert task_actions(factory, task_id).count("task.claimed") == 1


def test_revoked_agent_executes_nothing(app: Any, factory: sessionmaker[Session], org: Org) -> None:
    agent_id, cert = org.agent()
    task_id = scan_task_id(factory, org.scan())
    org.registry.revoke_agent(
        agent_id, tenant_id=org.tenant_id, actor="user:ap", reason="key_compromise"
    )
    handler = BlockingHandler()
    agent = Agent(app, cert, registry(handler))

    assert agent.runtime.run_forever(max_tasks=1) is RunResult.UNAUTHORIZED
    assert agent.runtime.run_once() is RunResult.STOPPED
    assert handler.runs == 0
    assert task_row(factory, task_id).status is TaskStatus.PENDING
    assert agent.transport.paths == ["/api/v1/agent/check-in"]


def test_revocation_during_execution_stops_the_agent_without_reporting(
    app: Any, factory: sessionmaker[Session], org: Org
) -> None:
    agent_id, cert = org.agent()
    task_id = scan_task_id(factory, org.scan())
    handler = BlockingHandler()
    agent = Agent(app, cert, registry(handler), lease_renew_seconds=0.1)
    thread, out = in_thread(agent.runtime.run_once)
    assert handler.started.wait(WAIT_SECONDS)

    org.registry.revoke_agent(
        agent_id, tenant_id=org.tenant_id, actor="user:ap", reason="key_compromise"
    )
    thread.join(WAIT_SECONDS)

    assert out == [RunResult.UNAUTHORIZED]
    assert handler.finished.wait(WAIT_SECONDS)
    assert handler.cancelled_with == "lease_lost"
    assert agent.runtime.stopping
    actions = task_actions(factory, task_id)
    assert "task.completed" not in actions and "task.failed" not in actions
    # Recovery takes the task back from the revoked agent immediately.
    LeaseRecoveryService(factory).recover(tenant_id=org.tenant_id)
    assert task_row(factory, task_id).status is not TaskStatus.RUNNING


def test_scan_cancellation_during_execution_abandons_the_task(
    app: Any, factory: sessionmaker[Session], org: Org
) -> None:
    _, cert = org.agent()
    scan_id = org.scan()
    task_id = scan_task_id(factory, scan_id)
    handler = BlockingHandler()
    agent = Agent(app, cert, registry(handler), lease_renew_seconds=0.1)
    thread, out = in_thread(agent.runtime.run_once)
    assert handler.started.wait(WAIT_SECONDS)

    org.coord.cancel_scan(scan_id, tenant_id=org.tenant_id, actor="user:ops")
    thread.join(WAIT_SECONDS)

    assert out == [RunResult.ABANDONED]
    assert handler.finished.wait(WAIT_SECONDS)
    assert handler.cancelled_with == "lease_lost"
    assert task_row(factory, task_id).status is TaskStatus.CANCELLED
    actions = task_actions(factory, task_id)
    assert "task.completed" not in actions and "task.failed" not in actions
    assert not agent.runtime.stopping  # the agent itself is still allowed to work


def test_finished_work_is_not_reported_after_the_lease_expired(
    app: Any, factory: sessionmaker[Session], org: Org
) -> None:
    _, cert = org.agent()
    task_id = scan_task_id(factory, org.scan())
    handler = BlockingHandler()
    agent = Agent(app, cert, registry(handler), lease_renew_seconds=0.1)
    thread, out = in_thread(agent.runtime.run_once)
    assert handler.started.wait(WAIT_SECONDS)

    with factory.begin() as s:  # the lease ran out (e.g. a long outage)
        s.execute(
            update(ScanTask)
            .where(ScanTask.id == task_id)
            .values(lease_expires_at=ScanTask.claimed_at + text("interval '1 microsecond'"))
        )
    thread.join(WAIT_SECONDS)

    assert out == [RunResult.ABANDONED]
    assert handler.finished.wait(WAIT_SECONDS)
    assert handler.cancelled_with == "lease_lost"
    actions = task_actions(factory, task_id)
    assert "task.completed" not in actions and "task.failed" not in actions
    assert task_row(factory, task_id).status is TaskStatus.RUNNING  # until recovery


def test_task_recovered_after_expiry_is_finished_by_another_agent(
    app: Any, factory: sessionmaker[Session], org: Org
) -> None:
    first_id, first_cert = org.agent()
    second_id, second_cert = org.agent()
    task_id = scan_task_id(factory, org.scan())
    stuck = BlockingHandler()
    first = Agent(app, first_cert, registry(stuck), lease_renew_seconds=0.1)
    thread, out = in_thread(first.runtime.run_once)
    assert stuck.started.wait(WAIT_SECONDS)

    with factory.begin() as s:
        s.execute(
            update(ScanTask)
            .where(ScanTask.id == task_id)
            .values(lease_expires_at=ScanTask.claimed_at + text("interval '1 microsecond'"))
        )
    thread.join(WAIT_SECONDS)
    assert out == [RunResult.ABANDONED]
    assert stuck.finished.wait(WAIT_SECONDS)

    LeaseRecoveryService(factory).recover(tenant_id=org.tenant_id)
    row = task_row(factory, task_id)
    assert row.status is TaskStatus.PENDING and row.attempt_count == 1
    if row.next_retry_at is not None:  # skip the retry back-off for the test
        with factory.begin() as s:
            s.execute(update(ScanTask).where(ScanTask.id == task_id).values(next_retry_at=None))

    done = BlockingHandler()
    done.release.set()
    second = Agent(app, second_cert, registry(done))
    assert second.runtime.run_once() is RunResult.COMPLETED
    row = task_row(factory, task_id)
    assert row.status is TaskStatus.COMPLETED
    assert row.assigned_agent_id == str(second_id) != str(first_id)
    assert stuck.runs == 1 and done.runs == 1


def test_shutdown_past_the_grace_period_abandons_without_reporting(
    app: Any, factory: sessionmaker[Session], org: Org
) -> None:
    _, cert = org.agent()
    task_id = scan_task_id(factory, org.scan())
    handler = BlockingHandler()
    agent = Agent(app, cert, registry(handler), shutdown_grace_seconds=0)
    thread, out = in_thread(agent.runtime.run_once)
    assert handler.started.wait(WAIT_SECONDS)
    agent.runtime.request_stop()  # grace 0: abandon immediately
    thread.join(WAIT_SECONDS)

    assert out == [RunResult.ABANDONED]
    assert handler.finished.wait(WAIT_SECONDS)
    assert handler.cancelled_with == "shutdown"
    actions = task_actions(factory, task_id)
    assert "task.completed" not in actions and "task.failed" not in actions
