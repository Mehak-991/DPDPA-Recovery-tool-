"""Scanner Agent communication API against live PostgreSQL. SYNTHETIC data only.

Agents call through the trusted-proxy boundary with certificates generated in memory
for this test run; the test client's peer address plays the TLS-terminating proxy.
Operators use real JWTs verified by the production ``TokenVerifier``.
"""

import ipaddress
import threading
import time
import urllib.parse
import uuid
from collections import Counter
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, text, update
from sqlalchemy.orm import Session, sessionmaker

from backend.agent_gateway import AgentGatewayService
from backend.agent_registry import (
    AgentAuthenticationError,
    AgentAuthenticator,
    AgentAuthFailure,
    AgentRegistryService,
)
from backend.api.agent_auth import AgentMtlsConfig, get_agent_mtls_config
from backend.api.auth import TokenVerifier, get_session_factory_provider, get_token_verifier
from backend.api.main import create_app
from backend.common.config import Settings
from backend.orchestrator import ScanTaskCoordinator
from backend.orchestrator.coordinator import CoordinatedScanView
from backend.orchestrator.errors import (
    SourceBusyError,
    TaskNotFoundError,
    TaskRetryLimitReachedError,
)
from backend.orchestrator.task_service import ScanTaskService
from backend.store.database import get_session_factory
from backend.store.models import Agent, AuditLog, DataSource, ScanTask, Tenant
from tests.agent_certs import TestCert, make_cert

ISSUER = "https://idp.example.test/realms/dpdpa"
AUDIENCE = "dpdpa-core"
OPS_SCOPES = "scans:read scans:write tasks:read tasks:write"
PROXY = ("10.9.0.7", 443)
PUBLIC = ("203.0.113.9", 5555)
MTLS = AgentMtlsConfig((ipaddress.ip_network("10.9.0.0/24"),), "X-Client-Cert", "X-Client-Verify")
SENTINEL = "zz-agent-sentinel-5550001234"
VAULT_REF = f"vault://secret/dpdpa/{SENTINEL}"

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_PUBLIC_PEM = (
    _KEY.public_key()
    .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    .decode()
)


def bearer(tenant_id: uuid.UUID, scope: str = OPS_SCOPES) -> dict[str, str]:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "ops-admin",
        "iat": now,
        "exp": now + 300,
        "tenant_id": str(tenant_id),
        "scope": scope,
    }
    return {"Authorization": f"Bearer {jwt.encode(claims, _KEY, algorithm='RS256')}"}


def mtls(cert: TestCert) -> dict[str, str]:
    """Headers the trusted proxy sets after verifying the client certificate."""
    return {"X-Client-Verify": "SUCCESS", "X-Client-Cert": urllib.parse.quote(cert.pem)}


@pytest.fixture(scope="module")
def factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


@pytest.fixture
def app(factory: sessionmaker[Session]) -> Iterator[FastAPI]:
    verifier = TokenVerifier(
        Settings(
            _env_file=None, auth_issuer=ISSUER, auth_audience=AUDIENCE, auth_public_key=_PUBLIC_PEM
        )
    )
    application = create_app()
    application.dependency_overrides[get_token_verifier] = lambda: verifier
    application.dependency_overrides[get_session_factory_provider] = lambda: lambda: factory
    application.dependency_overrides[get_session_factory] = lambda: factory
    application.dependency_overrides[get_agent_mtls_config] = lambda: MTLS
    yield application
    application.dependency_overrides.clear()


@pytest.fixture
def proxy(app: FastAPI) -> TestClient:
    """Requests arriving through the TLS-terminating proxy (a trusted peer)."""
    return TestClient(app, raise_server_exceptions=False, client=PROXY)


@pytest.fixture
def public(app: FastAPI) -> TestClient:
    return TestClient(app, raise_server_exceptions=False, client=PUBLIC)


class Org:
    def __init__(self, factory: sessionmaker[Session]) -> None:
        suffix = uuid.uuid4().hex[:8]
        with factory.begin() as s:
            tenant = Tenant(id=uuid.uuid4(), name=f"Example Org {suffix}")
            source = DataSource(
                id=uuid.uuid4(),
                tenant=tenant,
                name=f"crm-{SENTINEL}-{suffix}",
                type="postgresql",
                vault_ref=VAULT_REF,
            )
            s.add_all([tenant, source])
        self.tenant_id = tenant.id
        self.source_id = source.id
        self.factory = factory
        self.registry = AgentRegistryService(factory)
        self.coord = ScanTaskCoordinator(factory)

    def agent(self, *, activate: bool = True, approve: bool = True) -> tuple[uuid.UUID, TestCert]:
        cert = make_cert()
        view = self.registry.register_agent(
            tenant_id=self.tenant_id,
            name=f"agent-{uuid.uuid4().hex[:8]}",
            certificate_pem=cert.pem,
            actor="user:registrar",
        )
        if approve:
            self.registry.approve_agent(view.agent_id, tenant_id=self.tenant_id, actor="user:ap")
            if activate:
                self.registry.activate_agent(
                    view.agent_id, tenant_id=self.tenant_id, actor="user:ap"
                )
        return view.agent_id, cert

    def extra_source(self) -> uuid.UUID:
        with self.factory.begin() as s:
            source = DataSource(
                id=uuid.uuid4(),
                tenant_id=self.tenant_id,
                name=f"extra-{uuid.uuid4().hex[:8]}",
                type="postgresql",
            )
            s.add(source)
        return source.id

    def scan(self, *, start: bool = True) -> uuid.UUID:
        """A scan of ``source_id``, or of a new source while that one has an open scan."""

        def create(source_id: uuid.UUID) -> CoordinatedScanView:
            return self.coord.create_scan(
                tenant_id=self.tenant_id, source_id=source_id, actor="user:ops"
            )

        try:
            result = create(self.source_id)
        except SourceBusyError:
            result = create(self.extra_source())
        scan_id = result.scan.scan_id
        if start:
            self.coord.start_scan(scan_id, tenant_id=self.tenant_id, actor="user:ops")
        return scan_id

    def task(self, scan_id: uuid.UUID, **kwargs: Any) -> uuid.UUID:
        kwargs.setdefault("task_type", "sample_data")
        view = self.coord.tasks.create_task(
            tenant_id=self.tenant_id, scan_id=scan_id, actor="user:ops", **kwargs
        )
        return view.task_id

    def reserve(self, task_id: uuid.UUID, agent_id: uuid.UUID) -> None:
        self.coord.tasks.assign_task(
            task_id, tenant_id=self.tenant_id, agent_id=str(agent_id), actor="user:ops"
        )


@pytest.fixture
def org(factory: sessionmaker[Session]) -> Org:
    return Org(factory)


@pytest.fixture
def other(factory: sessionmaker[Session]) -> Org:
    return Org(factory)


def audit(factory: sessionmaker[Session], tenant_id: uuid.UUID) -> list[AuditLog]:
    with factory() as s:
        return list(
            s.scalars(
                select(AuditLog)
                .where(AuditLog.tenant_id == tenant_id)
                .order_by(AuditLog.timestamp, AuditLog.id)
            )
        )


def last_seen(factory: sessionmaker[Session], agent_id: uuid.UUID) -> datetime | None:
    with factory() as s:
        agent = s.get(Agent, agent_id)
        assert agent is not None
        return agent.last_seen_at


def task_row(factory: sessionmaker[Session], task_id: uuid.UUID) -> ScanTask:
    with factory() as s:
        task = s.get(ScanTask, task_id)
        assert task is not None
        return task


def run_concurrently(*calls: Callable[[], Any]) -> list[Any]:
    barrier = threading.Barrier(len(calls))
    results: list[Any] = [None] * len(calls)

    def worker(i: int, call: Callable[[], Any]) -> None:
        barrier.wait()
        try:
            results[i] = call()
        except Exception as exc:
            results[i] = exc

    threads = [threading.Thread(target=worker, args=(i, c)) for i, c in enumerate(calls)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=30)
    return results


def post(client: TestClient, cert: TestCert, path: str, body: Any = None) -> Any:
    return client.post(f"/api/v1/agent{path}", json=body, headers=mtls(cert))


def get(client: TestClient, cert: TestCert, path: str) -> Any:
    return client.get(f"/api/v1/agent{path}", headers=mtls(cert))


# --------------------------------------------------------------------------- authentication


def test_check_in_authenticates_and_audits(
    proxy: TestClient, org: Org, factory: sessionmaker[Session]
) -> None:
    agent_id, cert = org.agent()
    before = datetime.now(UTC)
    resp = post(proxy, cert, "/check-in", {"last_seen_at": "2000-01-01T00:00:00Z"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["agent_id"] == str(agent_id)
    assert (body["registration_status"], body["operational_status"]) == ("approved", "active")
    assert body["heartbeat_interval_seconds"] == 30
    seen = last_seen(factory, agent_id)
    assert seen is not None and seen >= before  # server time, the body was ignored
    events = [e for e in audit(factory, org.tenant_id) if e.action == "agent.checked_in"]
    assert len(events) == 1
    assert events[0].actor == f"agent:{agent_id}" and events[0].resource_id == str(agent_id)
    assert events[0].event_metadata == {
        "registration_status": "approved",
        "operational_status": "active",
    }
    assert post(proxy, cert, "/check-in").status_code == 200
    assert sum(e.action == "agent.checked_in" for e in audit(factory, org.tenant_id)) == 2


def test_unknown_inactive_pending_and_revoked_agents_get_one_answer(
    proxy: TestClient, org: Org, factory: sessionmaker[Session]
) -> None:
    unknown = make_cert()
    _, pending = org.agent(approve=False)
    inactive_id, inactive = org.agent(activate=False)
    revoked_id, revoked = org.agent()
    org.registry.revoke_agent(
        revoked_id, tenant_id=org.tenant_id, actor="user:ap", reason="key_compromise"
    )
    expired = make_cert(
        not_before=datetime.now(UTC) - timedelta(days=9),
        not_after=datetime.now(UTC) - timedelta(days=1),
    )
    for cert in (unknown, pending, inactive, revoked, expired):
        for path in ("/check-in", "/heartbeat"):
            resp = post(proxy, cert, path)
            assert resp.status_code == 401, resp.text
            error = resp.json()["error"]
            assert (error["code"], error["message"]) == (
                "agent_unauthenticated",
                "Agent authentication failed",
            )
        assert get(proxy, cert, "/tasks").status_code == 401
    assert last_seen(factory, inactive_id) is None
    assert last_seen(factory, revoked_id) is None
    assert not [e for e in audit(factory, org.tenant_id) if e.action.startswith("agent.check")]


def test_forged_headers_from_an_untrusted_peer_are_ignored(
    public: TestClient, org: Org, factory: sessionmaker[Session]
) -> None:
    agent_id, cert = org.agent()
    for path in ("/check-in", "/heartbeat"):
        assert post(public, cert, path).status_code == 401
    assert get(public, cert, "/tasks").status_code == 401
    assert last_seen(factory, agent_id) is None


def test_agent_and_human_credentials_do_not_mix(
    proxy: TestClient, org: Org, factory: sessionmaker[Session]
) -> None:
    _, cert = org.agent()
    human = proxy.post("/api/v1/agent/check-in", headers=bearer(org.tenant_id))
    assert human.status_code == 401 and human.json()["error"]["code"] == "agent_unauthenticated"
    as_agent = proxy.get("/api/v1/scans", headers=mtls(cert))
    assert as_agent.status_code == 401 and as_agent.json()["error"]["code"] == "unauthenticated"


def test_revocation_takes_effect_for_an_already_authenticated_agent(
    org: Org, factory: sessionmaker[Session]
) -> None:
    agent_id, cert = org.agent()
    scan_id = org.scan()
    task_id = org.task(scan_id)
    principal = AgentAuthenticator(factory).authenticate(cert.der)
    gateway = AgentGatewayService(factory)
    org.registry.revoke_agent(
        agent_id, tenant_id=org.tenant_id, actor="user:ap", reason="key_compromise"
    )
    for call in (
        lambda: gateway.heartbeat(principal),
        lambda: gateway.claim(principal, task_id),
        lambda: gateway.list_tasks(principal),
    ):
        with pytest.raises(AgentAuthenticationError) as info:
            call()
        assert info.value.reason is AgentAuthFailure.REVOKED
    assert task_row(factory, task_id).status.value == "pending"


# --------------------------------------------------------------------------- heartbeat


def test_heartbeat_updates_last_seen_and_audits_throttled(
    proxy: TestClient, org: Org, factory: sessionmaker[Session]
) -> None:
    agent_id, cert = org.agent()
    times = []
    for _ in range(3):
        resp = post(proxy, cert, "/heartbeat", {"status": "revoked", "last_seen_at": "2099-01-01"})
        assert resp.status_code == 200
        assert resp.json()["ack"] is True and set(resp.json()) == {"ack", "server_time"}
        seen = last_seen(factory, agent_id)
        assert seen is not None
        times.append(seen)
    assert times == sorted(times) and times[-1] <= datetime.now(UTC)
    beats = [e for e in audit(factory, org.tenant_id) if e.action == "agent.heartbeat"]
    assert len(beats) == 1  # throttled to one per 15 minutes
    view = org.registry.get_agent(agent_id, tenant_id=org.tenant_id)
    assert view.operational_status.value == "active"  # the body changed nothing


def test_heartbeat_audit_after_the_interval(org: Org, factory: sessionmaker[Session]) -> None:
    _, cert = org.agent()
    principal = AgentAuthenticator(factory).authenticate(cert.der)
    eager = AgentGatewayService(factory, heartbeat_audit_interval=timedelta(0))
    for _ in range(3):
        eager.heartbeat(principal)
    assert sum(e.action == "agent.heartbeat" for e in audit(factory, org.tenant_id)) == 3


def test_concurrent_heartbeats_are_consistent(org: Org, factory: sessionmaker[Session]) -> None:
    agent_id, cert = org.agent()
    principal = AgentAuthenticator(factory).authenticate(cert.der)
    gateway = AgentGatewayService(factory)
    results = run_concurrently(*[lambda: gateway.heartbeat(principal) for _ in range(8)])
    assert not [r for r in results if isinstance(r, Exception)], results
    assert last_seen(factory, agent_id) == max(r.server_time for r in results)
    assert sum(e.action == "agent.heartbeat" for e in audit(factory, org.tenant_id)) == 1


# --------------------------------------------------------------------------- task retrieval


def test_task_listing_shows_only_this_agents_tasks(
    proxy: TestClient, org: Org, factory: sessionmaker[Session]
) -> None:
    a_id, a = org.agent()
    b_id, b = org.agent()
    scan_id = org.scan()
    mine = org.task(scan_id, priority=90, parameters={"asset_refs": ["public.t1"], "max_rows": 10})
    theirs = org.task(scan_id, priority=80)
    org.reserve(mine, a_id)
    org.reserve(theirs, b_id)

    listing = get(proxy, a, "/tasks").json()
    assert [t["id"] for t in listing["items"]] == [str(mine)]
    item = listing["items"][0]
    assert item["reserved"] is True and item["held"] is False
    assert item["parameters"] is None and item["parameter_keys"] == ["asset_refs", "max_rows"]
    assert item["source_id"] == str(org.source_id) and item["source_type"] == "postgresql"

    pool = get(proxy, a, "/tasks?include_available=true").json()
    ids = {t["id"] for t in pool["items"]}
    assert str(mine) in ids and str(theirs) not in ids
    discover = next(t for t in pool["items"] if t["task_type"] == "discover_assets")
    assert discover["reserved"] is False and discover["held"] is False

    assert get(proxy, a, f"/tasks/{theirs}").status_code == 404
    assert get(proxy, b, f"/tasks/{mine}").status_code == 404
    page = get(proxy, a, "/tasks?include_available=true&limit=1&offset=1").json()
    assert page["total"] == pool["total"] and len(page["items"]) == 1
    assert get(proxy, a, "/tasks?limit=0").status_code == 422
    assert not [e for e in audit(factory, org.tenant_id) if e.action.startswith("task.claim")]


def test_parameters_are_revealed_only_to_the_holder(proxy: TestClient, org: Org) -> None:
    a_id, a = org.agent()
    scan_id = org.scan()
    task_id = org.task(scan_id, parameters={"asset_refs": ["public.orders"], "max_rows": 250})
    org.reserve(task_id, a_id)
    assert get(proxy, a, f"/tasks/{task_id}").json()["parameters"] is None
    claimed = post(proxy, a, f"/tasks/{task_id}/claim").json()
    assert claimed["changed"] is True and claimed["task"]["held"] is True
    assert claimed["task"]["parameters"] == {"asset_refs": ["public.orders"], "max_rows": 250}


def test_tenant_isolation(proxy: TestClient, org: Org, other: Org) -> None:
    _, a = org.agent()
    other_agent_id, foreign = other.agent()
    other_scan = other.scan()
    other_task = other.task(other_scan)
    other.reserve(other_task, other_agent_id)
    listing = get(proxy, a, "/tasks?include_available=true").json()
    assert all(t["source_id"] == str(org.source_id) for t in listing["items"])
    for path in (f"/tasks/{other_task}", f"/tasks/{other_task}"):
        assert get(proxy, a, path).status_code == 404
    for action in ("claim", "start", "release"):
        assert post(proxy, a, f"/tasks/{other_task}/{action}").status_code == 404
    resp = post(proxy, a, f"/tasks/{other_task}/status", {"status": "completed"})
    assert resp.status_code == 404
    assert post(proxy, a, "/tasks/claim-next", {"scan_id": str(other_scan)}).json() == {
        "task": None
    }
    assert get(proxy, foreign, f"/tasks/{other_task}").status_code == 200


# --------------------------------------------------------------------------- claiming


def test_full_task_workflow(proxy: TestClient, org: Org, factory: sessionmaker[Session]) -> None:
    a_id, a = org.agent()
    scan_id = org.scan()
    task_id = org.task(scan_id, priority=99)
    claimed = post(proxy, a, "/tasks/claim-next", {"task_types": ["sample_data"]}).json()
    assert claimed["task"]["id"] == str(task_id) and claimed["task"]["status"] == "claimed"
    again = post(proxy, a, f"/tasks/{task_id}/claim").json()
    assert again["changed"] is False  # acknowledgement is idempotent

    started = post(proxy, a, f"/tasks/{task_id}/start").json()
    assert started["task"]["status"] == "running" and started["task"]["attempt_count"] == 1
    done = post(proxy, a, f"/tasks/{task_id}/status", {"status": "completed"}).json()
    assert done["changed"] is True and done["task"]["status"] == "completed"
    repeat = post(proxy, a, f"/tasks/{task_id}/status", {"status": "completed"}).json()
    assert repeat["changed"] is False

    events = [e for e in audit(factory, org.tenant_id) if e.resource_id == str(task_id)]
    assert Counter(e.action for e in events) == Counter(
        {"task.created": 1, "task.claimed": 1, "task.started": 1, "task.completed": 1}
    )
    for event in events[1:]:
        assert event.actor == f"agent:{a_id}"
        assert event.event_metadata["agent_id"] == str(a_id)


def test_failure_reports_are_safe_and_retry_limited(
    proxy: TestClient, org: Org, factory: sessionmaker[Session]
) -> None:
    a_id, a = org.agent()
    scan_id = org.scan()
    task_id = org.task(scan_id, max_attempts=2)
    org.reserve(task_id, a_id)
    tasks = ScanTaskService(factory)
    for attempt in (1, 2):
        assert post(proxy, a, f"/tasks/{task_id}/claim").status_code == 200
        started = post(proxy, a, f"/tasks/{task_id}/start").json()
        assert started["task"]["attempt_count"] == attempt
        failed = post(
            proxy,
            a,
            f"/tasks/{task_id}/status",
            {"status": "failed", "failure_category": "timeout", "failure_code": "57014"},
        ).json()
        assert failed["task"]["status"] == "failed"
        assert failed["task"]["retry_eligible"] is (attempt < 2)
        if attempt == 1:
            tasks.retry_task(task_id, tenant_id=org.tenant_id, actor="user:ops")
            org.reserve(task_id, a_id)
    with pytest.raises(TaskRetryLimitReachedError):
        tasks.retry_task(task_id, tenant_id=org.tenant_id, actor="user:ops")
    row = task_row(factory, task_id)
    assert row.attempt_count == 2 and row.failure_code == "57014"
    for bad in (
        {"status": "failed", "failure_category": f"oops {SENTINEL}"},
        {"status": "failed", "failure_category": "timeout", "failure_code": f"{SENTINEL} 9"},
        {"status": "failed", "failure_category": "timeout", "message": SENTINEL},
    ):
        resp = post(proxy, a, f"/tasks/{task_id}/status", bad)
        assert resp.status_code == 422 and SENTINEL not in resp.text


def test_start_refuses_when_no_attempts_are_left(
    proxy: TestClient, org: Org, factory: sessionmaker[Session]
) -> None:
    a_id, a = org.agent()
    task_id = org.task(org.scan(), max_attempts=1)
    org.reserve(task_id, a_id)
    post(proxy, a, f"/tasks/{task_id}/claim")
    with factory.begin() as s:  # simulate an attempt already used (e.g. a lost agent)
        s.execute(update(ScanTask).where(ScanTask.id == task_id).values(attempt_count=1))
    resp = post(proxy, a, f"/tasks/{task_id}/start")
    assert resp.status_code == 409 and resp.json()["error"]["code"] == "task_retry_limit_reached"


def test_cross_agent_operations_are_rejected(proxy: TestClient, org: Org) -> None:
    a_id, a = org.agent()
    _, b = org.agent()
    task_id = org.task(org.scan())
    org.reserve(task_id, a_id)
    assert post(proxy, b, f"/tasks/{task_id}/claim").status_code == 404  # reserved for A
    post(proxy, a, f"/tasks/{task_id}/claim")
    for action in ("claim", "start", "release"):
        assert post(proxy, b, f"/tasks/{task_id}/{action}").status_code == 404
    assert post(proxy, b, f"/tasks/{task_id}/status", {"status": "completed"}).status_code == 404
    assert post(proxy, a, f"/tasks/{task_id}/start").status_code == 200


def test_invalid_transitions_are_409(proxy: TestClient, org: Org) -> None:
    a_id, a = org.agent()
    task_id = org.task(org.scan())
    org.reserve(task_id, a_id)
    assert post(proxy, a, f"/tasks/{task_id}/start").status_code == 409  # not claimed yet
    post(proxy, a, f"/tasks/{task_id}/claim")
    early = post(proxy, a, f"/tasks/{task_id}/status", {"status": "completed"})
    assert early.status_code == 409 and early.json()["error"]["code"] == "invalid_task_transition"
    post(proxy, a, f"/tasks/{task_id}/start")
    assert post(proxy, a, f"/tasks/{task_id}/start").status_code == 409
    assert post(proxy, a, f"/tasks/{task_id}/release").status_code == 409
    post(proxy, a, f"/tasks/{task_id}/status", {"status": "completed"})
    late = post(
        proxy, a, f"/tasks/{task_id}/status", {"status": "failed", "failure_category": "timeout"}
    )
    assert late.status_code == 409


def test_release_returns_the_task_to_the_pool(proxy: TestClient, org: Org) -> None:
    _, a = org.agent()
    _, b = org.agent()
    task_id = org.task(org.scan(), priority=99)
    assert post(proxy, a, "/tasks/claim-next").json()["task"]["id"] == str(task_id)
    released = post(proxy, a, f"/tasks/{task_id}/release").json()
    assert released["task"]["status"] == "pending" and released["task"]["attempt_count"] == 0
    assert post(proxy, b, f"/tasks/{task_id}/claim").status_code == 200


def test_tasks_of_a_pending_scan_can_be_claimed_but_not_started(
    proxy: TestClient, org: Org
) -> None:
    _, a = org.agent()
    scan_id = org.scan(start=False)
    task_id = org.task(scan_id)
    assert post(proxy, a, f"/tasks/{task_id}/claim").status_code == 200
    resp = post(proxy, a, f"/tasks/{task_id}/start")
    assert resp.status_code == 409 and "pending" in resp.json()["error"]["message"]
    start = proxy.post(f"/api/v1/scans/{scan_id}/start", headers=bearer(org.tenant_id))
    assert start.status_code == 200 and start.json()["scan"]["status"] == "running"
    assert post(proxy, a, f"/tasks/{task_id}/start").status_code == 200


def test_parent_scan_cancellation_stops_agent_updates(
    proxy: TestClient, org: Org, factory: sessionmaker[Session]
) -> None:
    a_id, a = org.agent()
    scan_id = org.scan()
    running = org.task(scan_id, priority=90)
    waiting = org.task(scan_id, priority=10)
    org.reserve(running, a_id)
    post(proxy, a, f"/tasks/{running}/claim")
    post(proxy, a, f"/tasks/{running}/start")
    cancel = proxy.post(f"/api/v1/scans/{scan_id}/cancel", headers=bearer(org.tenant_id))
    assert cancel.status_code == 200
    for body in ({"status": "completed"}, {"status": "failed", "failure_category": "timeout"}):
        resp = post(proxy, a, f"/tasks/{running}/status", body)
        assert resp.status_code == 409, resp.text
    assert task_row(factory, running).status.value == "cancelled"
    assert post(proxy, a, f"/tasks/{waiting}/claim").status_code == 404  # no longer available
    assert post(proxy, a, "/tasks/claim-next", {"scan_id": str(scan_id)}).json() == {"task": None}


def test_failure_is_refused_once_the_scan_is_no_longer_running(
    org: Org, factory: sessionmaker[Session]
) -> None:
    """Service-level: a scan finished while a task still runs (no cascade on complete)."""
    _, cert = org.agent()
    scan_id = org.scan()
    task_id = org.task(scan_id)
    principal = AgentAuthenticator(factory).authenticate(cert.der)
    gateway = AgentGatewayService(factory)
    gateway.claim(principal, task_id)
    gateway.start(principal, task_id)
    org.coord.scans.complete_scan(scan_id, tenant_id=org.tenant_id, actor="user:ops")
    with pytest.raises(Exception) as info:
        gateway.fail(principal, task_id, category="timeout")
    assert getattr(info.value, "code", None) == "invalid_task_transition"
    assert task_row(factory, task_id).status.value == "running"


# --------------------------------------------------------------------------- concurrency


@pytest.mark.parametrize("round_", range(3))
def test_concurrent_claims_of_one_task(
    org: Org, factory: sessionmaker[Session], round_: int
) -> None:
    task_id = org.task(org.scan())
    gateway = AgentGatewayService(factory)
    principals = [AgentAuthenticator(factory).authenticate(org.agent()[1].der) for _ in range(5)]
    results = run_concurrently(*[lambda p=p: gateway.claim(p, task_id) for p in principals])
    winners = [r for r in results if not isinstance(r, Exception)]
    assert len(winners) == 1, results
    for loser in (r for r in results if isinstance(r, Exception)):
        assert isinstance(loser, TaskNotFoundError) or getattr(loser, "code", "") == (
            "task_already_claimed"
        ), loser
    claims = [
        e
        for e in audit(factory, org.tenant_id)
        if e.action == "task.claimed" and e.resource_id == str(task_id)
    ]
    assert len(claims) == 1


def test_concurrent_claim_next_hands_out_distinct_tasks(
    org: Org, factory: sessionmaker[Session]
) -> None:
    scan_id = org.scan()
    created = {org.task(scan_id) for _ in range(4)}
    gateway = AgentGatewayService(factory)
    principals = [AgentAuthenticator(factory).authenticate(org.agent()[1].der) for _ in range(6)]
    results = run_concurrently(
        *[lambda p=p: gateway.claim_next(p, task_types=["sample_data"]) for p in principals]
    )
    assert not [r for r in results if isinstance(r, Exception)], results
    got = [r.task.task_id for r in results if r is not None]
    assert len(got) == len(set(got)) == 4 and set(got) == created


@pytest.mark.parametrize("round_", range(3))
def test_concurrent_revoke_and_claim_never_leave_a_revoked_holder(
    org: Org, factory: sessionmaker[Session], round_: int
) -> None:
    agent_id, cert = org.agent()
    task_id = org.task(org.scan())
    principal = AgentAuthenticator(factory).authenticate(cert.der)
    gateway = AgentGatewayService(factory)
    results = run_concurrently(
        lambda: gateway.claim(principal, task_id),
        lambda: org.registry.revoke_agent(
            agent_id, tenant_id=org.tenant_id, actor="user:ap", reason="key_compromise"
        ),
    )
    assert not isinstance(results[1], Exception), results
    revoked_at = org.registry.get_agent(agent_id, tenant_id=org.tenant_id).revoked_at
    task = task_row(factory, task_id)
    if not isinstance(results[0], Exception):  # the claim committed before the revocation
        assert task.claimed_at is not None and revoked_at is not None
        assert task.claimed_at <= revoked_at
    else:
        assert isinstance(results[0], AgentAuthenticationError), results
        assert task.status.value == "pending"


# --------------------------------------------------------------------------- atomicity


def test_audit_failure_rolls_back_agent_and_task_changes(
    proxy: TestClient,
    org: Org,
    factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    agent_id, a = org.agent()
    task_id = org.task(org.scan())
    org.reserve(task_id, agent_id)

    def broken(session: Session, entity: Any, *args: Any, **kwargs: Any) -> None:
        session.add(AuditLog(tenant_id=entity.tenant_id, actor="x", action="x", resource_type=None))

    monkeypatch.setattr(AgentRegistryService, "_audit", staticmethod(broken))
    monkeypatch.setattr(ScanTaskService, "_audit", staticmethod(broken))
    for resp in (
        post(proxy, a, "/check-in"),
        post(proxy, a, f"/tasks/{task_id}/claim"),
    ):
        assert resp.status_code == 503, resp.text
        assert resp.json()["error"]["code"] == "service_unavailable"
        assert "NotNull" not in resp.text and "audit_log" not in resp.text
    monkeypatch.undo()
    row = task_row(factory, task_id)
    assert row.status.value == "pending" and row.claimed_at is None
    actions = {e.action for e in audit(factory, org.tenant_id)}
    assert "agent.checked_in" not in actions and "task.claimed" not in actions


# --------------------------------------------------------------------------- operator side


def test_operator_scan_start_endpoint(proxy: TestClient, org: Org) -> None:
    scan_id = org.scan(start=False)
    url = f"/api/v1/scans/{scan_id}/start"
    assert proxy.post(url, headers=bearer(org.tenant_id, "scans:read")).status_code == 403
    first = proxy.post(url, headers=bearer(org.tenant_id))
    assert first.status_code == 200 and first.json()["scan"]["status"] == "running"
    assert first.json()["created_task_ids"] == []  # the initial task already existed
    again = proxy.post(url, headers=bearer(org.tenant_id))
    assert again.status_code == 409 and again.json()["error"]["code"] == "scan_already_running"


def test_operator_assignment_reaches_the_agent(proxy: TestClient, org: Org) -> None:
    a_id, a = org.agent()
    task_id = org.task(org.scan())
    resp = proxy.post(
        f"/api/v1/tasks/{task_id}/assign",
        json={"agent_id": str(a_id)},
        headers=bearer(org.tenant_id),
    )
    assert resp.status_code == 200
    assert [t["id"] for t in get(proxy, a, "/tasks").json()["items"]] == [str(task_id)]


# --------------------------------------------------------------------------- leakage


def test_no_sensitive_material_in_responses_audit_or_logs(
    proxy: TestClient,
    org: Org,
    factory: sessionmaker[Session],
    caplog: pytest.LogCaptureFixture,
) -> None:
    a_id, a = org.agent()
    task_id = org.task(org.scan(), parameters={"asset_refs": ["public.t9"], "max_rows": 5})
    org.reserve(task_id, a_id)
    responses = [
        post(proxy, a, "/check-in"),
        post(proxy, a, "/heartbeat"),
        get(proxy, a, "/tasks?include_available=true"),
        post(proxy, a, f"/tasks/{task_id}/claim"),
        post(proxy, a, f"/tasks/{task_id}/start"),
        post(proxy, a, f"/tasks/{task_id}/status", {"status": "completed"}),
        post(proxy, make_cert(), "/check-in"),
        post(proxy, a, f"/tasks/{uuid.uuid4()}/claim"),
    ]
    body = " ".join(r.text for r in responses)
    for leak in (SENTINEL, "vault://", "BEGIN", "PRIVATE", "Traceback", "crm-"):
        assert leak not in body, leak
    with factory() as s:
        metadata = " ".join(
            str(v)
            for (v,) in s.execute(
                text("SELECT metadata::text FROM audit_log WHERE tenant_id = :t"),
                {"t": org.tenant_id},
            )
        )
    for leak in (SENTINEL, "BEGIN", "public.t9", a.pem.splitlines()[1]):
        assert leak not in metadata, leak
    logged = " ".join(r.getMessage() for r in caplog.records)
    assert "BEGIN" not in logged and a.pem.splitlines()[1] not in logged
