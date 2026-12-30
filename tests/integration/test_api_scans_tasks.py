"""Scan and task REST API against live PostgreSQL (discovery_test). SYNTHETIC data only.

Requests carry real JWTs signed with RSA keys generated for this test run and verified
by the production ``TokenVerifier``; only its key source is test-specific.
"""

import threading
import time
import uuid
from collections.abc import Iterator
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session, sessionmaker

from backend.agent_registry import AgentRegistryService
from backend.api.auth import TokenVerifier, get_session_factory_provider, get_token_verifier
from backend.api.main import create_app
from backend.api.v1.routes import get_coordinator
from backend.common.config import Settings
from backend.orchestrator import InitialTaskSpec, ScanTaskCoordinator, TaskType
from backend.store.database import get_session_factory
from backend.store.models import AuditLog, DataSource, Scan, ScanTask, Tenant
from tests.agent_certs import make_cert

ISSUER = "https://idp.example.test/realms/dpdpa"
AUDIENCE = "dpdpa-core"
ALL_SCOPES = "scans:read scans:write tasks:read tasks:write"
A1 = "agent-alpha"
SENTINEL = "zz-sentinel-9876543210"

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_PUBLIC_PEM = (
    _KEY.public_key()
    .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    .decode()
)


def bearer(tenant_id: uuid.UUID, scope: str = ALL_SCOPES, sub: str = "ops-admin") -> dict[str, str]:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": sub,
        "iat": now,
        "exp": now + 300,
        "tenant_id": str(tenant_id),
        "scope": scope,
    }
    return {"Authorization": f"Bearer {jwt.encode(claims, _KEY, algorithm='RS256')}"}


@pytest.fixture(scope="module")
def factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


@pytest.fixture
def app(factory: sessionmaker[Session]) -> Iterator[FastAPI]:
    verifier = TokenVerifier(
        Settings(
            _env_file=None,
            auth_issuer=ISSUER,
            auth_audience=AUDIENCE,
            auth_public_key=_PUBLIC_PEM,
        )
    )
    application = create_app()
    application.dependency_overrides[get_token_verifier] = lambda: verifier
    application.dependency_overrides[get_session_factory_provider] = lambda: lambda: factory
    application.dependency_overrides[get_session_factory] = lambda: factory
    yield application
    application.dependency_overrides.clear()


@pytest.fixture
def client(app: FastAPI) -> TestClient:
    return TestClient(app, raise_server_exceptions=False)


class Org:
    """A synthetic tenant with one PostgreSQL data source."""

    def __init__(self, factory: sessionmaker[Session], n_sources: int = 1) -> None:
        suffix = uuid.uuid4().hex[:8]
        with factory.begin() as s:
            tenant = Tenant(id=uuid.uuid4(), name=f"Example Org {suffix}")
            sources = [
                DataSource(
                    id=uuid.uuid4(), tenant=tenant, name=f"db-{suffix}-{i}", type="postgresql"
                )
                for i in range(n_sources)
            ]
            s.add_all([tenant, *sources])
        self.tenant_id = tenant.id
        self.source_ids = [src.id for src in sources]
        self.source_id = self.source_ids[0]
        self.headers = bearer(self.tenant_id)


@pytest.fixture
def org(factory: sessionmaker[Session]) -> Org:
    return Org(factory)


@pytest.fixture
def other(factory: sessionmaker[Session]) -> Org:
    return Org(factory)


def create(client: TestClient, org: Org, source_id: uuid.UUID | None = None) -> dict[str, Any]:
    resp = client.post(
        "/api/v1/scans", json={"source_id": str(source_id or org.source_id)}, headers=org.headers
    )
    assert resp.status_code == 201, resp.text
    body: dict[str, Any] = resp.json()
    return body


def audit(factory: sessionmaker[Session], tenant_id: uuid.UUID) -> list[AuditLog]:
    with factory() as s:
        return list(
            s.scalars(
                select(AuditLog)
                .where(AuditLog.tenant_id == tenant_id)
                .order_by(AuditLog.timestamp, AuditLog.id)
            )
        )


def counts(factory: sessionmaker[Session], tenant_id: uuid.UUID) -> tuple[int, int, int]:
    with factory() as s:
        return (
            s.scalar(select(func.count()).where(Scan.tenant_id == tenant_id)) or 0,
            s.scalar(select(func.count()).where(ScanTask.tenant_id == tenant_id)) or 0,
            s.scalar(select(func.count()).where(AuditLog.tenant_id == tenant_id)) or 0,
        )


def coordinator(factory: sessionmaker[Session]) -> ScanTaskCoordinator:
    return ScanTaskCoordinator(factory)


def registered_agent(
    factory: sessionmaker[Session], tenant_id: uuid.UUID, *, approve: bool = True
) -> str:
    """A registered (and by default approved) agent of the tenant; returns its id.

    Since Day 13 the assign endpoint only accepts registered, approved agents."""
    registry = AgentRegistryService(factory)
    view = registry.register_agent(
        tenant_id=tenant_id,
        name=f"agent-{uuid.uuid4().hex[:8]}",
        certificate_pem=make_cert().pem,
        actor="user:registrar",
    )
    if approve:
        registry.approve_agent(view.agent_id, tenant_id=tenant_id, actor="user:approver")
    return str(view.agent_id)


# --------------------------------------------------------------------------- create scan


def test_create_scan(client: TestClient, org: Org, factory: sessionmaker[Session]) -> None:
    resp = client.post("/api/v1/scans", json={"source_id": str(org.source_id)}, headers=org.headers)
    assert resp.status_code == 201
    body = resp.json()
    scan = body["scan"]
    assert scan["status"] == "pending" and scan["source_id"] == str(org.source_id)
    assert scan["source_type"] == "postgresql" and scan["is_terminal"] is False
    assert scan["created_at"].endswith(("Z", "+00:00"))  # timezone-aware
    assert resp.headers["Location"] == f"/api/v1/scans/{scan['id']}"
    assert len(body["task_ids"]) == 1
    assert set(scan) == {
        "id", "source_id", "source_type", "status", "created_at", "started_at",
        "completed_at", "failure_category", "is_terminal",
    }  # fmt: skip
    events = audit(factory, org.tenant_id)
    assert sorted(e.action for e in events) == ["scan.created", "task.created"]
    assert {e.actor for e in events} == {"user:ops-admin"}


def test_create_scan_with_unknown_or_foreign_source(
    client: TestClient, org: Org, other: Org, factory: sessionmaker[Session]
) -> None:
    responses = [
        client.post("/api/v1/scans", json={"source_id": str(source)}, headers=org.headers)
        for source in (uuid.uuid4(), other.source_id)
    ]
    for resp in responses:
        assert resp.status_code == 400
        assert resp.json()["error"]["code"] == "invalid_data_source"
        assert str(other.tenant_id) not in resp.text
    strip = [{k: v for k, v in r.json()["error"].items() if k != "request_id"} for r in responses]
    assert strip[0] == strip[1]  # no existence probing across tenants
    assert counts(factory, org.tenant_id) == (0, 0, 0)
    assert counts(factory, other.tenant_id) == (0, 0, 0)


def test_tenant_cannot_be_chosen_by_the_client(
    client: TestClient, org: Org, other: Org, factory: sessionmaker[Session]
) -> None:
    resp = client.post(
        "/api/v1/scans",
        json={"source_id": str(other.source_id), "tenant_id": str(other.tenant_id)},
        headers=org.headers,
    )
    assert resp.status_code == 422  # tenant_id is not an accepted field
    resp = client.post(
        f"/api/v1/scans?tenant_id={other.tenant_id}",
        json={"source_id": str(other.source_id)},
        headers=org.headers,
    )
    assert resp.status_code == 400  # query ignored; token tenant used → foreign source
    assert counts(factory, other.tenant_id) == (0, 0, 0)


# --------------------------------------------------------------------------- list / get


def test_list_scans_pagination_and_filters(
    client: TestClient, factory: sessionmaker[Session]
) -> None:
    org = Org(factory, n_sources=2)
    ids: list[str] = []
    for i in range(5):  # a source has one open scan at a time (Day 25)
        if i >= 2:
            old = client.post(f"/api/v1/scans/{ids[i - 2]}/cancel", headers=org.headers)
            assert old.status_code == 200
        ids.append(create(client, org, org.source_ids[i % 2])["scan"]["id"])
    coordinator(factory).start_scan(uuid.UUID(ids[4]), tenant_id=org.tenant_id, actor="user:t")

    pages = [
        client.get(f"/api/v1/scans?limit=2&offset={o}", headers=org.headers).json()
        for o in (0, 2, 4)
    ]
    assert [p["total"] for p in pages] == [5, 5, 5]
    assert [len(p["items"]) for p in pages] == [2, 2, 1]
    listed = [i["id"] for p in pages for i in p["items"]]
    assert sorted(listed) == sorted(ids) and len(set(listed)) == 5
    created = [i["created_at"] for p in pages for i in p["items"]]
    assert created == sorted(created, reverse=True)  # newest first, stable
    again = client.get("/api/v1/scans?limit=2&offset=0", headers=org.headers).json()
    assert [i["id"] for i in again["items"]] == [i["id"] for i in pages[0]["items"]]

    running = client.get("/api/v1/scans?status=running", headers=org.headers).json()
    assert [i["id"] for i in running["items"]] == [ids[4]] and running["total"] == 1
    both = client.get("/api/v1/scans?status=running&status=pending", headers=org.headers).json()
    assert {i["id"] for i in both["items"]} == {ids[3], ids[4]} and both["total"] == 2
    by_source = client.get(
        f"/api/v1/scans?source_id={org.source_ids[1]}", headers=org.headers
    ).json()
    assert by_source["total"] == 2
    assert {i["source_id"] for i in by_source["items"]} == {str(org.source_ids[1])}


def test_list_scans_never_crosses_tenants(client: TestClient, org: Org, other: Org) -> None:
    create(client, org)
    create(client, other)
    mine = client.get("/api/v1/scans", headers=org.headers).json()
    assert mine["total"] == 1
    foreign = client.get(f"/api/v1/scans?source_id={other.source_id}", headers=org.headers)
    assert foreign.json()["total"] == 0


def test_get_scan_and_cross_tenant_access(client: TestClient, org: Org, other: Org) -> None:
    scan_id = create(client, org)["scan"]["id"]
    resp = client.get(f"/api/v1/scans/{scan_id}", headers=org.headers)
    assert resp.status_code == 200 and resp.json()["id"] == scan_id
    hidden = client.get(f"/api/v1/scans/{scan_id}", headers=other.headers)
    missing = client.get(f"/api/v1/scans/{uuid.uuid4()}", headers=org.headers)
    assert hidden.status_code == missing.status_code == 404
    assert hidden.json()["error"]["code"] == missing.json()["error"]["code"] == "scan_not_found"


# --------------------------------------------------------------------------- cancel scan


def test_cancel_scan_and_repeat(
    client: TestClient, org: Org, factory: sessionmaker[Session]
) -> None:
    created = create(client, org)
    scan_id = created["scan"]["id"]
    resp = client.post(f"/api/v1/scans/{scan_id}/cancel", headers=org.headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["changed"] is True and body["scan"]["status"] == "cancelled"
    assert body["cancelled_task_ids"] == created["task_ids"]
    again = client.post(f"/api/v1/scans/{scan_id}/cancel", headers=org.headers).json()
    assert again["changed"] is False and again["cancelled_task_ids"] == []
    acts = [e.action for e in audit(factory, org.tenant_id)]
    assert acts.count("scan.cancelled") == 1 and acts.count("task.cancelled") == 1
    tasks = client.get(f"/api/v1/scans/{scan_id}/tasks", headers=org.headers).json()
    assert {t["status"] for t in tasks["items"]} == {"cancelled"}


def test_cancel_completed_scan_is_conflict(
    client: TestClient, org: Org, factory: sessionmaker[Session]
) -> None:
    scan_id = uuid.UUID(create(client, org)["scan"]["id"])
    coord = coordinator(factory)
    coord.start_scan(scan_id, tenant_id=org.tenant_id, actor="user:t")
    coord.scans.complete_scan(scan_id, tenant_id=org.tenant_id, actor="user:t")
    resp = client.post(f"/api/v1/scans/{scan_id}/cancel", headers=org.headers)
    assert resp.status_code == 409
    assert resp.json()["error"]["code"] == "scan_already_completed"


def test_cross_tenant_cancel_is_404_and_changes_nothing(
    client: TestClient, org: Org, other: Org, factory: sessionmaker[Session]
) -> None:
    scan_id = create(client, org)["scan"]["id"]
    before = counts(factory, org.tenant_id)
    resp = client.post(f"/api/v1/scans/{scan_id}/cancel", headers=other.headers)
    assert resp.status_code == 404
    assert client.get(f"/api/v1/scans/{scan_id}", headers=org.headers).json()["status"] == "pending"
    assert counts(factory, org.tenant_id) == before
    assert counts(factory, other.tenant_id) == (0, 0, 0)


def test_concurrent_cancel_requests(
    client: TestClient, org: Org, factory: sessionmaker[Session]
) -> None:
    scan_id = create(client, org)["scan"]["id"]
    barrier = threading.Barrier(6)
    results: list[Any] = [None] * 6

    def worker(i: int) -> None:
        barrier.wait()
        results[i] = client.post(f"/api/v1/scans/{scan_id}/cancel", headers=org.headers)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=30)
    assert [r.status_code for r in results] == [200] * 6
    assert sum(r.json()["changed"] for r in results) == 1
    acts = [e.action for e in audit(factory, org.tenant_id)]
    assert acts.count("scan.cancelled") == 1 and acts.count("task.cancelled") == 1


# --------------------------------------------------------------------------- tasks


@pytest.fixture
def populated(client: TestClient, org: Org, factory: sessionmaker[Session]) -> dict[str, Any]:
    """A running scan with its discover task plus two sample tasks (one with params)."""
    scan_id = uuid.UUID(create(client, org)["scan"]["id"])
    coord = coordinator(factory)
    coord.start_scan(scan_id, tenant_id=org.tenant_id, actor="user:t")
    sample = coord.tasks.create_task(
        tenant_id=org.tenant_id,
        scan_id=scan_id,
        task_type="sample_data",
        actor="user:t",
        priority=80,
        parameters={"asset_refs": ["public.customer_pii_master"], "max_rows": 200},
    )
    sample2 = coord.tasks.create_task(
        tenant_id=org.tenant_id, scan_id=scan_id, task_type="sample_data", actor="user:t"
    )
    discover = next(
        t
        for t in coord.tasks.list_scan_tasks(scan_id, tenant_id=org.tenant_id)
        if t.task_type is TaskType.DISCOVER_ASSETS
    )
    return {"scan_id": scan_id, "sample": sample, "sample2": sample2, "discover": discover}


def test_list_tasks_with_filters_and_pagination(
    client: TestClient, org: Org, populated: dict[str, Any]
) -> None:
    url = f"/api/v1/scans/{populated['scan_id']}/tasks"
    everything = client.get(url, headers=org.headers).json()
    assert everything["total"] == 3
    assert everything["items"][0]["id"] == str(populated["sample"].task_id)  # priority 80
    page = client.get(f"{url}?limit=1&offset=1", headers=org.headers).json()
    assert page["total"] == 3 and len(page["items"]) == 1
    samples = client.get(f"{url}?task_type=sample_data", headers=org.headers).json()
    assert samples["total"] == 2
    discover = client.get(f"{url}?task_type=discover_assets&status=pending", headers=org.headers)
    assert [t["id"] for t in discover.json()["items"]] == [str(populated["discover"].task_id)]
    none = client.get(f"{url}?status=completed", headers=org.headers).json()
    assert none == {"total": 0, "limit": 50, "offset": 0, "items": []}


def test_task_responses_never_expose_parameter_values(
    client: TestClient, org: Org, populated: dict[str, Any]
) -> None:
    task_id = populated["sample"].task_id
    resp = client.get(f"/api/v1/tasks/{task_id}", headers=org.headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["parameter_keys"] == ["asset_refs", "max_rows"]
    assert "parameters" not in body and "tenant_id" not in body
    listing = client.get(f"/api/v1/scans/{populated['scan_id']}/tasks", headers=org.headers)
    for text in (resp.text, listing.text):
        assert "customer_pii_master" not in text
        assert '"max_rows":200' not in text.replace(" ", "")


def test_task_cross_tenant_access_is_404(
    client: TestClient,
    org: Org,
    other: Org,
    populated: dict[str, Any],
    factory: sessionmaker[Session],
) -> None:
    task_id = populated["sample"].task_id
    others_agent = registered_agent(factory, other.tenant_id)
    calls = [
        client.get(f"/api/v1/tasks/{task_id}", headers=other.headers),
        client.get(f"/api/v1/scans/{populated['scan_id']}/tasks", headers=other.headers),
        client.post(
            f"/api/v1/tasks/{task_id}/assign",
            json={"agent_id": others_agent},
            headers=other.headers,
        ),
        client.post(f"/api/v1/tasks/{task_id}/cancel", headers=other.headers),
    ]
    assert [c.status_code for c in calls] == [404, 404, 404, 404]
    task = client.get(f"/api/v1/tasks/{task_id}", headers=org.headers).json()
    assert task["status"] == "pending" and task["assigned_agent_id"] is None


def test_assign_task(
    client: TestClient, org: Org, populated: dict[str, Any], factory: sessionmaker[Session]
) -> None:
    url = f"/api/v1/tasks/{populated['sample'].task_id}/assign"
    agent = registered_agent(factory, org.tenant_id)
    first = client.post(url, json={"agent_id": agent}, headers=org.headers)
    assert first.status_code == 200
    assert first.json()["changed"] is True
    assert first.json()["task"]["assigned_agent_id"] == agent
    again = client.post(url, json={"agent_id": agent}, headers=org.headers).json()
    assert again["changed"] is False
    for bad_id in ("has spaces", A1):  # not a UUID
        bad = client.post(url, json={"agent_id": bad_id}, headers=org.headers)
        assert bad.status_code == 422
    pending = registered_agent(factory, org.tenant_id, approve=False)
    for unassignable in (str(uuid.uuid4()), pending):  # unknown, or not approved
        resp = client.post(url, json={"agent_id": unassignable}, headers=org.headers)
        assert resp.status_code == 400
        assert resp.json()["error"]["code"] == "agent_not_assignable"
    extra = client.post(url, json={"agent_id": agent, "status": "claimed"}, headers=org.headers)
    assert extra.status_code == 422
    assigned = [e for e in audit(factory, org.tenant_id) if e.action == "task.assigned"]
    assert len(assigned) == 1 and assigned[0].actor == "user:ops-admin"


def test_assign_or_cancel_in_wrong_state_is_conflict(
    client: TestClient, org: Org, populated: dict[str, Any], factory: sessionmaker[Session]
) -> None:
    tasks = coordinator(factory).tasks
    task_id = populated["sample2"].task_id
    tasks.claim_task(task_id, tenant_id=org.tenant_id, agent_id=A1)
    tasks.start_task(task_id, tenant_id=org.tenant_id, agent_id=A1)
    tasks.complete_task(task_id, tenant_id=org.tenant_id, agent_id=A1)
    assign = client.post(
        f"/api/v1/tasks/{task_id}/assign",
        json={"agent_id": registered_agent(factory, org.tenant_id)},
        headers=org.headers,
    )
    cancel = client.post(f"/api/v1/tasks/{task_id}/cancel", headers=org.headers)
    assert assign.status_code == cancel.status_code == 409
    assert cancel.json()["error"]["code"] == "invalid_task_transition"
    assert client.get(f"/api/v1/tasks/{task_id}", headers=org.headers).json()["status"] == (
        "completed"
    )


def test_cancel_task_and_repeat(
    client: TestClient, org: Org, populated: dict[str, Any], factory: sessionmaker[Session]
) -> None:
    url = f"/api/v1/tasks/{populated['sample'].task_id}/cancel"
    first = client.post(url, headers=org.headers).json()
    assert first["changed"] is True and first["task"]["status"] == "cancelled"
    assert first["task"]["completed_at"] is not None
    second = client.post(url, headers=org.headers).json()
    assert second["changed"] is False
    cancelled = [e for e in audit(factory, org.tenant_id) if e.action == "task.cancelled"]
    assert len(cancelled) == 1


# --------------------------------------------------------------------------- auth & safety


def test_authentication_and_authorization(
    client: TestClient, org: Org, factory: sessionmaker[Session]
) -> None:
    scan_id = create(client, org)["scan"]["id"]
    assert client.get("/api/v1/scans").status_code == 401
    read_only = bearer(org.tenant_id, scope="scans:read")
    assert client.get("/api/v1/scans", headers=read_only).status_code == 200
    forbidden = [
        client.post("/api/v1/scans", json={"source_id": str(org.source_id)}, headers=read_only),
        client.post(f"/api/v1/scans/{scan_id}/cancel", headers=read_only),
        client.get(f"/api/v1/scans/{scan_id}/tasks", headers=read_only),
    ]
    assert [r.status_code for r in forbidden] == [403, 403, 403]
    assert {r.json()["error"]["code"] for r in forbidden} == {"insufficient_scope"}
    unprovisioned = client.get("/api/v1/scans", headers=bearer(uuid.uuid4()))
    assert unprovisioned.status_code == 403
    assert unprovisioned.json()["error"]["code"] == "tenant_not_provisioned"
    assert counts(factory, org.tenant_id)[0] == 1  # nothing created by forbidden calls


def test_rejected_subject_never_reaches_audit(client: TestClient, org: Org) -> None:
    resp = client.post(
        "/api/v1/scans",
        json={"source_id": str(org.source_id)},
        headers=bearer(org.tenant_id, sub=f"user {SENTINEL}; DROP"),
    )
    assert resp.status_code == 401 and SENTINEL not in resp.text


def test_failed_task_creation_rolls_back_the_scan_via_api(
    app: FastAPI, client: TestClient, org: Org, factory: sessionmaker[Session]
) -> None:
    broken = ScanTaskCoordinator(factory)
    broken._plan = (InitialTaskSpec(TaskType.DISCOVER_ASSETS, priority=500),)  # CHECK fails
    broken._clean_params = {TaskType.DISCOVER_ASSETS: {}}
    app.dependency_overrides[get_coordinator] = lambda: broken
    resp = client.post("/api/v1/scans", json={"source_id": str(org.source_id)}, headers=org.headers)
    assert resp.status_code == 503
    assert resp.json()["error"]["code"] == "service_unavailable"
    assert resp.headers["Retry-After"] == "1"
    for leak in ("CheckViolation", "priority", "scan_tasks", "INSERT"):
        assert leak not in resp.text
    assert counts(factory, org.tenant_id) == (0, 0, 0)  # scan, task and audit rolled back


def test_openapi_is_served(client: TestClient) -> None:
    spec = client.get("/openapi.json").json()
    assert "/api/v1/scans/{scan_id}/cancel" in spec["paths"]
    assert client.get("/docs").status_code == 200
