"""Agent registry, admin API and agent authentication against live PostgreSQL.

SYNTHETIC data only. Certificates are generated in memory for this test run, and
requests carry real JWTs verified by the production ``TokenVerifier``.
"""

import threading
import time
import uuid
from collections import Counter
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt
import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, func, inspect, select, text, update
from sqlalchemy.engine import URL
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from backend.agent_registry import (
    AgentAuthenticationError,
    AgentAuthenticator,
    AgentAuthFailure,
    AgentCertificateExpiredError,
    AgentPersistenceError,
    AgentRegistryService,
    DuplicateAgentIdentityError,
    DuplicateAgentNameError,
)
from backend.api.auth import TokenVerifier, get_session_factory_provider, get_token_verifier
from backend.api.main import create_app
from backend.common.config import Settings
from backend.store.base import Base
from backend.store.database import get_session_factory
from backend.store.models import (
    Agent,
    AgentOperationalStatus,
    AgentRegistrationStatus,
    AuditLog,
    Tenant,
)
from tests.agent_certs import TestCert, make_cert

REPO_ROOT = Path(__file__).resolve().parents[2]
ISSUER = "https://idp.example.test/realms/dpdpa"
AUDIENCE = "dpdpa-core"
AGENT_SCOPES = "agents:read agents:write agents:approve"
REGISTRAR = "registrar"
APPROVER = "approver"
SENTINEL = "zz-agent-sentinel-5550001234"

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_PUBLIC_PEM = (
    _KEY.public_key()
    .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    .decode()
)


def bearer(tenant_id: uuid.UUID, sub: str = REGISTRAR, scope: str = AGENT_SCOPES) -> dict[str, str]:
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
def registry(factory: sessionmaker[Session]) -> AgentRegistryService:
    return AgentRegistryService(factory)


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
    yield application
    application.dependency_overrides.clear()


@pytest.fixture
def client(app: FastAPI) -> TestClient:
    return TestClient(app, raise_server_exceptions=False)


def new_tenant(factory: sessionmaker[Session]) -> uuid.UUID:
    with factory.begin() as s:
        tenant = Tenant(id=uuid.uuid4(), name=f"Example Org {uuid.uuid4().hex[:8]}")
        s.add(tenant)
    return tenant.id


@pytest.fixture
def tenant(factory: sessionmaker[Session]) -> uuid.UUID:
    return new_tenant(factory)


@pytest.fixture
def other_tenant(factory: sessionmaker[Session]) -> uuid.UUID:
    return new_tenant(factory)


def audit(factory: sessionmaker[Session], tenant_id: uuid.UUID) -> list[AuditLog]:
    with factory() as s:
        return list(
            s.scalars(
                select(AuditLog)
                .where(AuditLog.tenant_id == tenant_id)
                .order_by(AuditLog.timestamp, AuditLog.id)
            )
        )


def agent_count(factory: sessionmaker[Session], tenant_id: uuid.UUID) -> int:
    with factory() as s:
        return s.scalar(select(func.count()).where(Agent.tenant_id == tenant_id)) or 0


def register(
    client: TestClient, tenant_id: uuid.UUID, cert: TestCert | None = None, name: str = ""
) -> dict[str, Any]:
    cert = cert or make_cert()
    resp = client.post(
        "/api/v1/agents",
        json={"name": name or f"agent-{uuid.uuid4().hex[:8]}", "certificate_pem": cert.pem},
        headers=bearer(tenant_id),
    )
    assert resp.status_code == 201, resp.text
    body: dict[str, Any] = resp.json()
    return body


def act(
    client: TestClient, tenant_id: uuid.UUID, agent_id: str, action: str, sub: str = APPROVER
) -> Any:
    body = {"reason": "decommissioned"} if action == "revoke" else None
    return client.post(
        f"/api/v1/agents/{agent_id}/{action}", json=body, headers=bearer(tenant_id, sub=sub)
    )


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


# --------------------------------------------------------------------------- registration


def test_register_agent_via_api(
    client: TestClient, tenant: uuid.UUID, factory: sessionmaker[Session]
) -> None:
    cert = make_cert()
    resp = client.post(
        "/api/v1/agents",
        json={
            "name": "mumbai-dc-01",
            "description": "Synthetic scanner",
            "certificate_pem": cert.pem,
        },
        headers=bearer(tenant),
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert resp.headers["Location"] == f"/api/v1/agents/{body['id']}"
    assert body["registration_status"] == "pending"
    assert body["operational_status"] == "inactive"
    assert body["name"] == "mumbai-dc-01"
    assert body["cert_serial"] == format(cert.certificate.serial_number, "x")
    assert body["approved_at"] is None and body["activated_at"] is None
    assert "BEGIN" not in resp.text and "tenant_id" not in body

    got = client.get(f"/api/v1/agents/{body['id']}", headers=bearer(tenant))
    assert got.status_code == 200 and got.json() == body

    (event,) = audit(factory, tenant)
    assert event.action == "agent.registered" and event.actor == f"user:{REGISTRAR}"
    assert event.resource_type == "agent" and event.resource_id == body["id"]
    assert set(event.event_metadata) == {
        "registration_status",
        "operational_status",
        "cert_fingerprint_sha256",
        "cert_not_after",
    }
    assert event.event_metadata["cert_fingerprint_sha256"] == body["cert_fingerprint_sha256"]


def test_duplicate_identity_and_name_are_rejected(
    client: TestClient, tenant: uuid.UUID, other_tenant: uuid.UUID, factory: sessionmaker[Session]
) -> None:
    cert = make_cert()
    first = register(client, tenant, cert, name="dup-name")
    for target in (tenant, other_tenant):  # a certificate identifies one agent, globally
        resp = client.post(
            "/api/v1/agents",
            json={"name": "another", "certificate_pem": cert.pem},
            headers=bearer(target),
        )
        assert resp.status_code == 409
        assert resp.json()["error"]["code"] == "agent_identity_conflict"
        assert first["id"] not in resp.text  # never reveals the other agent
    resp = client.post(
        "/api/v1/agents",
        json={"name": "dup-name", "certificate_pem": make_cert().pem},
        headers=bearer(tenant),
    )
    assert resp.status_code == 409 and resp.json()["error"]["code"] == "agent_name_conflict"
    register(client, other_tenant, name="dup-name")  # names are only unique per tenant
    assert agent_count(factory, tenant) == 1
    assert [e.action for e in audit(factory, tenant)] == ["agent.registered"]


def test_revoked_identity_can_never_be_registered_again(
    client: TestClient, tenant: uuid.UUID, other_tenant: uuid.UUID
) -> None:
    cert = make_cert()
    agent = register(client, tenant, cert)
    assert act(client, tenant, agent["id"], "revoke").status_code == 200
    for target in (tenant, other_tenant):
        resp = client.post(
            "/api/v1/agents",
            json={"name": f"reuse-{uuid.uuid4().hex[:6]}", "certificate_pem": cert.pem},
            headers=bearer(target),
        )
        assert resp.status_code == 409
        assert resp.json()["error"]["code"] == "agent_identity_conflict"


def test_private_key_material_is_rejected_and_never_stored(
    client: TestClient, tenant: uuid.UUID, factory: sessionmaker[Session]
) -> None:
    cert = make_cert()
    for pem in (cert.pem + cert.private_key_pem, cert.private_key_pem):
        resp = client.post(
            "/api/v1/agents",
            json={"name": "leaky", "certificate_pem": pem},
            headers=bearer(tenant),
        )
        assert resp.status_code == 400, resp.text
        assert resp.json()["error"]["code"] == "invalid_certificate"
        assert "BEGIN" not in resp.text and cert.private_key_pem[40:80] not in resp.text
    assert agent_count(factory, tenant) == 0 and audit(factory, tenant) == []


@pytest.mark.parametrize(
    "kwargs",
    [
        {"ca": True},
        {"kind": "rsa-1024"},
        {
            "not_before": datetime.now(UTC) - timedelta(days=5),
            "not_after": datetime.now(UTC) - timedelta(days=1),
        },
    ],
)
def test_unsuitable_certificates_are_400(
    client: TestClient, tenant: uuid.UUID, factory: sessionmaker[Session], kwargs: dict[str, Any]
) -> None:
    resp = client.post(
        "/api/v1/agents",
        json={"name": "bad-cert", "certificate_pem": make_cert(**kwargs).pem},
        headers=bearer(tenant),
    )
    assert resp.status_code == 400 and resp.json()["error"]["code"] == "invalid_certificate"
    assert agent_count(factory, tenant) == 0


def test_registration_for_unprovisioned_tenant_is_refused(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/agents",
        json={"name": "ghost", "certificate_pem": make_cert().pem},
        headers=bearer(uuid.uuid4()),
    )
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "tenant_not_provisioned"


# --------------------------------------------------------------------------- lifecycle


def test_four_eyes_approval(
    client: TestClient, tenant: uuid.UUID, factory: sessionmaker[Session]
) -> None:
    agent = register(client, tenant)
    same = act(client, tenant, agent["id"], "approve", sub=REGISTRAR)
    assert same.status_code == 403 and same.json()["error"]["code"] == "four_eyes_required"
    ok = act(client, tenant, agent["id"], "approve")
    assert ok.status_code == 200 and ok.json()["changed"] is True
    assert ok.json()["agent"]["registration_status"] == "approved"
    again = act(client, tenant, agent["id"], "approve", sub=REGISTRAR)  # no-op, no check needed
    assert again.status_code == 200 and again.json()["changed"] is False
    assert [e.action for e in audit(factory, tenant)] == ["agent.registered", "agent.approved"]
    with factory() as s:
        row = s.get(Agent, uuid.UUID(agent["id"]))
        assert row is not None and row.approved_by == f"user:{APPROVER}"


def test_full_lifecycle_and_audit(
    client: TestClient, tenant: uuid.UUID, factory: sessionmaker[Session]
) -> None:
    agent = register(client, tenant)
    aid = agent["id"]
    steps = [
        ("approve", "approved", "inactive"),
        ("activate", "approved", "active"),
        ("deactivate", "approved", "inactive"),
        ("activate", "approved", "active"),
        ("revoke", "revoked", "inactive"),
    ]
    for action, reg, ops in steps:
        resp = act(client, tenant, aid, action)
        assert resp.status_code == 200, (action, resp.text)
        body = resp.json()
        assert body["changed"] is True
        assert (body["agent"]["registration_status"], body["agent"]["operational_status"]) == (
            reg,
            ops,
        )
    final = body["agent"]
    assert final["revocation_reason"] == "decommissioned"
    for stamp in ("approved_at", "activated_at", "deactivated_at", "revoked_at"):
        assert final[stamp] is not None

    events = audit(factory, tenant)
    assert Counter(e.action for e in events) == Counter(
        {
            "agent.registered": 1,
            "agent.approved": 1,
            "agent.activated": 2,
            "agent.deactivated": 1,
            "agent.revoked": 1,
        }
    )
    revoked = next(e for e in events if e.action == "agent.revoked")
    assert revoked.event_metadata == {
        "registration_status": "revoked",
        "operational_status": "inactive",
        "from_registration_status": "approved",
        "from_operational_status": "active",
        "revocation_reason": "decommissioned",
    }
    assert all(e.actor.startswith("user:") and e.resource_id == aid for e in events)


def test_invalid_transitions_are_409_and_change_nothing(
    client: TestClient, tenant: uuid.UUID, factory: sessionmaker[Session]
) -> None:
    aid = register(client, tenant)["id"]
    for action in ("activate", "deactivate"):
        resp = act(client, tenant, aid, action)
        assert resp.status_code == 409
        assert resp.json()["error"]["code"] == "invalid_agent_transition"
    assert act(client, tenant, aid, "revoke").json()["changed"] is True
    for action in ("approve", "activate", "deactivate"):
        resp = act(client, tenant, aid, action)
        assert resp.status_code == 409 and resp.json()["error"]["code"] == "agent_revoked"
    repeat = act(client, tenant, aid, "revoke")
    assert repeat.status_code == 200 and repeat.json()["changed"] is False
    assert [e.action for e in audit(factory, tenant)] == ["agent.registered", "agent.revoked"]


def test_revoke_requires_a_predefined_reason(client: TestClient, tenant: uuid.UUID) -> None:
    aid = register(client, tenant)["id"]
    url = f"/api/v1/agents/{aid}/revoke"
    for body in (None, {}, {"reason": f"because {SENTINEL}"}):
        resp = client.post(url, json=body, headers=bearer(tenant, sub=APPROVER))
        assert resp.status_code == 422 and SENTINEL not in resp.text


def test_activation_requires_a_currently_valid_certificate(
    factory: sessionmaker[Session], tenant: uuid.UUID
) -> None:
    now = datetime.now(UTC)
    cert = make_cert(not_before=now - timedelta(hours=1), not_after=now + timedelta(hours=2))
    registry = AgentRegistryService(factory)
    agent = registry.register_agent(
        tenant_id=tenant, name="short-lived", certificate_pem=cert.pem, actor="user:a"
    )
    registry.approve_agent(agent.agent_id, tenant_id=tenant, actor="user:b")
    later = AgentRegistryService(factory, clock=lambda: now + timedelta(hours=3))
    with pytest.raises(AgentCertificateExpiredError):
        later.activate_agent(agent.agent_id, tenant_id=tenant, actor="user:b")
    view = registry.get_agent(agent.agent_id, tenant_id=tenant)
    assert view.operational_status is AgentOperationalStatus.INACTIVE


def test_scopes_are_enforced_against_the_database(
    client: TestClient, tenant: uuid.UUID, factory: sessionmaker[Session]
) -> None:
    aid = register(client, tenant)["id"]
    writer = bearer(tenant, sub=APPROVER, scope="agents:read agents:write")
    for action in ("approve", "activate", "revoke"):
        resp = client.post(
            f"/api/v1/agents/{aid}/{action}", json={"reason": "superseded"}, headers=writer
        )
        assert resp.status_code == 403 and resp.json()["error"]["code"] == "insufficient_scope"
    reader = bearer(tenant, scope="agents:read")
    resp = client.post(
        "/api/v1/agents", json={"name": "x", "certificate_pem": make_cert().pem}, headers=reader
    )
    assert resp.status_code == 403
    scans_only = bearer(tenant, scope="scans:read scans:write tasks:read tasks:write")
    assert client.get("/api/v1/agents", headers=scans_only).status_code == 403
    assert [e.action for e in audit(factory, tenant)] == ["agent.registered"]


# --------------------------------------------------------------------------- tenant isolation


def test_other_tenants_cannot_see_or_manage_agents(
    client: TestClient, tenant: uuid.UUID, other_tenant: uuid.UUID, factory: sessionmaker[Session]
) -> None:
    aid = register(client, tenant)["id"]
    assert client.get(f"/api/v1/agents/{aid}", headers=bearer(other_tenant)).status_code == 404
    for action in ("approve", "activate", "deactivate", "revoke"):
        resp = act(client, other_tenant, aid, action)
        assert resp.status_code == 404, action
        assert resp.json()["error"]["code"] == "agent_not_found"
    listing = client.get("/api/v1/agents", headers=bearer(other_tenant)).json()
    assert aid not in [a["id"] for a in listing["items"]]
    assert [e.action for e in audit(factory, tenant)] == ["agent.registered"]
    assert audit(factory, other_tenant) == []


def test_list_filters_and_pagination(client: TestClient, tenant: uuid.UUID) -> None:
    ids = [register(client, tenant)["id"] for _ in range(3)]
    act(client, tenant, ids[0], "approve")
    act(client, tenant, ids[0], "activate")
    act(client, tenant, ids[1], "revoke")
    h = bearer(tenant)
    everything = client.get("/api/v1/agents", headers=h).json()
    assert everything["total"] == 3 and [a["id"] for a in everything["items"]] == ids[::-1]
    active = client.get("/api/v1/agents?operational_status=active", headers=h).json()
    assert [a["id"] for a in active["items"]] == [ids[0]]
    multi = client.get(
        "/api/v1/agents?registration_status=pending&registration_status=revoked", headers=h
    ).json()
    assert {a["id"] for a in multi["items"]} == {ids[1], ids[2]}
    page = client.get("/api/v1/agents?limit=1&offset=1", headers=h).json()
    assert page["total"] == 3 and [a["id"] for a in page["items"]] == [ids[1]]
    assert client.get("/api/v1/agents?limit=0", headers=h).status_code == 422
    assert client.get("/api/v1/agents?registration_status=bogus", headers=h).status_code == 422


# --------------------------------------------------------------------------- authentication


def _ready_agent(
    registry: AgentRegistryService, tenant_id: uuid.UUID, cert: TestCert, *, activate: bool = True
) -> uuid.UUID:
    view = registry.register_agent(
        tenant_id=tenant_id,
        name=f"auth-{uuid.uuid4().hex[:8]}",
        certificate_pem=cert.pem,
        actor="user:a",
    )
    registry.approve_agent(view.agent_id, tenant_id=tenant_id, actor="user:b")
    if activate:
        registry.activate_agent(view.agent_id, tenant_id=tenant_id, actor="user:b")
    return view.agent_id


def _reason(call: Callable[[], Any]) -> AgentAuthFailure:
    with pytest.raises(AgentAuthenticationError) as info:
        call()
    assert str(info.value) == "Agent authentication failed"
    return info.value.reason


def test_authenticator_accepts_only_active_registered_agents(
    registry: AgentRegistryService, factory: sessionmaker[Session], tenant: uuid.UUID
) -> None:
    auth = AgentAuthenticator(factory)
    assert _reason(lambda: auth.authenticate(make_cert().der)) is AgentAuthFailure.UNKNOWN_AGENT

    pending = make_cert()
    registry.register_agent(
        tenant_id=tenant, name="pending-one", certificate_pem=pending.pem, actor="user:a"
    )
    assert _reason(lambda: auth.authenticate(pending.der)) is AgentAuthFailure.NOT_APPROVED

    inactive = make_cert()
    _ready_agent(registry, tenant, inactive, activate=False)
    assert _reason(lambda: auth.authenticate(inactive.der)) is AgentAuthFailure.INACTIVE

    cert = make_cert()
    agent_id = _ready_agent(registry, tenant, cert)
    principal = auth.authenticate(cert.der)
    assert principal.agent_id == agent_id and principal.tenant_id == tenant
    assert principal.actor == f"agent:{agent_id}"
    principal.require_tenant(tenant)
    assert _reason(lambda: principal.require_tenant(uuid.uuid4())) is AgentAuthFailure.WRONG_TENANT

    registry.deactivate_agent(agent_id, tenant_id=tenant, actor="user:b")
    assert _reason(lambda: auth.authenticate(cert.der)) is AgentAuthFailure.INACTIVE
    registry.activate_agent(agent_id, tenant_id=tenant, actor="user:b")
    assert auth.authenticate(cert.der).agent_id == agent_id
    registry.revoke_agent(agent_id, tenant_id=tenant, actor="user:b", reason="key_compromise")
    assert _reason(lambda: auth.authenticate(cert.der)) is AgentAuthFailure.REVOKED


def test_authenticator_rejects_expired_and_tampered_identities(
    registry: AgentRegistryService, factory: sessionmaker[Session], tenant: uuid.UUID
) -> None:
    cert = make_cert()
    agent_id = _ready_agent(registry, tenant, cert)
    future = AgentAuthenticator(factory, clock=lambda: datetime.now(UTC) + timedelta(days=400))
    assert _reason(lambda: future.authenticate(cert.der)) is (
        AgentAuthFailure.CERTIFICATE_NOT_VALID_NOW
    )
    with factory.begin() as s:
        s.execute(update(Agent).where(Agent.id == agent_id).values(cert_serial="abc123"))
    auth = AgentAuthenticator(factory)
    assert _reason(lambda: auth.authenticate(cert.der)) is AgentAuthFailure.CERTIFICATE_MISMATCH


def test_last_seen_is_recorded_and_throttled(
    registry: AgentRegistryService, factory: sessionmaker[Session], tenant: uuid.UUID
) -> None:
    cert = make_cert()
    agent_id = _ready_agent(registry, tenant, cert)
    t0 = datetime.now(UTC)
    clock = {"now": t0}
    auth = AgentAuthenticator(factory, clock=lambda: clock["now"])

    def last_seen() -> datetime | None:
        return registry.get_agent(agent_id, tenant_id=tenant).last_seen_at

    assert last_seen() is None
    auth.authenticate(cert.der)
    assert last_seen() == t0
    clock["now"] = t0 + timedelta(seconds=30)
    auth.authenticate(cert.der)
    assert last_seen() == t0  # throttled: no write within the interval
    clock["now"] = t0 + timedelta(seconds=90)
    auth.authenticate(cert.der)
    assert last_seen() == t0 + timedelta(seconds=90)
    assert all(e.action != "agent.authenticated" for e in audit(factory, tenant))


# --------------------------------------------------------------------------- atomicity


def test_audit_failure_rolls_back_registration_and_transitions(
    app: FastAPI,
    client: TestClient,
    tenant: uuid.UUID,
    factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aid = register(client, tenant)["id"]

    def broken_audit(session: Session, agent: Agent, *args: Any, **kwargs: Any) -> None:
        session.add(AuditLog(tenant_id=agent.tenant_id, actor="x", action="x", resource_type=None))

    monkeypatch.setattr(AgentRegistryService, "_audit", staticmethod(broken_audit))
    resp = client.post(
        "/api/v1/agents",
        json={"name": "never-stored", "certificate_pem": make_cert().pem},
        headers=bearer(tenant),
    )
    assert resp.status_code == 503 and resp.json()["error"]["code"] == "service_unavailable"
    assert "NotNullViolation" not in resp.text and "audit_log" not in resp.text
    approve = act(client, tenant, aid, "approve")
    assert approve.status_code == 503
    monkeypatch.undo()

    assert agent_count(factory, tenant) == 1  # the failed registration left nothing
    view = client.get(f"/api/v1/agents/{aid}", headers=bearer(tenant)).json()
    assert view["registration_status"] == "pending" and view["approved_at"] is None
    assert [e.action for e in audit(factory, tenant)] == ["agent.registered"]


def test_database_rejects_inconsistent_rows(
    factory: sessionmaker[Session], tenant: uuid.UUID
) -> None:
    now = datetime.now(UTC)
    base: dict[str, Any] = {
        "tenant_id": tenant,
        "name": "raw",
        "cert_fingerprint_sha256": "a" * 64,
        "cert_serial": "1f",
        "cert_not_before": now,
        "cert_not_after": now + timedelta(days=1),
        "registered_by": "user:a",
        "registered_at": now,
    }
    bad_rows = [
        {"cert_fingerprint_sha256": "A" * 64},
        {"cert_fingerprint_sha256": "a" * 63},
        {"cert_serial": "XYZ"},
        {"cert_not_after": now - timedelta(days=1)},
        {"operational_status": AgentOperationalStatus.ACTIVE},
        {"registration_status": AgentRegistrationStatus.APPROVED},
        {"registration_status": AgentRegistrationStatus.REVOKED},
        {"revoked_at": now},
    ]
    for overrides in bad_rows:
        with pytest.raises(IntegrityError), factory.begin() as s:
            s.add(Agent(id=uuid.uuid4(), **{**base, **overrides}))
    assert agent_count(factory, tenant) == 0


# --------------------------------------------------------------------------- concurrency


@pytest.mark.parametrize("round_", range(3))
def test_concurrent_registration_of_one_certificate(
    factory: sessionmaker[Session], round_: int
) -> None:
    tenants = [new_tenant(factory) for _ in range(2)]
    cert = make_cert()
    registry = AgentRegistryService(factory)
    calls = [
        (
            lambda t=t, i=i: registry.register_agent(
                tenant_id=t, name=f"racer-{i}", certificate_pem=cert.pem, actor="user:a"
            )
        )
        for i, t in enumerate(tenants * 4)
    ]
    results = run_concurrently(*calls)
    winners = [r for r in results if not isinstance(r, Exception)]
    assert len(winners) == 1, results
    assert all(
        isinstance(r, DuplicateAgentIdentityError) for r in results if isinstance(r, Exception)
    ), results
    with factory() as s:
        stored = s.scalar(
            select(func.count()).where(
                Agent.cert_fingerprint_sha256 == winners[0].cert_fingerprint_sha256
            )
        )
    assert stored == 1
    assert sum(len(audit(factory, t)) for t in tenants) == 1


def test_concurrent_registration_of_one_name(
    factory: sessionmaker[Session], tenant: uuid.UUID
) -> None:
    registry = AgentRegistryService(factory)
    certs = [make_cert() for _ in range(6)]
    results = run_concurrently(
        *[
            (
                lambda c=c: registry.register_agent(
                    tenant_id=tenant, name="same-name", certificate_pem=c.pem, actor="user:a"
                )
            )
            for c in certs
        ]
    )
    assert sum(not isinstance(r, Exception) for r in results) == 1
    assert all(isinstance(r, DuplicateAgentNameError) for r in results if isinstance(r, Exception))
    assert agent_count(factory, tenant) == 1


def test_concurrent_approve_and_revoke_are_serialised(
    factory: sessionmaker[Session], tenant: uuid.UUID
) -> None:
    registry = AgentRegistryService(factory)
    view = registry.register_agent(
        tenant_id=tenant, name="contested", certificate_pem=make_cert().pem, actor="user:a"
    )
    aid = view.agent_id
    results = run_concurrently(
        *[lambda i=i: registry.approve_agent(aid, tenant_id=tenant, actor=f"user:b{i}")
          for i in range(4)],
        lambda: registry.revoke_agent(aid, tenant_id=tenant, actor="user:c", reason="superseded"),
    )  # fmt: skip
    assert not any(isinstance(r, AgentPersistenceError) for r in results), results
    final = registry.get_agent(aid, tenant_id=tenant)
    assert final.registration_status is AgentRegistrationStatus.REVOKED
    acts = Counter(e.action for e in audit(factory, tenant))
    assert acts["agent.revoked"] == 1 and acts["agent.approved"] <= 1
    assert sum(1 for r in results if getattr(r, "changed", False)) == 1 + acts["agent.approved"]


# --------------------------------------------------------------------------- leakage


def test_no_secret_or_pii_material_in_storage_or_audit(
    client: TestClient, tenant: uuid.UUID, factory: sessionmaker[Session]
) -> None:
    cert = make_cert()
    description = f"Contact {SENTINEL}"
    resp = client.post(
        "/api/v1/agents",
        json={"name": "leak-check", "description": description, "certificate_pem": cert.pem},
        headers=bearer(tenant),
    )
    aid = resp.json()["id"]
    act(client, tenant, aid, "approve")
    act(client, tenant, aid, "revoke")
    with factory() as s:
        row_text = " ".join(
            str(v)
            for v in s.execute(
                text("SELECT * FROM agents WHERE id = :id"), {"id": uuid.UUID(aid)}
            ).one()
        )
        audit_text = " ".join(
            str(v)
            for row in s.execute(
                text("SELECT actor, action, metadata::text FROM audit_log WHERE tenant_id = :t"),
                {"t": tenant},
            )
            for v in row
        )
    for blob in (row_text, audit_text):
        assert "BEGIN" not in blob and "PRIVATE" not in blob
        assert cert.pem.splitlines()[1] not in blob  # no certificate body
    assert SENTINEL not in audit_text and "leak-check" not in audit_text  # names not audited
    columns = {c["name"] for c in inspect(factory.kw["bind"]).get_columns("agents")}
    assert not columns & {"private_key", "certificate_pem", "password", "secret", "token"}


# --------------------------------------------------------------------------- migration


@pytest.fixture
def agents_migration_db(test_db_url: URL) -> Iterator[URL]:
    url = test_db_url.set(database="discovery_agents_migration_test")
    admin = create_engine(test_db_url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'DROP DATABASE IF EXISTS "{url.database}" WITH (FORCE)'))
        c.execute(text(f'CREATE DATABASE "{url.database}"'))
    yield url
    with admin.connect() as c:
        c.execute(text(f'DROP DATABASE IF EXISTS "{url.database}" WITH (FORCE)'))
    admin.dispose()


def test_agents_migration_upgrade_and_downgrade(agents_migration_db: URL) -> None:
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.attributes["database_url"] = agents_migration_db.render_as_string(hide_password=False)
    eng = create_engine(agents_migration_db)
    try:
        command.upgrade(cfg, "head")
        insp = inspect(eng)
        assert "agents" in insp.get_table_names()
        uniques = {u["name"] for u in insp.get_unique_constraints("agents")}
        assert uniques == {"uq_agents_cert_fingerprint_sha256", "uq_agents_tenant_id_name"}
        checks = {c["name"] for c in insp.get_check_constraints("agents")}
        assert {
            "ck_agents_fingerprint_format",
            "ck_agents_active_requires_approval",
            "ck_agents_revoked_state",
            "ck_agents_agent_registration_status",
            "ck_agents_agent_operational_status",
            "ck_agents_agent_revocation_reason",
        } <= checks
        indexes = {i["name"] for i in insp.get_indexes("agents") if i["name"].startswith("ix_")}
        assert indexes == {"ix_agents_tenant_id", "ix_agents_tenant_id_registration_status"}
        with eng.connect() as c:
            diff = compare_metadata(
                MigrationContext.configure(c, opts={"compare_type": True}), Base.metadata
            )
        assert diff == []

        command.downgrade(cfg, "6d821c26bb0a")
        insp = inspect(eng)
        assert "agents" not in insp.get_table_names()
        assert {"scans", "scan_tasks", "audit_log"} <= set(insp.get_table_names())

        command.upgrade(cfg, "head")
        assert "agents" in inspect(eng).get_table_names()
    finally:
        eng.dispose()
