"""Agent registry unit tests: certificates, state machine, principal and API layer.

No database. Certificates are generated in memory for this test run (tests/agent_certs).
"""

import hashlib
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.orm import sessionmaker

from backend.agent_registry import (
    AgentAuthenticationError,
    AgentAuthenticator,
    AgentAuthFailure,
    AgentCertificateExpiredError,
    AgentEvent,
    AgentNotFoundError,
    AgentPersistenceError,
    AgentPrincipal,
    AgentRevokedError,
    DuplicateAgentIdentityError,
    DuplicateAgentNameError,
    FourEyesViolationError,
    InvalidAgentInputError,
    InvalidAgentTransitionError,
    InvalidCertificateError,
    fingerprint_der,
    normalize_fingerprint,
    parse_agent_certificate,
    plan_agent_transition,
)
from backend.agent_registry.certificates import MAX_PEM_BYTES
from backend.agent_registry.state_machine import INITIAL_STATE, VALID_STATES
from backend.api.auth import (
    Principal,
    TokenVerifier,
    get_principal,
    get_session_factory_provider,
    get_token_verifier,
)
from backend.api.main import create_app
from backend.api.v1.agents import (
    AgentResponse,
    RegisterAgentRequest,
    RevokeAgentRequest,
    get_agent_registry,
)
from backend.common.config import Settings
from backend.store.database import get_session_factory
from backend.store.models.enums import AgentOperationalStatus as O
from backend.store.models.enums import AgentRegistrationStatus as R
from tests.agent_certs import make_cert

SENTINEL = "zz-agent-sentinel-5550001234"
TENANT = uuid.uuid4()
NOW = datetime.now(UTC)

# --------------------------------------------------------------------------- certificates


@pytest.mark.parametrize("kind", ["ec", "rsa", "ed25519"])
def test_valid_certificates_give_public_identity(kind: Any) -> None:
    cert = make_cert(kind=kind)
    identity = parse_agent_certificate(cert.pem)
    assert identity.fingerprint_sha256 == hashlib.sha256(cert.der).hexdigest()
    assert identity.fingerprint_sha256 == fingerprint_der(cert.der)
    assert identity.serial_hex == format(cert.certificate.serial_number, "x")
    assert identity.not_after == cert.certificate.not_valid_after_utc
    assert identity.is_valid_at(NOW)


def test_certificate_without_basic_constraints_is_accepted() -> None:
    assert parse_agent_certificate(make_cert(ca=None).pem).fingerprint_sha256


@pytest.mark.parametrize(
    ("build", "fragment"),
    [
        (lambda c: c.pem + c.private_key_pem, "private key"),
        (lambda c: c.private_key_pem, "private key"),
        (lambda c: c.pem.replace("CERTIFICATE", "RSA PRIVATE KEY"), "private key"),
        (lambda c: c.pem + make_cert().pem, "exactly one"),
        (lambda c: "", "required"),
        (lambda c: f"-----BEGIN CERTIFICATE-----\n{SENTINEL}\n-----END CERTIFICATE-----", "parsed"),
        (lambda c: c.pem.replace("\n", "\n" + "A" * MAX_PEM_BYTES, 1), "at most"),
    ],
)
def test_bad_inputs_are_rejected_without_echoing(build: Any, fragment: str) -> None:
    cert = make_cert()
    data = build(cert)
    with pytest.raises(InvalidCertificateError) as info:
        parse_agent_certificate(data)
    message = str(info.value)
    assert fragment in message
    assert SENTINEL not in message and "BEGIN" not in message and "MII" not in message


@pytest.mark.parametrize(
    ("kwargs", "fragment"),
    [
        ({"ca": True}, "CA certificate"),
        ({"kind": "rsa-1024"}, "at least 2048"),
        ({"kind": "ec-p192"}, "P-256"),
        ({"eku": [ExtendedKeyUsageOID.SERVER_AUTH]}, "client authentication"),
        (
            {"not_after": NOW - timedelta(minutes=1), "not_before": NOW - timedelta(days=2)},
            "expired",
        ),
        ({"not_before": NOW + timedelta(days=1), "not_after": NOW + timedelta(days=9)}, "not yet"),
    ],
)
def test_unsuitable_certificates_are_rejected(kwargs: dict[str, Any], fragment: str) -> None:
    with pytest.raises(InvalidCertificateError) as info:
        parse_agent_certificate(make_cert(**kwargs).pem)
    assert fragment in str(info.value)


def test_non_string_input_is_rejected() -> None:
    with pytest.raises(InvalidCertificateError):
        parse_agent_certificate(b"bytes")  # type: ignore[arg-type]


def test_fingerprint_normalization() -> None:
    digest = hashlib.sha256(b"x").hexdigest()
    colon = ":".join(digest[i : i + 2] for i in range(0, 64, 2)).upper()
    assert normalize_fingerprint(colon) == digest
    assert normalize_fingerprint(f"  {digest.upper()} ") == digest
    for bad in ("", "abc", digest[:-1], digest + "00", "g" * 64, "ab" * 20):
        with pytest.raises(InvalidCertificateError):
            normalize_fingerprint(bad)


# --------------------------------------------------------------------------- state machine

E = AgentEvent
EXPECTED: dict[tuple[tuple[R, O], AgentEvent], tuple[R, O] | type[Exception]] = {
    ((R.PENDING, O.INACTIVE), E.APPROVE): (R.APPROVED, O.INACTIVE),
    ((R.PENDING, O.INACTIVE), E.ACTIVATE): InvalidAgentTransitionError,
    ((R.PENDING, O.INACTIVE), E.DEACTIVATE): InvalidAgentTransitionError,
    ((R.PENDING, O.INACTIVE), E.REVOKE): (R.REVOKED, O.INACTIVE),
    ((R.APPROVED, O.INACTIVE), E.APPROVE): (R.APPROVED, O.INACTIVE),
    ((R.APPROVED, O.INACTIVE), E.ACTIVATE): (R.APPROVED, O.ACTIVE),
    ((R.APPROVED, O.INACTIVE), E.DEACTIVATE): (R.APPROVED, O.INACTIVE),
    ((R.APPROVED, O.INACTIVE), E.REVOKE): (R.REVOKED, O.INACTIVE),
    ((R.APPROVED, O.ACTIVE), E.APPROVE): (R.APPROVED, O.ACTIVE),
    ((R.APPROVED, O.ACTIVE), E.ACTIVATE): (R.APPROVED, O.ACTIVE),
    ((R.APPROVED, O.ACTIVE), E.DEACTIVATE): (R.APPROVED, O.INACTIVE),
    ((R.APPROVED, O.ACTIVE), E.REVOKE): (R.REVOKED, O.INACTIVE),
    ((R.REVOKED, O.INACTIVE), E.APPROVE): AgentRevokedError,
    ((R.REVOKED, O.INACTIVE), E.ACTIVATE): AgentRevokedError,
    ((R.REVOKED, O.INACTIVE), E.DEACTIVATE): AgentRevokedError,
    ((R.REVOKED, O.INACTIVE), E.REVOKE): (R.REVOKED, O.INACTIVE),
}


def test_state_table_is_exhaustive() -> None:
    assert {state for state, _ in EXPECTED} == set(VALID_STATES)
    assert len(EXPECTED) == len(VALID_STATES) * len(AgentEvent)
    assert INITIAL_STATE == (R.PENDING, O.INACTIVE)


@pytest.mark.parametrize(("key", "expected"), list(EXPECTED.items()), ids=str)
def test_transitions(key: tuple[tuple[R, O], AgentEvent], expected: Any) -> None:
    state, event = key
    if isinstance(expected, type):
        with pytest.raises(expected):
            plan_agent_transition(state, event)
        return
    transition = plan_agent_transition(state, event)
    assert transition.target == expected
    assert transition.changed is (expected != state)


def test_revoked_is_terminal() -> None:
    for event in AgentEvent:
        try:
            result = plan_agent_transition((R.REVOKED, O.INACTIVE), event)
        except AgentRevokedError:
            continue
        assert result.target == (R.REVOKED, O.INACTIVE) and not result.changed


# --------------------------------------------------------------------------- principal


def test_agent_principal_actor_and_tenant_guard() -> None:
    agent_id, tenant = uuid.uuid4(), uuid.uuid4()
    principal = AgentPrincipal(agent_id, tenant, "0" * 64)
    assert principal.actor == f"agent:{agent_id}"
    principal.require_tenant(tenant)
    with pytest.raises(AgentAuthenticationError) as info:
        principal.require_tenant(uuid.uuid4())
    assert info.value.reason is AgentAuthFailure.WRONG_TENANT
    assert str(info.value) == "Agent authentication failed"


@pytest.mark.parametrize("data", [b"", b"not-der", f"{SENTINEL}".encode(), "text"])
def test_authenticator_rejects_garbage_before_database(data: Any) -> None:
    def no_database() -> Any:
        raise AssertionError("database must not be touched")

    with pytest.raises(AgentAuthenticationError) as info:
        AgentAuthenticator(no_database).authenticate(data)
    assert info.value.reason is AgentAuthFailure.INVALID_CERTIFICATE
    assert SENTINEL not in str(info.value)


def test_authenticator_rejects_expired_certificate_before_database() -> None:
    def no_database() -> Any:
        raise AssertionError("database must not be touched")

    expired = make_cert(not_before=NOW - timedelta(days=9), not_after=NOW - timedelta(days=1))
    with pytest.raises(AgentAuthenticationError) as info:
        AgentAuthenticator(no_database).authenticate(expired.der)
    assert info.value.reason is AgentAuthFailure.CERTIFICATE_NOT_VALID_NOW


# --------------------------------------------------------------------------- API layer

ALL_AGENT_SCOPES = frozenset({"agents:read", "agents:write", "agents:approve"})


class StubRegistry:
    def __init__(self, error: Exception) -> None:
        self.error = error

    def __getattr__(self, name: str) -> Any:
        def fail(*args: Any, **kwargs: Any) -> Any:
            raise self.error

        return fail


@pytest.fixture
def api() -> Iterator[tuple[Any, TestClient]]:
    app = create_app()
    app.dependency_overrides[get_principal] = lambda: Principal(
        "ops-admin", TENANT, ALL_AGENT_SCOPES
    )
    app.dependency_overrides[get_session_factory] = lambda: sessionmaker()  # no database
    yield app, TestClient(app, raise_server_exceptions=False)
    app.dependency_overrides.clear()


AGENT_URL = f"/api/v1/agents/{uuid.uuid4()}"


@pytest.mark.parametrize(
    ("error", "status_code", "code"),
    [
        (AgentNotFoundError("Agent x not found"), 404, "agent_not_found"),
        (FourEyesViolationError("different user"), 403, "four_eyes_required"),
        (DuplicateAgentIdentityError("already registered"), 409, "agent_identity_conflict"),
        (DuplicateAgentNameError("name taken"), 409, "agent_name_conflict"),
        (InvalidAgentTransitionError("cannot activate"), 409, "invalid_agent_transition"),
        (AgentRevokedError("revoked"), 409, "agent_revoked"),
        (AgentCertificateExpiredError("expired"), 409, "agent_certificate_expired"),
        (InvalidCertificateError("private key"), 400, "invalid_certificate"),
        (InvalidAgentInputError("bad"), 400, "invalid_agent_input"),
        (AgentPersistenceError("db", cause_type="OperationalError"), 503, "service_unavailable"),
        (AgentAuthenticationError(AgentAuthFailure.REVOKED), 401, "agent_unauthenticated"),
        (RuntimeError(f"boom {SENTINEL}"), 500, "internal_error"),
    ],
)
def test_agent_error_mapping(
    api: tuple[Any, TestClient], error: Exception, status_code: int, code: str
) -> None:
    app, client = api
    app.dependency_overrides[get_agent_registry] = lambda: StubRegistry(error)
    resp = client.post(f"{AGENT_URL}/approve")
    assert resp.status_code == status_code, resp.text
    body = resp.json()
    assert set(body) == {"error"} and body["error"]["code"] == code
    for leak in (SENTINEL, "OperationalError", "Traceback"):
        assert leak not in resp.text
    if status_code == 401:  # one generic answer: the failure reason is never revealed
        assert body["error"]["message"] == "Agent authentication failed"
        assert "revoked" not in resp.text
    if status_code == 503:
        assert resp.headers["Retry-After"] == "1"


@pytest.mark.parametrize(
    ("method", "path", "body", "needed"),
    [
        ("get", "/api/v1/agents", None, "agents:read"),
        ("get", AGENT_URL, None, "agents:read"),
        ("post", "/api/v1/agents", {"name": "a", "certificate_pem": "x"}, "agents:write"),
        ("post", f"{AGENT_URL}/deactivate", None, "agents:write"),
        ("post", f"{AGENT_URL}/approve", None, "agents:approve"),
        ("post", f"{AGENT_URL}/activate", None, "agents:approve"),
        ("post", f"{AGENT_URL}/revoke", {"reason": "decommissioned"}, "agents:approve"),
    ],
)
def test_each_endpoint_requires_its_scope(
    api: tuple[Any, TestClient], method: str, path: str, body: Any, needed: str
) -> None:
    app, client = api

    def no_registry() -> Any:
        raise AssertionError("registry must not be reached without the scope")

    app.dependency_overrides[get_agent_registry] = no_registry
    others = (ALL_AGENT_SCOPES - {needed}) | {"scans:read", "scans:write", "tasks:write"}
    app.dependency_overrides[get_principal] = lambda: Principal("ops-admin", TENANT, others)
    resp = client.request(method, path, json=body)
    assert resp.status_code == 403, resp.text
    assert resp.json()["error"]["code"] == "insufficient_scope"


def test_agent_endpoints_are_401_before_any_database_access() -> None:
    app = create_app()

    def no_database() -> Any:
        raise AssertionError("database must not be touched")

    app.dependency_overrides[get_session_factory_provider] = lambda: no_database
    app.dependency_overrides[get_session_factory] = no_database
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    verifier = TokenVerifier(
        Settings(
            _env_file=None,
            auth_issuer="https://idp.example.test/realms/dpdpa",
            auth_audience="dpdpa-core",
            auth_public_key=public_pem,
        )
    )
    app.dependency_overrides[get_token_verifier] = lambda: verifier
    client = TestClient(app, raise_server_exceptions=False)
    for resp in (
        client.get("/api/v1/agents"),
        client.post("/api/v1/agents", json={"name": "a", "certificate_pem": "x"}),
        client.post(f"{AGENT_URL}/approve", headers={"Authorization": "Bearer junk"}),
        client.post(f"{AGENT_URL}/revoke", json={"reason": "superseded"}),
    ):
        assert resp.status_code == 401, resp.text
        assert resp.json()["error"]["code"] in ("unauthenticated", "invalid_token")


def test_request_models_are_strict() -> None:
    with pytest.raises(ValidationError):
        RegisterAgentRequest.model_validate(
            {"name": "a", "certificate_pem": "x", "tenant_id": str(uuid.uuid4())}
        )
    with pytest.raises(ValidationError):
        RegisterAgentRequest.model_validate({"name": "a", "certificate_pem": "x", "agent_id": "1"})
    for bad_name in ("", " lead", "a" * 101, "x;drop", "naïve"):
        with pytest.raises(ValidationError):
            RegisterAgentRequest.model_validate({"name": bad_name, "certificate_pem": "x"})
    with pytest.raises(ValidationError):
        RegisterAgentRequest.model_validate(
            {"name": "a", "certificate_pem": "x" * (MAX_PEM_BYTES + 1)}
        )
    with pytest.raises(ValidationError):
        RevokeAgentRequest.model_validate({"reason": "because"})
    with pytest.raises(ValidationError):
        RevokeAgentRequest.model_validate({"reason": "decommissioned", "note": "x"})


def test_response_model_has_no_private_or_internal_fields() -> None:
    fields = set(AgentResponse.model_fields)
    for forbidden in ("private_key", "certificate_pem", "tenant_id", "registered_by", "password"):
        assert forbidden not in fields


def test_validation_errors_do_not_echo_certificates(api: tuple[Any, TestClient]) -> None:
    _, client = api
    pem = make_cert().pem
    resp = client.post(
        "/api/v1/agents",
        json={"name": "bad name;", "certificate_pem": pem + SENTINEL},
    )
    assert resp.status_code == 422
    assert SENTINEL not in resp.text and "BEGIN CERTIFICATE" not in resp.text


def test_openapi_documents_agent_endpoints() -> None:
    spec = create_app().openapi()
    paths = spec["paths"]
    for path in (
        "/api/v1/agents",
        "/api/v1/agents/{agent_id}",
        "/api/v1/agents/{agent_id}/approve",
        "/api/v1/agents/{agent_id}/activate",
        "/api/v1/agents/{agent_id}/deactivate",
        "/api/v1/agents/{agent_id}/revoke",
    ):
        assert path in paths
        for operation in paths[path].values():
            assert operation.get("security"), path
            assert "401" in operation["responses"]
    assert "201" in paths["/api/v1/agents"]["post"]["responses"]
