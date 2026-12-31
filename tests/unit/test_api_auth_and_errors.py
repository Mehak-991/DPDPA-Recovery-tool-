"""API authentication, error mapping and schema unit tests (no database).

Tokens are signed with RSA keys generated for this test run; verification is real.
"""

import base64
import hashlib
import hmac
import json
import time
import uuid
from collections.abc import Iterator
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.orm import sessionmaker

from backend.api.auth import (
    Principal,
    TokenVerifier,
    _scopes,
    get_principal,
    get_session_factory_provider,
    get_token_verifier,
)
from backend.api.errors import ApiError
from backend.api.main import create_app
from backend.api.v1.routes import get_coordinator
from backend.api.v1.schemas import AssignTaskRequest, CreateScanRequest
from backend.common.config import Settings
from backend.orchestrator import (
    InvalidTaskTransitionError,
    ScanAlreadyCompletedError,
    ScanNotFoundError,
    ScanPersistenceError,
    TaskNotFoundError,
    TenantSourceMismatchError,
)
from backend.orchestrator.errors import DataSourceNotFoundError
from backend.store.database import get_session_factory
from backend.store.models.enums import ScanStatus

ISSUER = "https://idp.example.test/realms/dpdpa"
AUDIENCE = "dpdpa-core"
TENANT = uuid.uuid4()
SENTINEL = "9876543210-zz-sentinel-secret"


def _keypair() -> tuple[Any, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    return key, pem


PRIVATE_KEY, PUBLIC_PEM = _keypair()
OTHER_KEY, _ = _keypair()


def settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "auth_issuer": ISSUER,
        "auth_audience": AUDIENCE,
        "auth_public_key": PUBLIC_PEM,
        "auth_algorithms": ["RS256"],
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


VERIFIER = TokenVerifier(settings())


def token(key: Any = None, algorithm: str = "RS256", **claims: Any) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "ops-admin",
        "iat": now,
        "exp": now + 300,
        "tenant_id": str(TENANT),
        "scope": "scans:read scans:write",
    }
    payload.update(claims)
    payload = {k: v for k, v in payload.items() if v is not None}
    return jwt.encode(payload, key or PRIVATE_KEY, algorithm=algorithm)


def _unsigned(payload: dict[str, Any]) -> str:
    def b64(data: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    return f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64(payload)}."


# --------------------------------------------------------------------------- verification


def test_valid_token_gives_principal() -> None:
    p = VERIFIER.verify(token(scp=["tasks:read"]))
    assert p == Principal(
        "ops-admin", TENANT, frozenset({"scans:read", "scans:write", "tasks:read"})
    )
    assert p.actor == "user:ops-admin"


@pytest.mark.parametrize(
    "bad",
    [
        pytest.param(lambda: token(exp=int(time.time()) - 3600), id="expired"),
        pytest.param(lambda: token(iss="https://evil.example.test"), id="wrong-issuer"),
        pytest.param(lambda: token(aud="another-api"), id="wrong-audience"),
        pytest.param(lambda: token(key=OTHER_KEY), id="foreign-signature"),
        pytest.param(lambda: token(sub=None), id="no-subject"),
        pytest.param(lambda: token(exp=None), id="no-expiry"),
        pytest.param(lambda: token(iat=None), id="no-issued-at"),
        pytest.param(lambda: token(tenant_id=None), id="no-tenant"),
        pytest.param(lambda: token(tenant_id="acme-corp"), id="tenant-not-uuid"),
        pytest.param(lambda: token(sub="auth0|has spaces"), id="unsafe-subject"),
        pytest.param(lambda: token(sub="x" * 201), id="long-subject"),
        pytest.param(lambda: "not.a.jwt", id="garbage"),
        pytest.param(
            lambda: _unsigned({"iss": ISSUER, "aud": AUDIENCE, "sub": "a", "exp": 2**40}),
            id="alg-none",
        ),
        # Algorithm confusion: HS256 "signed" with the public key as a shared secret.
        pytest.param(lambda: _hs256_with_public_key(), id="hs256-confusion"),
    ],
)
def test_invalid_tokens_are_rejected(bad: Any) -> None:
    with pytest.raises(ApiError) as exc_info:
        VERIFIER.verify(bad())
    err = exc_info.value
    assert (err.status_code, err.code) == (401, "invalid_token")
    assert "Bearer" in (err.headers or {}).get("WWW-Authenticate", "")


def _hs256_with_public_key() -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "iss": ISSUER, "aud": AUDIENCE, "sub": "a", "iat": 1, "exp": 2**40,
        "tenant_id": str(TENANT),
    }  # fmt: skip

    def b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    signing_input = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(payload).encode())}"
    sig = hmac.new(PUBLIC_PEM.encode(), signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{b64(sig)}"


def test_scope_claim_forms() -> None:
    assert _scopes({"scope": "a b  c"}) == {"a", "b", "c"}
    assert _scopes({"scp": ["a", 1, "b"]}) == {"a", "b"}
    assert _scopes({"scp": "x y"}) == {"x", "y"}
    assert _scopes({}) == frozenset()


@pytest.mark.parametrize(
    "overrides",
    [
        {"auth_issuer": None},
        {"auth_audience": None},
        {"auth_public_key": None},
        {"auth_algorithms": ["HS256"]},
        {"auth_algorithms": ["RS256", "none"]},
        {"auth_algorithms": []},
    ],
)
def test_incomplete_or_symmetric_configuration_is_refused(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="authentication settings"):
        TokenVerifier(settings(**overrides))


# --------------------------------------------------------------------------- HTTP behaviour


class StubCoordinator:
    """Raises a preset error from any scan or task method."""

    def __init__(self, error: Exception) -> None:
        self.error = error
        self.scans = self
        self.tasks = self

    def __getattr__(self, name: str) -> Any:
        def fail(*args: Any, **kwargs: Any) -> Any:
            raise self.error

        return fail


@pytest.fixture
def app_client() -> Iterator[tuple[Any, TestClient]]:
    app = create_app()
    app.dependency_overrides[get_principal] = lambda: Principal(
        "ops-admin",
        TENANT,
        frozenset({"scans:read", "scans:write", "tasks:read", "tasks:write"}),
    )
    app.dependency_overrides[get_session_factory] = lambda: sessionmaker()  # no database
    yield app, TestClient(app, raise_server_exceptions=False)
    app.dependency_overrides.clear()


SCAN_URL = f"/api/v1/scans/{uuid.uuid4()}"


@pytest.mark.parametrize(
    ("error", "status_code", "code"),
    [
        (ScanNotFoundError("Scan x not found"), 404, "scan_not_found"),
        (TaskNotFoundError("Task x not found"), 404, "task_not_found"),
        (
            ScanAlreadyCompletedError(ScanStatus.COMPLETED, ScanStatus.CANCELLED),
            409,
            "scan_already_completed",
        ),
        (InvalidTaskTransitionError("completed", "cancelled"), 409, "invalid_task_transition"),
        (DataSourceNotFoundError("Data source x not found"), 400, "invalid_data_source"),
        (TenantSourceMismatchError("Data source x does not belong"), 400, "invalid_data_source"),
        (ScanPersistenceError("db", cause_type="OperationalError"), 503, "service_unavailable"),
        (RuntimeError(f"connection to {SENTINEL} failed"), 500, "internal_error"),
    ],
)
def test_error_mapping_is_consistent_and_safe(
    app_client: tuple[Any, TestClient], error: Exception, status_code: int, code: str
) -> None:
    app, client = app_client
    app.dependency_overrides[get_coordinator] = lambda: StubCoordinator(error)
    resp = client.get(SCAN_URL)
    assert resp.status_code == status_code
    body = resp.json()
    assert set(body) == {"error"} and body["error"]["code"] == code
    assert body["error"]["request_id"] == resp.headers["X-Request-ID"]
    text = resp.text
    for leak in (SENTINEL, "OperationalError", "Traceback", "does not belong"):
        assert leak not in text


@pytest.mark.parametrize("debug", [True, False])
def test_unexpected_errors_never_show_tracebacks(
    debug: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    from backend.common import config

    monkeypatch.setattr(config, "get_settings", lambda: Settings(_env_file=None, debug=debug))
    import backend.api.main as main_mod

    monkeypatch.setattr(main_mod, "get_settings", config.get_settings)
    app = main_mod.create_app()
    assert app.debug is debug
    app.dependency_overrides[get_principal] = lambda: Principal(
        "a", TENANT, frozenset({"scans:read"})
    )
    app.dependency_overrides[get_coordinator] = lambda: StubCoordinator(RuntimeError(SENTINEL))
    resp = TestClient(app, raise_server_exceptions=False).get(SCAN_URL)
    assert resp.status_code == 500 and resp.json()["error"]["code"] == "internal_error"
    assert SENTINEL not in resp.text and "Traceback" not in resp.text
    assert resp.headers["X-Request-ID"] == resp.json()["error"]["request_id"]


def test_missing_and_foreign_source_are_indistinguishable(
    app_client: tuple[Any, TestClient],
) -> None:
    app, client = app_client
    bodies = []
    for error in (DataSourceNotFoundError("a"), TenantSourceMismatchError("b")):
        app.dependency_overrides[get_coordinator] = lambda e=error: StubCoordinator(e)
        resp = client.post("/api/v1/scans", json={"source_id": str(uuid.uuid4())})
        body = resp.json()["error"]
        body.pop("request_id")
        bodies.append((resp.status_code, body))
    assert bodies[0] == bodies[1]


def test_validation_errors_do_not_echo_input(app_client: tuple[Any, TestClient]) -> None:
    _, client = app_client
    resp = client.post(
        "/api/v1/scans", json={"source_id": SENTINEL, "tenant_id": str(uuid.uuid4())}
    )
    assert resp.status_code == 422
    body = resp.json()["error"]
    assert body["code"] == "validation_error"
    assert {tuple(d["loc"]) for d in body["details"]} == {
        ("body", "source_id"),
        ("body", "tenant_id"),
    }
    assert SENTINEL not in resp.text


@pytest.mark.parametrize(
    ("method", "url"),
    [
        ("get", "/api/v1/scans/not-a-uuid"),
        ("get", "/api/v1/tasks/123"),
        ("post", "/api/v1/scans/xyz/cancel"),
        ("get", "/api/v1/scans?limit=0"),
        ("get", "/api/v1/scans?limit=101"),
        ("get", "/api/v1/scans?offset=-1"),
        ("get", "/api/v1/scans?status=paused"),
        ("get", f"/api/v1/scans/{uuid.uuid4()}/tasks?task_type=exfiltrate"),
    ],
)
def test_invalid_paths_and_queries_are_422(
    app_client: tuple[Any, TestClient], method: str, url: str
) -> None:
    _, client = app_client
    resp = getattr(client, method)(url)
    assert resp.status_code == 422 and resp.json()["error"]["code"] == "validation_error"


def test_unknown_route_uses_error_envelope(app_client: tuple[Any, TestClient]) -> None:
    _, client = app_client
    resp = client.get("/api/v1/nothing-here")
    assert resp.status_code == 404 and resp.json()["error"]["code"] == "not_found"


def test_bad_or_missing_tokens_are_401_before_any_database_access() -> None:
    app = create_app()

    def no_database() -> Any:
        raise AssertionError("database must not be touched")

    app.dependency_overrides[get_session_factory_provider] = lambda: no_database
    app.dependency_overrides[get_session_factory] = no_database
    app.dependency_overrides[get_token_verifier] = lambda: VERIFIER
    client = TestClient(app, raise_server_exceptions=False)
    expired = token(exp=int(time.time()) - 3600)
    for resp in (
        client.get("/api/v1/scans"),
        client.post("/api/v1/scans", json={"source_id": str(uuid.uuid4())}),
        client.get(SCAN_URL, headers={"Authorization": "Basic dXNlcjpwYXNz"}),
        client.get(SCAN_URL, headers={"Authorization": f"Bearer {expired}"}),
        client.post(f"{SCAN_URL}/cancel", headers={"Authorization": "Bearer junk"}),
    ):
        assert resp.status_code == 401, resp.text
        assert resp.headers["WWW-Authenticate"].startswith("Bearer")
        assert resp.json()["error"]["code"] in ("unauthenticated", "invalid_token")
    assert expired not in resp.text


def test_unconfigured_authentication_fails_closed() -> None:
    app = create_app()
    app.dependency_overrides[get_token_verifier] = lambda: None
    client = TestClient(app, raise_server_exceptions=False)
    no_token = client.get("/api/v1/scans")
    assert no_token.status_code == 401
    assert no_token.headers["WWW-Authenticate"].startswith("Bearer")
    with_token = client.get("/api/v1/scans", headers={"Authorization": f"Bearer {token()}"})
    assert with_token.status_code == 503
    assert with_token.json()["error"]["code"] == "authentication_not_configured"


# --------------------------------------------------------------------------- schemas


def test_request_models_reject_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        CreateScanRequest.model_validate({"source_id": str(uuid.uuid4()), "tenant_id": "x"})
    with pytest.raises(ValidationError):
        AssignTaskRequest.model_validate({"agent_id": "agent-1", "priority": 1})


@pytest.mark.parametrize("agent_id", ["", "-leading", "has space", "x" * 129, "agent/../x"])
def test_assign_request_validates_agent_id(agent_id: str) -> None:
    with pytest.raises(ValidationError):
        AssignTaskRequest(agent_id=agent_id)


def test_openapi_documents_endpoints_security_and_errors() -> None:
    spec = create_app().openapi()
    paths = spec["paths"]
    expected = {
        ("/api/v1/scans", "post"),
        ("/api/v1/scans", "get"),
        ("/api/v1/scans/{scan_id}", "get"),
        ("/api/v1/scans/{scan_id}/cancel", "post"),
        ("/api/v1/scans/{scan_id}/tasks", "get"),
        ("/api/v1/tasks/{task_id}", "get"),
        ("/api/v1/tasks/{task_id}/assign", "post"),
        ("/api/v1/tasks/{task_id}/cancel", "post"),
    }
    assert expected <= {(p, m) for p, ops in paths.items() for m in ops}
    assert spec["components"]["securitySchemes"]["BearerAuth"]["scheme"] == "bearer"
    for path, method in expected:
        op = paths[path][method]
        assert op["security"] == [{"BearerAuth": []}], (path, method)
        assert {"401", "403"} <= set(op["responses"]), (path, method)
        assert op.get("description")
    listing = {p["name"] for p in paths["/api/v1/scans"]["get"]["parameters"]}
    assert {"status", "source_id", "limit", "offset"} <= listing
    schemas = spec["components"]["schemas"]
    assert "examples" in schemas["CreateScanRequest"]
    assert "tenant_id" not in schemas["CreateScanRequest"]["properties"]
    assert "parameters" not in schemas["TaskResponse"]["properties"]
