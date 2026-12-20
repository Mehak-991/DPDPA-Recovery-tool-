"""Agent communication API unit tests: trusted-proxy mTLS boundary, schemas, OpenAPI.

No database: every test that reaches past the boundary would fail loudly.
Certificates are generated in memory for this test run.
"""

import ipaddress
import urllib.parse
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from starlette.requests import Request

from backend.api.agent_auth import (
    AgentMtlsConfig,
    get_agent_mtls_config,
    verified_certificate_der,
)
from backend.api.auth import get_session_factory_provider
from backend.api.errors import ApiError
from backend.api.main import create_app
from backend.api.v1.agent_channel import ClaimNextRequest, TaskStatusUpdateRequest
from backend.common.config import Settings
from backend.store.database import get_session_factory
from tests.agent_certs import make_cert

PROXY = ("10.9.0.7", 443)
PUBLIC = ("203.0.113.9", 5555)
CONFIG = AgentMtlsConfig((ipaddress.ip_network("10.9.0.0/24"),), "X-Client-Cert", "X-Client-Verify")
CERT = make_cert()
SENTINEL = "zz-agent-sentinel-5550001234"

AGENT_CALLS: list[tuple[str, str, Any]] = [
    ("post", "/api/v1/agent/check-in", None),
    ("post", "/api/v1/agent/heartbeat", None),
    ("get", "/api/v1/agent/tasks", None),
    ("post", "/api/v1/agent/tasks/claim-next", None),
    ("get", f"/api/v1/agent/tasks/{uuid.uuid4()}", None),
    ("post", f"/api/v1/agent/tasks/{uuid.uuid4()}/claim", None),
    ("post", f"/api/v1/agent/tasks/{uuid.uuid4()}/start", None),
    ("post", f"/api/v1/agent/tasks/{uuid.uuid4()}/release", None),
    ("post", f"/api/v1/agent/tasks/{uuid.uuid4()}/status", {"status": "completed"}),
    ("post", f"/api/v1/agent/tasks/{uuid.uuid4()}/lease", None),  # Day 14
]


def headers(pem: str = CERT.pem, verify: str = "SUCCESS") -> dict[str, str]:
    return {"X-Client-Verify": verify, "X-Client-Cert": urllib.parse.quote(pem)}


def _no_database() -> Any:
    raise AssertionError("database must not be touched")


@pytest.fixture
def app() -> Iterator[FastAPI]:
    application = create_app()
    application.dependency_overrides[get_session_factory_provider] = lambda: _no_database
    application.dependency_overrides[get_session_factory] = _no_database
    application.dependency_overrides[get_agent_mtls_config] = lambda: CONFIG
    yield application
    application.dependency_overrides.clear()


def client(app: FastAPI, peer: tuple[str, int] = PROXY) -> TestClient:
    return TestClient(app, raise_server_exceptions=False, client=peer)


# --------------------------------------------------------------------------- configuration


def test_configuration_from_settings() -> None:
    assert AgentMtlsConfig.from_settings(Settings(_env_file=None)) is None
    config = AgentMtlsConfig.from_settings(
        Settings(_env_file=None, agent_mtls_trusted_proxies=["10.0.5.10", "fd00::/64"])
    )
    assert config is not None
    assert config.is_trusted_peer("10.0.5.10") and config.is_trusted_peer("fd00::1")
    assert not config.is_trusted_peer("10.0.5.11")
    for bad in ("testclient", "", None, "10.0.5.10; drop", "::ffff:zz"):
        assert not config.is_trusted_peer(bad)


@pytest.mark.parametrize(
    "overrides",
    [
        {"agent_mtls_trusted_proxies": ["not-an-ip"]},
        {"agent_mtls_trusted_proxies": ["10.0.0.0/8"], "agent_mtls_cert_header": "X Bad"},
        {"agent_mtls_trusted_proxies": ["10.0.0.0/8"], "agent_mtls_verify_header": "X-Client-Cert"},
    ],
)
def test_invalid_configuration_is_refused(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        AgentMtlsConfig.from_settings(Settings(_env_file=None, **overrides))


def test_unconfigured_agent_authentication_fails_closed(app: FastAPI) -> None:
    app.dependency_overrides[get_agent_mtls_config] = lambda: None
    c = client(app)
    for method, path, body in AGENT_CALLS:
        resp = c.request(method, path, json=body, headers=headers())
        assert resp.status_code == 503, (path, resp.text)
        assert resp.json()["error"]["code"] == "agent_authentication_not_configured"


# --------------------------------------------------------------------------- boundary


@pytest.mark.parametrize("method,path,body", AGENT_CALLS)
def test_untrusted_peer_is_rejected_before_any_database_access(
    app: FastAPI, method: str, path: str, body: Any
) -> None:
    resp = client(app, PUBLIC).request(method, path, json=body, headers=headers())
    assert resp.status_code == 401
    assert resp.json()["error"] == {
        "code": "agent_unauthenticated",
        "message": "Agent authentication failed",
        "request_id": resp.headers["X-Request-ID"],
        "details": None,
    }


@pytest.mark.parametrize(
    "bad_headers",
    [
        {},
        {"X-Client-Cert": urllib.parse.quote(CERT.pem)},  # no verification result
        headers(verify="FAILED:certificate has expired"),
        headers(verify="success"),
        {"X-Client-Verify": "SUCCESS"},  # no certificate
        headers(pem=f"-----BEGIN CERTIFICATE-----\n{SENTINEL}\n-----END CERTIFICATE-----"),
        headers(pem=CERT.pem + CERT.private_key_pem),
        headers(pem=CERT.pem + make_cert().pem),
        headers(pem="A" * 60_000),
        {"X-Client-Verify": "SUCCESS", "X-Client-Cert": ""},
    ],
)
def test_missing_unverified_or_malformed_certificates_are_401(
    app: FastAPI, bad_headers: dict[str, str], caplog: pytest.LogCaptureFixture
) -> None:
    resp = client(app).post("/api/v1/agent/heartbeat", headers=bad_headers)
    assert resp.status_code == 401 and resp.json()["error"]["code"] == "agent_unauthenticated"
    assert SENTINEL not in resp.text and "BEGIN" not in resp.text
    logged = " ".join(r.getMessage() for r in caplog.records)
    assert SENTINEL not in logged and "BEGIN" not in logged and "PRIVATE" not in logged


def test_duplicated_certificate_headers_are_rejected(app: FastAPI) -> None:
    resp = client(app).post(
        "/api/v1/agent/heartbeat",
        headers=[
            ("X-Client-Verify", "SUCCESS"),
            ("X-Client-Cert", urllib.parse.quote(CERT.pem)),
            ("X-Client-Cert", urllib.parse.quote(make_cert().pem)),
        ],
    )
    assert resp.status_code == 401


def test_human_bearer_tokens_are_not_agent_credentials(app: FastAPI) -> None:
    resp = client(app).post("/api/v1/agent/check-in", headers={"Authorization": "Bearer x.y.z"})
    assert resp.status_code == 401 and resp.json()["error"]["code"] == "agent_unauthenticated"


def _request(peer: tuple[str, int], header_map: dict[str, str]) -> Request:
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/agent/heartbeat",
        "headers": [(k.lower().encode(), v.encode()) for k, v in header_map.items()],
        "client": peer,
    }
    return Request(scope)


def test_verified_certificate_is_returned_as_der() -> None:
    assert verified_certificate_der(_request(PROXY, headers()), CONFIG) == CERT.der
    with pytest.raises(ApiError) as info:
        verified_certificate_der(_request(PUBLIC, headers()), CONFIG)
    assert info.value.status_code == 401


def test_valid_certificate_from_trusted_proxy_reaches_the_registry(app: FastAPI) -> None:
    reached: list[bool] = []

    def database_probe() -> Any:
        reached.append(True)
        raise AssertionError("stop here")

    app.dependency_overrides[get_session_factory_provider] = lambda: database_probe
    resp = client(app).post("/api/v1/agent/heartbeat", headers=headers())
    assert reached == [True]  # boundary passed; the registry lookup was attempted
    assert resp.status_code == 500 and "stop here" not in resp.text


# --------------------------------------------------------------------------- schemas


def test_status_update_accepts_only_safe_outcomes() -> None:
    TaskStatusUpdateRequest.model_validate({"status": "completed"})
    TaskStatusUpdateRequest.model_validate(
        {"status": "failed", "failure_category": "timeout", "failure_code": "57014"}
    )
    for bad in (
        {"status": "running"},
        {"status": "cancelled"},
        {"status": "pending"},
        {"status": "failed"},  # category required
        {"status": "failed", "failure_category": "it broke"},
        {"status": "failed", "failure_category": "timeout", "failure_code": f"x {SENTINEL}"},
        {"status": "failed", "failure_category": "timeout", "failure_code": "a" * 65},
        {"status": "failed", "failure_category": "timeout", "message": "stack trace"},
        {"status": "completed", "failure_category": "timeout"},
        {"status": "completed", "agent_id": str(uuid.uuid4())},
        {"status": "completed", "tenant_id": str(uuid.uuid4())},
    ):
        with pytest.raises(ValidationError):
            TaskStatusUpdateRequest.model_validate(bad)


def test_claim_next_filters_are_strict() -> None:
    ClaimNextRequest.model_validate({"task_types": ["sample_data"], "scan_id": str(uuid.uuid4())})
    for bad in (
        {"task_types": []},
        {"task_types": ["format_disk"]},
        {"task_types": ["sample_data"] * 6},
        {"agent_id": str(uuid.uuid4())},
    ):
        with pytest.raises(ValidationError):
            ClaimNextRequest.model_validate(bad)


def test_status_validation_errors_do_not_echo_input(app: FastAPI) -> None:
    resp = client(app, PUBLIC).post(
        f"/api/v1/agent/tasks/{uuid.uuid4()}/status",
        json={"status": "failed", "failure_category": "timeout", "failure_code": SENTINEL + " x"},
    )
    assert SENTINEL not in resp.text


# --------------------------------------------------------------------------- OpenAPI


def test_openapi_documents_agent_endpoints_without_bearer_security() -> None:
    spec = create_app().openapi()
    paths = spec["paths"]
    expected = {
        ("/api/v1/agent/check-in", "post"),
        ("/api/v1/agent/heartbeat", "post"),
        ("/api/v1/agent/tasks", "get"),
        ("/api/v1/agent/tasks/claim-next", "post"),
        ("/api/v1/agent/tasks/{task_id}", "get"),
        ("/api/v1/agent/tasks/{task_id}/claim", "post"),
        ("/api/v1/agent/tasks/{task_id}/start", "post"),
        ("/api/v1/agent/tasks/{task_id}/release", "post"),
        ("/api/v1/agent/tasks/{task_id}/status", "post"),
        ("/api/v1/agent/tasks/{task_id}/lease", "post"),
        ("/api/v1/scans/{scan_id}/start", "post"),
    }
    assert expected <= {(p, m) for p, ops in paths.items() for m in ops}
    for path, method in expected:
        op = paths[path][method]
        if path.startswith("/api/v1/agent/"):
            assert "security" not in op, path  # agents never use bearer tokens
            assert {"401", "503"} <= set(op["responses"]), path
        else:
            assert op["security"] == [{"BearerAuth": []}]
