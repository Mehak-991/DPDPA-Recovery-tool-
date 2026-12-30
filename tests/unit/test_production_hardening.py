"""Day 19: regression tests for the findings of the 2026-12-26 production audit.

Unsafe production settings, agent impersonation through forwarding headers, public API
docs, and API logging. No database: anything that reaches one fails loudly.
"""

import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

import backend.api.__main__ as server
import backend.api.main as main_mod
import backend.api.routes as routes_mod
from backend.agent_gateway import maintenance
from backend.api.agent_auth import AgentMtlsConfig, get_agent_mtls_config
from backend.api.auth import get_session_factory_provider
from backend.common import config
from backend.common.config import Settings, describe_settings_error
from backend.common.production import UnsafeConfigurationError, database_tls_is_unverified
from tests.agent_certs import make_cert

REPO = Path(__file__).resolve().parents[2]
SECRET = "zz-secret-5550001234"  # noqa: S105 - sentinel
DB = f"postgresql+psycopg://core:{SECRET}@db.internal:5432/discovery"
SAFE: dict[str, Any] = {
    "app_env": "production",
    "database_url": f"{DB}?sslmode=verify-full",
    "auth_issuer": "https://idp.example.com/realms/dpdpa",
    "auth_audience": "dpdpa-core",
    "auth_jwks_url": "https://idp.example.com/realms/dpdpa/certs",
    "agent_mtls_trusted_proxies": ["10.0.5.10/32"],
}


def settings(**overrides: Any) -> Settings:
    return Settings(_env_file=None, **{**SAFE, **overrides})


def refused(**overrides: Any) -> str:
    """The operator's message for a refused configuration; checks it leaks nothing."""
    with pytest.raises(ValidationError) as caught:
        settings(**overrides)
    line = describe_settings_error(caught.value)
    for text in (line, str(caught.value), repr(caught.value)):
        assert SECRET not in text and "db.internal" not in text
    return line


# --------------------------------------------------------------------------- settings


def test_safe_production_settings_are_accepted() -> None:
    s = settings()
    assert s.is_production and s.debug is False
    assert settings(app_env=" Production ").is_production


@pytest.mark.parametrize("name", ["prod", "Prod.", "staging", "", "live"])
def test_a_misspelt_environment_cannot_disable_the_checks(name: str) -> None:
    assert "app_env" in refused(app_env=name)


@pytest.mark.parametrize(
    ("overrides", "setting"),
    [
        ({"debug": True}, "DEBUG"),
        ({"db_echo": True}, "DB_ECHO"),
        ({"auth_jwks_url": "http://idp.example.com/certs"}, "AUTH_JWKS_URL"),
        ({"auth_jwks_url": "file:///etc/keys.json"}, "AUTH_JWKS_URL"),
        ({"auth_jwks_url": "https://"}, "AUTH_JWKS_URL"),
        ({"auth_jwks_url": f"https://u:{SECRET}@idp.example.com/certs"}, "AUTH_JWKS_URL"),
        ({"auth_issuer": "http://idp.example.com"}, "AUTH_ISSUER"),
        ({"agent_mtls_trusted_proxies": ["0.0.0.0/0"]}, "AGENT_MTLS_TRUSTED_PROXIES"),
        ({"agent_mtls_trusted_proxies": ["0.0.0.0/1", "128.0.0.0/1"]}, "AGENT_MTLS_TRUSTED"),
        ({"agent_mtls_trusted_proxies": ["10.0.5.10/32", "::/0"]}, "AGENT_MTLS_TRUSTED_PROXIES"),
        ({"agent_mtls_trusted_proxies": ["10.0.0.0/8"]}, "AGENT_MTLS_TRUSTED_PROXIES"),
        ({"agent_mtls_trusted_proxies": ["*"]}, "AGENT_MTLS_TRUSTED_PROXIES"),
        ({"database_url": f"{DB}?sslmode=disable"}, "sslmode"),
        ({"database_url": f"{DB}?sslmode=allow"}, "sslmode"),
        ({"database_url": f"{DB}?sslmode=prefer"}, "sslmode"),
        ({"database_url": DB}, "sslmode"),  # libpq's default falls back to plaintext
        ({"database_url": f"{DB}?sslmode=require&sslmode=disable"}, "sslmode"),
        # A loopback name does not help when a parameter redirects the connection.
        ({"database_url": f"postgresql://u:{SECRET}@localhost/x?host=db.internal"}, "sslmode"),
        ({"database_url": f"postgresql://u:{SECRET}@localhost/x?hostaddr=10.0.0.9"}, "sslmode"),
        ({"database_url": f"mysql+pymysql://u:{SECRET}@db.internal/x"}, "PostgreSQL"),
        ({"database_url": SECRET}, "not a valid database URL"),
        ({"ops_database_url": DB}, "OPS_DATABASE_URL must set sslmode"),
        ({"migration_database_url": DB}, "MIGRATION_DATABASE_URL must set sslmode"),
    ],
)
def test_unsafe_production_settings_are_refused(overrides: dict[str, Any], setting: str) -> None:
    assert setting in refused(**overrides)
    # The same values stay usable in development.
    Settings(_env_file=None, **{**SAFE, **overrides, "app_env": "development"})


def test_all_problems_are_reported_at_once() -> None:
    line = refused(debug=True, database_url=DB, auth_jwks_url="http://x/certs")
    assert all(name in line for name in ("DEBUG", "DATABASE_URL", "AUTH_JWKS_URL"))


@pytest.mark.parametrize(
    "url",
    [
        f"{DB}?sslmode=require",
        f"{DB}?sslmode=verify-ca",
        "postgresql+psycopg://core:x@127.0.0.1:5432/discovery",
        "postgresql+psycopg://core:x@localhost/discovery",
        "postgresql+psycopg://core@/discovery?host=/var/run/postgresql",
    ],
)
def test_tls_or_local_database_connections_are_accepted(url: str) -> None:
    assert settings(database_url=url).database_url == url


def test_unverified_database_tls_is_recognised() -> None:
    assert database_tls_is_unverified(f"{DB}?sslmode=require")
    assert not database_tls_is_unverified(f"{DB}?sslmode=verify-full")
    assert not database_tls_is_unverified("postgresql://u@localhost/x")


@pytest.mark.parametrize("app_env", ["development", "production"])
@pytest.mark.parametrize("value", ["*", "10.0.0.5,*", "0.0.0.0/0", "proxy.internal", "10.0.0.0/8"])
def test_forwarders_are_never_unrestricted(app_env: str, value: str) -> None:
    assert "FORWARDED_ALLOW_IPS" in refused(app_env=app_env, forwarded_allow_ips=value)


def test_settings_errors_never_contain_values() -> None:
    """Pydantic's default message prints the whole input, DATABASE_URL included."""
    with pytest.raises(ValidationError) as caught:
        Settings(_env_file=None, database_url=DB, db_pool_size=SECRET)  # type: ignore[arg-type]
    assert SECRET not in str(caught.value) and "db_pool_size" in str(caught.value)


# --------------------------------------------------------------------------- application


@pytest.fixture
def use_settings(monkeypatch: pytest.MonkeyPatch) -> Any:
    def use(value: Settings) -> None:
        for module in (main_mod, routes_mod, config, server):
            monkeypatch.setattr(module, "get_settings", lambda: value)

    return use


DOC_PATHS = ("/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json")


def test_api_docs_are_off_in_production_only(use_settings: Any) -> None:
    use_settings(settings())
    production = TestClient(main_mod.create_app())
    for path in DOC_PATHS:
        assert production.get(path).status_code == 404, path
    assert "docs" not in production.get("/").json()

    use_settings(Settings(_env_file=None))
    development = TestClient(main_mod.create_app())
    for path in DOC_PATHS:
        assert development.get(path).status_code == 200, path
    assert development.get("/").json()["docs"] == "/docs"


@pytest.mark.parametrize(
    ("missing", "setting"),
    [
        ({"database_url": None}, "DATABASE_URL"),
        ({"auth_issuer": None}, "AUTH_ISSUER"),
        ({"auth_audience": None}, "AUTH_AUDIENCE"),
        ({"auth_jwks_url": None}, "AUTH_JWKS_URL"),
        ({"auth_algorithms": ["HS256"]}, "AUTH_ALGORITHMS"),
        ({"agent_mtls_verify_header": "X-Client-Cert"}, "AGENT_MTLS_VERIFY_HEADER"),
    ],
)
def test_production_api_refuses_incomplete_configuration(
    use_settings: Any, missing: dict[str, Any], setting: str
) -> None:
    use_settings(settings(**missing))
    with pytest.raises(UnsafeConfigurationError, match=setting):
        main_mod.create_app()


def test_the_scheduler_does_not_need_api_only_settings() -> None:
    Settings(_env_file=None, app_env="production", database_url=SAFE["database_url"])


# --------------------------------------------------------------------------- forwarding headers

PROXY = "10.0.5.10"
ATTACKER = "203.0.113.9"
CERT = make_cert()
FORGED = {"X-Client-Verify": "SUCCESS", "X-Client-Cert": urllib.parse.quote(CERT.pem)}


def _no_database() -> Any:
    raise AssertionError("the agent boundary was passed")


@pytest.fixture
def agent_app() -> Iterator[FastAPI]:
    app = main_mod.create_app()
    app.dependency_overrides[get_session_factory_provider] = lambda: _no_database
    app.dependency_overrides[get_agent_mtls_config] = lambda: AgentMtlsConfig(
        (ipaddress.ip_network(f"{PROXY}/32"),), "X-Client-Cert", "X-Client-Verify"
    )
    yield app


@pytest.mark.parametrize("trusted", ["*", ATTACKER, f"{ATTACKER},{PROXY}"])
@pytest.mark.parametrize("forwarded", [PROXY, f"{PROXY}:443", f"1.2.3.4, {PROXY}"])
def test_forwarded_header_cannot_impersonate_the_mtls_proxy(
    agent_app: FastAPI, caplog: pytest.LogCaptureFixture, trusted: str, forwarded: str
) -> None:
    """The audit's bypass: the server believes the caller's X-Forwarded-For, so the
    caller becomes "the proxy" and any agent's public certificate logs in."""
    wrapped = ProxyHeadersMiddleware(agent_app, trusted_hosts=trusted)  # type: ignore[arg-type]
    c = TestClient(wrapped, raise_server_exceptions=False, client=(ATTACKER, 5555))  # type: ignore[arg-type]
    response = c.post("/api/v1/agent/check-in", headers={**FORGED, "X-Forwarded-For": forwarded})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "agent_unauthenticated"
    assert "reason=forwarded_request" in caplog.text


@pytest.mark.parametrize("header", ["X-Forwarded-For", "x-forwarded-for", "Forwarded"])
@pytest.mark.parametrize("peer", [PROXY, ATTACKER])
def test_agent_endpoints_refuse_every_forwarded_request(
    agent_app: FastAPI, header: str, peer: str
) -> None:
    c = TestClient(agent_app, raise_server_exceptions=False, client=(peer, 5555))
    for value in ("", PROXY, f"for={PROXY}"):
        response = c.post("/api/v1/agent/heartbeat", headers={**FORGED, header: value})
        assert response.status_code == 401


def test_the_real_proxy_still_passes_the_boundary(agent_app: FastAPI) -> None:
    """The boundary is not simply closed: the proxy's own request reaches the registry
    lookup, which here is ``_no_database`` and becomes a 500."""
    c = TestClient(agent_app, raise_server_exceptions=False, client=(PROXY, 443))
    assert c.post("/api/v1/agent/check-in", headers=FORGED).status_code == 500


# --------------------------------------------------------------------------- server and logs


def test_proxy_headers_are_off_unless_a_forwarder_is_configured() -> None:
    options = server.server_options(settings())
    assert options["proxy_headers"] is False and options["forwarded_allow_ips"] == []
    options = server.server_options(settings(forwarded_allow_ips="10.0.5.11, 10.0.6.0/24"))
    assert options["proxy_headers"] is True
    assert options["forwarded_allow_ips"] == ["10.0.5.11", "10.0.6.0/24"]


def _environment(**overrides: str) -> dict[str, str]:
    """A child environment with exactly these settings: real variables beat any .env."""
    names = {name.upper() for name in Settings.model_fields}
    env = {k: v for k, v in os.environ.items() if k.upper() not in names}
    return {
        **env,
        "APP_ENV": "production",
        "DEBUG": "false",
        "DB_ECHO": "false",
        "LOG_FORMAT": "json",
        "LOG_LEVEL": "INFO",
        "DATABASE_URL": f"postgresql+psycopg://core:{SECRET}@127.0.0.1:1/none",
        "AUTH_ISSUER": SAFE["auth_issuer"],
        "AUTH_AUDIENCE": SAFE["auth_audience"],
        "AUTH_JWKS_URL": SAFE["auth_jwks_url"],
        "AGENT_MTLS_TRUSTED_PROXIES": json.dumps([PROXY]),
        **overrides,
    }


def _run(*args: str, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", *args],
        cwd=REPO,
        env=_environment(**env),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@pytest.mark.parametrize(
    "env",
    [
        {"DEBUG": "true"},
        {"AUTH_AUDIENCE": ""},
        {"DATABASE_URL": DB},
        {"FORWARDED_ALLOW_IPS": "*"},
        {"APP_ENV": "prod"},
    ],
    ids=lambda env: next(iter(env)),
)
def test_unsafe_server_start_exits_2_without_values(env: dict[str, str]) -> None:
    done = _run("backend.api", "--port", "0", **env)
    output = done.stdout + done.stderr
    assert done.returncode == 2, output
    assert output.startswith("configuration error: ") and len(output.splitlines()) == 1
    assert SECRET not in output


def test_the_maintenance_cli_explains_a_refused_configuration(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(maintenance, "get_settings", lambda: settings(debug=True, database_url=DB))
    assert maintenance.main(["--loop"]) == 2
    line = capsys.readouterr().out
    assert "DEBUG must be false" in line and "sslmode" in line and SECRET not in line


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.mark.parametrize("command", ["launcher", "uvicorn"])
def test_real_server_health_docs_forgery_and_json_logs(command: str, tmp_path: Path) -> None:
    """A real process, started both ways. ``uvicorn`` directly trusts forwarding headers
    from local callers by default, which is how the audit reproduced the bypass."""
    port, log = _free_port(), tmp_path / "server.log"
    args = ["backend.api"] if command == "launcher" else ["uvicorn", "backend.api.main:app"]
    with log.open("w") as out:
        process = subprocess.Popen(  # noqa: S603
            [sys.executable, "-m", *args, "--port", str(port)],
            cwd=REPO,
            env=_environment(),
            stdout=out,
            stderr=subprocess.STDOUT,
        )

    def call(path: str, headers: dict[str, str] | None = None, method: str = "GET") -> int:
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}", headers=headers or {}, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=20) as response:  # noqa: S310
                return int(response.status)
        except urllib.error.HTTPError as exc:
            return exc.code

    try:
        deadline = time.monotonic() + 45
        while True:
            try:
                assert call("/") == 200
                break
            except (urllib.error.URLError, ConnectionError):
                assert process.poll() is None and time.monotonic() < deadline, log.read_text()
                time.sleep(0.2)
        assert call("/health") == 503 and call("/ready") == 503  # no database is listening
        assert call("/docs") == 404 and call("/openapi.json") == 404
        assert call("/api/v1/agent/check-in", {**FORGED, "X-Forwarded-For": PROXY}, "POST") == 401
        assert call("/api/v1/agent/check-in", FORGED, "POST") == 401
    finally:
        process.terminate()
        process.wait(20)
    text = log.read_text()
    assert SECRET not in text and "BEGIN" not in text
    # Direct uvicorn prints a few lines of its own before the application starts.
    lines = [ln for ln in text.splitlines() if command == "launcher" or ln.startswith("{")]
    records = [json.loads(ln) for ln in lines]
    assert {r["service"] for r in records} == {"core-api"}
    loggers = {r["logger"] for r in records}
    assert {"uvicorn.access", "backend.api.agent_auth", "backend.api.health"} <= loggers
    reasons = re.findall(r"reason=(\w+)", text)
    assert reasons == ["forwarded_request", "untrusted_peer"]


def test_log_level_applies_to_the_server_loggers(monkeypatch: pytest.MonkeyPatch) -> None:
    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", [])
    monkeypatch.setattr(root, "level", logging.WARNING)
    access = logging.getLogger("uvicorn.access")
    monkeypatch.setattr(access, "handlers", [logging.NullHandler()])
    monkeypatch.setattr(access, "propagate", False)
    monkeypatch.setattr(access, "level", logging.DEBUG)
    main_mod.configure_api_logging(settings(log_level="error", log_format="json"))
    assert root.level == logging.ERROR and len(root.handlers) == 1
    assert not access.handlers and access.propagate
    assert access.getEffectiveLevel() == logging.ERROR
