"""The agent's mutual-TLS transport against a real local TLS server. SYNTHETIC PKI only.

A throwaway CA, server certificate and client certificate are generated per test
module; the server requires a client certificate signed by that CA (like the Core's
TLS-terminating proxy). Nothing leaves 127.0.0.1.
"""

import http.server
import ipaddress
import json
import ssl
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from agent.runtime.core_client import CoreClient, CoreProtocolError, CoreRequestRejected
from agent.runtime.errors import RuntimeConfigurationError
from agent.runtime.transport import (
    MAX_RESPONSE_BYTES,
    MtlsTransport,
    TransportError,
    build_tls_context,
)

LOCAL = "127.0.0.1"


@dataclass(frozen=True)
class Pki:
    ca: Path
    server_cert: Path
    server_key: Path
    client_cert: Path
    client_key: Path
    other_ca: Path
    wrong_name_cert: Path
    wrong_name_key: Path


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _issue(
    subject: str,
    key: ec.EllipticCurvePrivateKey,
    issuer: tuple[x509.Certificate, ec.EllipticCurvePrivateKey] | None,
    *,
    ca: bool = False,
    san: x509.GeneralName | None = None,
    eku: x509.ObjectIdentifier | None = None,
) -> x509.Certificate:
    now = datetime.now(UTC)
    issuer_name = issuer[0].subject if issuer else _name(subject)
    signing_key = issuer[1] if issuer else key
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )  # fmt: skip
        builder = builder.add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
    else:
        assert issuer is not None
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer[1].public_key()),
            critical=False,
        )
    if san is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName([san]), critical=False)
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    return builder.sign(signing_key, hashes.SHA256())


def _write(path: Path, cert: x509.Certificate, key: ec.EllipticCurvePrivateKey | None) -> None:
    path.with_suffix(".crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    if key is not None:
        path.with_suffix(".key").write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )


@pytest.fixture(scope="module")
def pki(tmp_path_factory: pytest.TempPathFactory) -> Pki:
    d = tmp_path_factory.mktemp("synthetic-pki")
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _issue("synthetic-test-ca", ca_key, None, ca=True)
    other_key = ec.generate_private_key(ec.SECP256R1())
    other = _issue("synthetic-other-ca", other_key, None, ca=True)
    server_key = ec.generate_private_key(ec.SECP256R1())
    server = _issue(
        "synthetic-core", server_key, (ca, ca_key),
        san=x509.IPAddress(ipaddress.ip_address(LOCAL)), eku=ExtendedKeyUsageOID.SERVER_AUTH,
    )  # fmt: skip
    wrong_key = ec.generate_private_key(ec.SECP256R1())
    wrong = _issue(
        "synthetic-elsewhere", wrong_key, (ca, ca_key),
        san=x509.DNSName("elsewhere.example"), eku=ExtendedKeyUsageOID.SERVER_AUTH,
    )  # fmt: skip
    client_key = ec.generate_private_key(ec.SECP256R1())
    client = _issue(
        "synthetic-agent", client_key, (ca, ca_key), eku=ExtendedKeyUsageOID.CLIENT_AUTH
    )
    _write(d / "ca", ca, None)
    _write(d / "other-ca", other, None)
    _write(d / "server", server, server_key)
    _write(d / "wrong", wrong, wrong_key)
    _write(d / "client", client, client_key)
    return Pki(
        ca=d / "ca.crt",
        server_cert=d / "server.crt",
        server_key=d / "server.key",
        client_cert=d / "client.crt",
        client_key=d / "client.key",
        other_ca=d / "other-ca.crt",
        wrong_name_cert=d / "wrong.crt",
        wrong_name_key=d / "wrong.key",
    )


class _Handler(http.server.BaseHTTPRequestHandler):
    server: "_Server"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        peer = self.connection.getpeercert()  # type: ignore[attr-defined]
        subject = dict(item[0] for item in peer["subject"]) if peer else {}
        self.server.seen.append(
            {"path": self.path, "body": body, "client_cn": subject.get("commonName")}
        )
        mode = self.server.mode
        if mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "https://elsewhere.example/steal")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        payload = (
            b"x" * (2 * MAX_RESPONSE_BYTES)
            if mode == "huge"
            else json.dumps(
                {
                    "agent_id": "6f1c2d3e-4b5a-4c6d-8e7f-9a0b1c2d3e4f",
                    "heartbeat_interval_seconds": 30,
                    "server_time": "2026-01-01T00:00:00Z",
                }
            ).encode()
        )
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    seen: list[dict[str, Any]]
    mode: str


def _serve(cert: Path, key: Path, ca: Path) -> Iterator[_Server]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(ca))
    context.load_cert_chain(str(cert), str(key))
    server = _Server((LOCAL, 0), _Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.seen = []
    server.mode = "ok"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture
def core(pki: Pki) -> Iterator[_Server]:
    yield from _serve(pki.server_cert, pki.server_key, pki.ca)


@pytest.fixture
def misnamed_core(pki: Pki) -> Iterator[_Server]:
    yield from _serve(pki.wrong_name_cert, pki.wrong_name_key, pki.ca)


def _url(server: _Server) -> str:
    return f"https://{LOCAL}:{server.server_address[1]}"


def _transport(server: _Server, context: ssl.SSLContext) -> MtlsTransport:
    return MtlsTransport(_url(server), context, timeout=5)


def test_mutual_tls_request_presents_the_client_certificate(pki: Pki, core: _Server) -> None:
    context = build_tls_context(pki.client_cert, pki.client_key, pki.ca)
    client = CoreClient(_transport(core, context))
    assert client.check_in().heartbeat_interval_seconds == 30
    assert core.seen[0]["path"] == "/api/v1/agent/check-in"
    assert core.seen[0]["client_cn"] == "synthetic-agent"
    assert b"agent_id" not in core.seen[0]["body"]  # identity comes from the certificate


def test_tls_context_is_strict(pki: Pki) -> None:
    context = build_tls_context(pki.client_cert, pki.client_key, pki.ca)
    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_untrusted_core_certificate_is_refused(pki: Pki, core: _Server) -> None:
    context = build_tls_context(pki.client_cert, pki.client_key, pki.other_ca)
    with pytest.raises(TransportError) as info:
        _transport(core, context).request("POST", "/api/v1/agent/check-in", b"{}")
    assert info.value.cause_type == "SSLCertVerificationError"
    assert core.seen == []


def test_core_hostname_mismatch_is_refused(pki: Pki, misnamed_core: _Server) -> None:
    context = build_tls_context(pki.client_cert, pki.client_key, pki.ca)
    with pytest.raises(TransportError) as info:
        _transport(misnamed_core, context).request("POST", "/api/v1/agent/check-in", b"{}")
    assert info.value.cause_type == "SSLCertVerificationError"
    assert misnamed_core.seen == []


def test_missing_client_certificate_is_refused_by_the_server(pki: Pki, core: _Server) -> None:
    context = ssl.create_default_context(cafile=str(pki.ca))  # no client certificate loaded
    with pytest.raises(TransportError):
        _transport(core, context).request("POST", "/api/v1/agent/check-in", b"{}")
    assert core.seen == []


def test_redirects_are_not_followed(pki: Pki, core: _Server) -> None:
    core.mode = "redirect"
    context = build_tls_context(pki.client_cert, pki.client_key, pki.ca)
    response = _transport(core, context).request("POST", "/api/v1/agent/check-in", b"{}")
    assert response.status == 302
    assert len(core.seen) == 1
    with pytest.raises(CoreRequestRejected):
        CoreClient(_transport(core, context)).check_in()


def test_response_bodies_are_capped(pki: Pki, core: _Server) -> None:
    core.mode = "huge"
    context = build_tls_context(pki.client_cert, pki.client_key, pki.ca)
    response = _transport(core, context).request("POST", "/api/v1/agent/check-in", b"{}")
    assert len(response.body) == MAX_RESPONSE_BYTES + 1
    with pytest.raises(CoreProtocolError):
        CoreClient(_transport(core, context)).check_in()


def test_unreachable_core_is_a_transport_error_without_details(pki: Pki) -> None:
    context = build_tls_context(pki.client_cert, pki.client_key, pki.ca)
    transport = MtlsTransport(f"https://{LOCAL}:1", context, timeout=2)
    with pytest.raises(TransportError) as info:
        transport.request("POST", "/api/v1/agent/check-in", b"{}")
    assert LOCAL not in str(info.value)
    assert repr(transport) == "MtlsTransport()"


def test_bad_key_material_fails_with_a_sanitized_configuration_error(
    pki: Pki, tmp_path: Path
) -> None:
    bogus = tmp_path / "secret-name-zz-sentinel.key"
    bogus.write_text("not a key")
    with pytest.raises(RuntimeConfigurationError) as info:
        build_tls_context(pki.client_cert, bogus, pki.ca)
    assert "zz-sentinel" not in str(info.value)
    with pytest.raises(RuntimeConfigurationError) as info:
        build_tls_context(pki.client_cert, pki.client_key, tmp_path / "missing-zz-sentinel.pem")
    assert "zz-sentinel" not in str(info.value)
