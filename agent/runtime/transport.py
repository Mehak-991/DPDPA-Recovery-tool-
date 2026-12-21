"""HTTP transport to the Core over mutual TLS (Python standard library only).

* TLS 1.2+, the Core's certificate verified against the configured CA bundle, and
  hostname verification on. Verification is never disabled.
* The agent's client certificate and key are loaded once into an :class:`ssl.SSLContext`.
  The key never leaves this process and is never logged.
* No redirects are followed and response bodies are capped (1 MiB).
* Network and TLS errors become :class:`TransportError` with the exception class name
  only; raw messages (which can name hosts or paths) are not kept.

:class:`Transport` is a small protocol so tests can drive the real Core application
through an in-process transport.
"""

import http.client
import ssl
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Protocol

from agent.runtime.config import check_core_url
from agent.runtime.errors import RuntimeConfigurationError

MAX_RESPONSE_BYTES: Final = 1024 * 1024
USER_AGENT: Final = "dpdpa-scanner-agent/1"


class TransportError(Exception):
    """The request did not produce an HTTP response (network, TLS, timeout)."""

    def __init__(self, cause_type: str) -> None:
        super().__init__(f"Core request failed ({cause_type})")
        self.cause_type = cause_type


@dataclass(frozen=True, slots=True)
class HttpResponse:
    status: int
    body: bytes = field(repr=False)


class Transport(Protocol):
    def request(self, method: str, path: str, body: bytes | None) -> HttpResponse:
        """Send one request (``path`` starts with ``/api/v1/agent``)."""
        ...


def build_tls_context(client_cert: Path, client_key: Path, ca_bundle: Path) -> ssl.SSLContext:
    try:
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_bundle))
    except (OSError, ssl.SSLError):
        raise RuntimeConfigurationError("the CA bundle could not be loaded") from None
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    try:
        context.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))
    except (OSError, ssl.SSLError):
        raise RuntimeConfigurationError(
            "the client certificate or key could not be loaded"
        ) from None
    return context


class MtlsTransport:
    """One HTTPS connection per request (simple and robust for a polling agent)."""

    def __init__(self, base_url: str, context: ssl.SSLContext, *, timeout: float) -> None:
        parts = check_core_url(base_url)
        self._host = parts.hostname or ""
        self._port = parts.port or 443
        self._base_path = parts.path.rstrip("/")
        self._context = context
        self._timeout = timeout

    def __repr__(self) -> str:
        return "MtlsTransport()"

    def request(self, method: str, path: str, body: bytes | None) -> HttpResponse:
        headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
        if body is not None:
            headers["Content-Type"] = "application/json"
        conn = http.client.HTTPSConnection(
            self._host, self._port, context=self._context, timeout=self._timeout
        )
        try:
            conn.request(method, self._base_path + path, body=body, headers=headers)
            response = conn.getresponse()
            data = response.read(MAX_RESPONSE_BYTES + 1)
            return HttpResponse(response.status, data)
        except (OSError, http.client.HTTPException) as exc:  # ssl.SSLError is an OSError
            raise TransportError(type(exc).__name__) from None
        finally:
            conn.close()
