"""Scanner Agent authentication for HTTP requests: the trusted-proxy mTLS boundary.

Completely separate from human authentication (``backend/api/auth.py``): agent
endpoints never read bearer tokens, and human endpoints never read certificates.

Deployment contract
-------------------
Mutual TLS is terminated by a **trusted reverse proxy** (nginx, Envoy, …), which:

1. requires a client certificate and verifies it against the internal agent CA;
2. sets ``AGENT_MTLS_VERIFY_HEADER`` (default ``X-Client-Verify``) to ``SUCCESS``;
3. sets ``AGENT_MTLS_CERT_HEADER`` (default ``X-Client-Cert``) to the URL-encoded PEM
   of the verified certificate (nginx: ``$ssl_client_escaped_cert``);
4. **removes any client-supplied copy of both headers**;
5. sends no ``X-Forwarded-For`` or ``Forwarded`` header to agent endpoints.

The Core honours these headers **only when the TCP peer address is inside
``AGENT_MTLS_TRUSTED_PROXIES``**. A request from any other peer is rejected without
reading them, so a public client cannot forge a certificate header. With no trusted
proxy configured, every agent endpoint answers ``503 agent_authentication_not_configured``
(fail closed; there is no development bypass).

The peer address is the ASGI ``client`` address, and an ASGI server that trusts proxy
headers *replaces* it with an address taken from ``X-Forwarded-For``. A caller could then
name the trusted proxy in that header and present any agent's **public** certificate.
Servers only do this when a forwarding header is present, so a request carrying one is
refused (``reason=forwarded_request``): without it, the address is the real TCP peer.
This holds however the server was started. ``python -m backend.api`` also leaves proxy
headers off by default; see ``docs/agents.md``.

The certificate is then mapped to a registered, approved and active agent by
:class:`backend.agent_registry.AgentAuthenticator`. Every failure gives the same
``401 agent_unauthenticated``; the reason is logged server-side as a fixed keyword.
"""

import ipaddress
import logging
import re
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from typing import Annotated, Final

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import Depends, Request, status
from sqlalchemy.orm import Session, sessionmaker

from backend.agent_registry.authentication import AgentAuthenticator, AgentPrincipal
from backend.agent_registry.certificates import MAX_PEM_BYTES
from backend.api.auth import get_session_factory_provider
from backend.api.errors import ApiError
from backend.common.config import Settings, get_settings

logger = logging.getLogger(__name__)

VERIFIED: Final = "SUCCESS"
MAX_CERT_HEADER_BYTES: Final = 3 * MAX_PEM_BYTES  # URL-encoding at most triples the size
_HEADER_NAME_RE: Final = re.compile(r"[A-Za-z0-9-]{1,64}", re.ASCII)
FORWARDING_HEADERS: Final = ("x-forwarded-for", "forwarded")
"""Headers from which an ASGI server or middleware may rewrite the peer address."""
_BEGIN: Final = "-----BEGIN CERTIFICATE-----"

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True, slots=True)
class AgentMtlsConfig:
    trusted_proxies: tuple[Network, ...]
    cert_header: str
    verify_header: str

    @classmethod
    def from_settings(cls, settings: Settings) -> "AgentMtlsConfig | None":
        """The configuration, or ``None`` when agent authentication is not configured.

        Raises:
            ValueError: a proxy entry or header name is invalid (fail closed).
        """
        if not settings.agent_mtls_trusted_proxies:
            return None
        networks = tuple(
            ipaddress.ip_network(entry.strip(), strict=False)
            for entry in settings.agent_mtls_trusted_proxies
        )
        for name in (settings.agent_mtls_cert_header, settings.agent_mtls_verify_header):
            if not _HEADER_NAME_RE.fullmatch(name):
                raise ValueError("invalid agent mTLS header name")
        if settings.agent_mtls_cert_header.lower() == settings.agent_mtls_verify_header.lower():
            raise ValueError("agent mTLS headers must differ")
        return cls(networks, settings.agent_mtls_cert_header, settings.agent_mtls_verify_header)

    def is_trusted_peer(self, host: str | None) -> bool:
        if not host:
            return False
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(address in network for network in self.trusted_proxies)


@lru_cache
def _cached_config() -> AgentMtlsConfig | None:
    return AgentMtlsConfig.from_settings(get_settings())


def get_agent_mtls_config() -> AgentMtlsConfig | None:
    """The configured boundary, or ``None`` (not configured or invalid: fail closed)."""
    try:
        return _cached_config()
    except ValueError:
        logger.error("agent mTLS configuration is invalid; agent endpoints are disabled")
        return None


def _rejected(reason: str, request: Request) -> ApiError:
    logger.warning(
        "agent authentication rejected reason=%s request_id=%s",
        reason,
        getattr(request.state, "request_id", None),
    )
    return ApiError(
        status.HTTP_401_UNAUTHORIZED, "agent_unauthenticated", "Agent authentication failed"
    )


def verified_certificate_der(request: Request, config: AgentMtlsConfig) -> bytes:
    """The DER bytes of the client certificate the trusted proxy verified.

    Raises:
        ApiError: 401 for a forwarded request, an untrusted peer or a missing,
            unverified or malformed certificate. Header contents are never logged or
            echoed.
    """
    # First, because the peer address below means nothing if a header could have set it.
    if any(name in request.headers for name in FORWARDING_HEADERS):
        raise _rejected("forwarded_request", request)
    peer = request.client.host if request.client else None
    if not config.is_trusted_peer(peer):
        raise _rejected("untrusted_peer", request)
    verify = request.headers.getlist(config.verify_header)
    if verify != [VERIFIED]:
        raise _rejected("not_verified_by_proxy", request)
    values = request.headers.getlist(config.cert_header)
    if len(values) != 1 or not values[0] or len(values[0]) > MAX_CERT_HEADER_BYTES:
        raise _rejected("missing_certificate", request)
    pem = urllib.parse.unquote(values[0])
    if pem.count(_BEGIN) != 1 or "PRIVATE KEY" in pem.upper():
        raise _rejected("malformed_certificate", request)
    try:
        certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        raise _rejected("malformed_certificate", request) from None
    return certificate.public_bytes(serialization.Encoding.DER)


def get_agent_principal(
    request: Request,
    config: Annotated[AgentMtlsConfig | None, Depends(get_agent_mtls_config)],
    session_factory_provider: Annotated[
        Callable[[], sessionmaker[Session]], Depends(get_session_factory_provider)
    ],
) -> AgentPrincipal:
    """Authenticate the calling Scanner Agent (the database is touched only after the
    proxy boundary and certificate checks passed)."""
    if config is None:
        raise ApiError(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "agent_authentication_not_configured",
            "Agent authentication is not configured on this server",
        )
    der = verified_certificate_der(request, config)
    return AgentAuthenticator(session_factory_provider()).authenticate(der)
