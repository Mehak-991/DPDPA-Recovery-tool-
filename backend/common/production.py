"""Configuration rules that every Core process enforces (Day 19).

:func:`unsafe_settings` is called by the :class:`~backend.common.config.Settings`
validator, so the API, the maintenance scheduler and Alembic all refuse to start with an
unsafe configuration. It returns *every* problem at once.

* **Always:** ``FORWARDED_ALLOW_IPS`` lists addresses or bounded networks, never ``*``.
* **With ``APP_ENV=production``:** no debug mode or SQL echo, HTTPS identity-provider
  URLs, narrow agent proxy networks, and PostgreSQL with TLS for any non-local server.

Messages are fixed text naming the setting. They never contain its value, because the
values include credentials and internal addresses.
"""

import ipaddress
import urllib.parse
from typing import TYPE_CHECKING, Final

from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError

if TYPE_CHECKING:
    from backend.common.config import Settings

TLS_SSLMODES: Final = frozenset({"require", "verify-ca", "verify-full"})
"""libpq modes that never fall back to plaintext. ``require`` does not verify the server."""
VERIFIED_SSLMODES: Final = frozenset({"verify-ca", "verify-full"})
MIN_PREFIX: Final = {4: 24, 6: 64}
"""Widest network accepted as "a trusted proxy", per IP version."""
_LOOPBACK_NAMES: Final = frozenset({"localhost", "127.0.0.1", "::1"})

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class UnsafeConfigurationError(ValueError):
    """The configuration is refused. ``problems`` are fixed, value-free messages."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("unsafe configuration: " + "; ".join(problems))
        self.problems = tuple(problems)


def parse_networks(entries: list[str]) -> list[Network] | None:
    """The entries as networks, or ``None`` when any of them is not an address/CIDR."""
    try:
        return [ipaddress.ip_network(entry.strip(), strict=False) for entry in entries]
    except ValueError:
        return None


def _network_problem(name: str, entries: list[str], *, widest: dict[int, int]) -> str | None:
    networks = parse_networks(entries)
    if networks is None:
        return f"{name} must contain only IP addresses or CIDR networks (no '*', no host names)"
    if any(network.prefixlen < widest[network.version] for network in networks):
        return (
            f"{name} is too broad: list the proxies themselves "
            f"(at most /{widest[4]} for IPv4, /{widest[6]} for IPv6)"
        )
    return None


def _is_https(url: str) -> bool:
    try:
        parts = urllib.parse.urlsplit(url)
        return parts.scheme == "https" and bool(parts.hostname) and "@" not in parts.netloc
    except ValueError:
        return False


def _is_local(url: URL) -> bool:
    """A loopback address or a Unix socket: traffic that never leaves the host."""
    if "hostaddr" in url.query:
        return False
    socket_or_host = url.query.get("host")
    if socket_or_host is None:
        return url.host in _LOOPBACK_NAMES
    return not url.host and isinstance(socket_or_host, str) and socket_or_host.startswith("/")


def _database_problem(name: str, database_url: str) -> str | None:
    try:
        url = make_url(database_url)
    except (ArgumentError, ValueError):
        return f"{name} is not a valid database URL"
    if url.get_backend_name() != "postgresql":
        return f"{name} must be a PostgreSQL URL"
    if _is_local(url) or url.query.get("sslmode") in TLS_SSLMODES:
        return None
    return (
        f"{name} must set sslmode=verify-full (or verify-ca, require): "
        "TLS is required for a database on another host"
    )


def database_tls_is_unverified(database_url: str) -> bool:
    """TLS is on, but the server's identity is not checked (``sslmode=require``)."""
    url = make_url(database_url)
    return not _is_local(url) and url.query.get("sslmode") not in VERIFIED_SSLMODES


def unsafe_settings(settings: "Settings") -> list[str]:
    """Every rule ``settings`` breaks, as safe messages; empty when it is acceptable."""
    problems = [
        _network_problem(
            "FORWARDED_ALLOW_IPS", settings.forwarded_allow_ips_list, widest=MIN_PREFIX
        )
    ]
    if settings.is_production:
        if settings.debug:
            problems.append("DEBUG must be false")
        if settings.db_echo:
            problems.append("DB_ECHO must be false: it logs SQL statements with their values")
        for name, value in (
            ("AUTH_ISSUER", settings.auth_issuer),
            ("AUTH_JWKS_URL", settings.auth_jwks_url),
        ):
            if value and not _is_https(value):
                problems.append(f"{name} must be an https:// URL without credentials")
        problems.append(
            _network_problem(
                "AGENT_MTLS_TRUSTED_PROXIES", settings.agent_mtls_trusted_proxies, widest=MIN_PREFIX
            )
        )
        for name, url in (
            ("DATABASE_URL", settings.database_url),
            ("OPS_DATABASE_URL", settings.ops_database_url),
            ("MIGRATION_DATABASE_URL", settings.migration_database_url),
        ):
            if url:
                problems.append(_database_problem(name, url))
    return [problem for problem in problems if problem is not None]
