"""Scanner Agent runtime configuration (``DPDPA_AGENT_*`` environment variables).

Validated once at start-up; anything missing or unsafe fails closed with a message that
names the setting but never echoes its value.

=====================================  ===================================================
Variable                               Meaning
=====================================  ===================================================
``DPDPA_AGENT_CORE_URL``               Core base URL; ``https`` only, no credentials,
                                       query or fragment (e.g. ``https://core.example``)
``DPDPA_AGENT_CLIENT_CERT``            PEM client certificate (registered with the Core)
``DPDPA_AGENT_CLIENT_KEY``             PEM private key of that certificate (local only)
``DPDPA_AGENT_CA_BUNDLE``              CA bundle that signs the Core's TLS certificate
``DPDPA_AGENT_SOURCES_FILE``           Local source definitions (no secrets); optional:
                                       without it every task fails closed
``DPDPA_AGENT_POLL_SECONDS``           Idle poll interval, 1-300 (default 10)
``DPDPA_AGENT_REQUEST_TIMEOUT_SECONDS``  HTTP timeout, 1-120 (default 15)
``DPDPA_AGENT_LEASE_SECONDS``          Lease requested on each extension, 60-3600 (300)
``DPDPA_AGENT_SHUTDOWN_GRACE_SECONDS``  Time a running task may finish on shutdown,
                                       0-300 (default 30)
``DPDPA_AGENT_MAX_ASSETS``             Discovery cap per task, 1-100000 (default 10000)
``DPDPA_AGENT_STATE_DIR``              Private, persistent directory: the key for opaque
                                       asset names (Day 20) and S3 snapshots. Without it a
                                       source that needs an opaque name fails closed
``DPDPA_AGENT_STATUS_FILE``            Status file for ``--health-check`` (optional; its
                                       directory must exist; Day 17)
``DPDPA_AGENT_LOG_FORMAT``             ``text`` (default) or ``json`` (Day 17)
=====================================  ===================================================

File permissions (POSIX, checked at start-up by :meth:`AgentRuntimeConfig.check_permissions`):
the private key must not be accessible by group or others (``chmod 600`` or ``400``);
the certificate, CA bundle and sources file must not be writable by group or others.
Files inside systemd's per-service ``$CREDENTIALS_DIRECTORY`` (``LoadCredential=``) are
only checked for access by others: systemd grants the service user read access through
an ACL, which shows as group bits, and the directory is private to the service.
On Windows these mode checks do not apply; restrict the files with ACLs instead.
"""

import os
import stat
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from agent.runtime.errors import RuntimeConfigurationError

PREFIX = "DPDPA_AGENT_"
LOG_FORMATS = ("text", "json")


@dataclass(frozen=True, slots=True)
class AgentRuntimeConfig:
    core_url: str
    client_cert: Path
    client_key: Path
    ca_bundle: Path
    sources_file: Path | None = None
    poll_seconds: float = 10.0
    request_timeout_seconds: float = 15.0
    lease_seconds: int = 300
    shutdown_grace_seconds: float = 30.0
    max_assets: int = 10_000
    state_dir: Path | None = None
    status_file: Path | None = None
    log_format: str = "text"

    def __post_init__(self) -> None:
        check_core_url(self.core_url)
        _bounded("POLL_SECONDS", self.poll_seconds, 1, 300)
        _bounded("REQUEST_TIMEOUT_SECONDS", self.request_timeout_seconds, 1, 120)
        _bounded("LEASE_SECONDS", self.lease_seconds, 60, 3600, integer=True)
        _bounded("SHUTDOWN_GRACE_SECONDS", self.shutdown_grace_seconds, 0, 300)
        _bounded("MAX_ASSETS", self.max_assets, 1, 100_000, integer=True)
        if self.log_format not in LOG_FORMATS:
            raise RuntimeConfigurationError(f"{PREFIX}LOG_FORMAT must be 'text' or 'json'")

    def check_files(self) -> None:
        """All configured files must exist (checked at start-up, not on import)."""
        for name, path in (
            ("CLIENT_CERT", self.client_cert),
            ("CLIENT_KEY", self.client_key),
            ("CA_BUNDLE", self.ca_bundle),
            ("SOURCES_FILE", self.sources_file),
        ):
            if path is not None and not path.is_file():
                raise RuntimeConfigurationError(f"{PREFIX}{name} does not name a readable file")
        if self.status_file is not None and not self.status_file.parent.is_dir():
            raise RuntimeConfigurationError(f"{PREFIX}STATUS_FILE must be in an existing directory")

    def check_permissions(
        self,
        *,
        posix: bool | None = None,
        stat_file: Callable[[Path], os.stat_result] = os.stat,
        credentials_dir: str | None = None,
    ) -> None:
        """Refuse files that other local users could read (the key) or replace (the
        certificate, CA bundle and sources file). POSIX only; a no-op on Windows."""
        if not (os.name == "posix" if posix is None else posix):
            return
        if credentials_dir is None:
            credentials_dir = os.environ.get("CREDENTIALS_DIRECTORY") or None
        managed = Path(os.path.abspath(credentials_dir)) if credentials_dir else None
        checks: list[tuple[str, Path | None, int, str]] = [
            ("CLIENT_KEY", self.client_key, 0o077, "accessible by group or others (chmod 600)"),
            ("CLIENT_CERT", self.client_cert, 0o022, "writable by group or others"),
            ("CA_BUNDLE", self.ca_bundle, 0o022, "writable by group or others"),
            ("SOURCES_FILE", self.sources_file, 0o022, "writable by group or others"),
        ]
        for name, path, forbidden, problem in checks:
            if path is None:
                continue
            try:
                mode = stat.S_IMODE(stat_file(path).st_mode)
            except OSError:
                raise RuntimeConfigurationError(
                    f"{PREFIX}{name} does not name a readable file"
                ) from None
            if managed is not None and Path(os.path.abspath(path)).parent == managed:
                forbidden &= 0o007  # systemd credential: the ACL mask shows as group bits
            if mode & forbidden:
                raise RuntimeConfigurationError(f"{PREFIX}{name} must not be {problem}")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "AgentRuntimeConfig":
        source = os.environ if env is None else env

        def get(name: str) -> str | None:
            value = source.get(PREFIX + name)
            return value.strip() if value and value.strip() else None

        def required(name: str) -> str:
            value = get(name)
            if value is None:
                raise RuntimeConfigurationError(f"{PREFIX}{name} is required")
            return value

        def number(name: str, default: float, *, integer: bool = False) -> float:
            raw = get(name)
            if raw is None:
                return default
            try:
                return int(raw) if integer else float(raw)
            except ValueError:
                raise RuntimeConfigurationError(f"{PREFIX}{name} must be a number") from None

        sources = get("SOURCES_FILE")
        state = get("STATE_DIR")
        status = get("STATUS_FILE")
        return cls(
            core_url=required("CORE_URL"),
            client_cert=Path(required("CLIENT_CERT")),
            client_key=Path(required("CLIENT_KEY")),
            ca_bundle=Path(required("CA_BUNDLE")),
            sources_file=Path(sources) if sources else None,
            poll_seconds=number("POLL_SECONDS", 10.0),
            request_timeout_seconds=number("REQUEST_TIMEOUT_SECONDS", 15.0),
            lease_seconds=int(number("LEASE_SECONDS", 300, integer=True)),
            shutdown_grace_seconds=number("SHUTDOWN_GRACE_SECONDS", 30.0),
            max_assets=int(number("MAX_ASSETS", 10_000, integer=True)),
            state_dir=Path(state) if state else None,
            status_file=Path(status) if status else None,
            log_format=(get("LOG_FORMAT") or "text").lower(),
        )


def check_core_url(url: object) -> urllib.parse.SplitResult:
    if not isinstance(url, str):
        raise RuntimeConfigurationError(f"{PREFIX}CORE_URL must be a string")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise RuntimeConfigurationError(f"{PREFIX}CORE_URL must be an https:// URL with a host")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise RuntimeConfigurationError(
            f"{PREFIX}CORE_URL must not contain credentials, a query or a fragment"
        )
    try:
        parts.port  # noqa: B018 - validates the port
    except ValueError:
        raise RuntimeConfigurationError(f"{PREFIX}CORE_URL has an invalid port") from None
    return parts


def _bounded(name: str, value: object, low: float, high: float, *, integer: bool = False) -> None:
    kinds = (int,) if integer else (int, float)
    if isinstance(value, bool) or not isinstance(value, kinds) or not low <= value <= high:
        raise RuntimeConfigurationError(f"{PREFIX}{name} must be between {low:g} and {high:g}")
