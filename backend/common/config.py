"""Application settings loaded from environment variables / a local .env file.

No credentials are defined here: connection strings must come from the environment.
"""

from functools import lru_cache
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "DPDPA Discovery"
    app_env: str = "development"
    debug: bool = False
    api_v1_prefix: str = "/v1"
    log_level: str = "INFO"
    max_sample_rows: int = 1000

    # Secrets / connection strings: no defaults, supplied via environment only.
    database_url: str | None = None
    redis_url: str | None = None

    # Database connection pool (SQLAlchemy QueuePool).
    db_pool_size: int = 5
    db_max_overflow: int = 10
    db_pool_timeout: int = 30
    db_pool_recycle: int = 1800
    db_connect_timeout: int = 10
    db_echo: bool = False

    # API authentication: OIDC / JWT bearer tokens issued by an external identity
    # provider. No defaults for issuer, audience or keys: when they are missing, every
    # protected endpoint fails closed (there is no development bypass).
    auth_issuer: str | None = None
    auth_audience: str | None = None
    auth_jwks_url: str | None = None
    """JWKS endpoint of the identity provider (preferred; keys are cached)."""
    auth_public_key: str | None = None
    """Alternative to the JWKS URL: one PEM-encoded public key."""
    auth_algorithms: list[str] = ["RS256"]
    """Allowed signing algorithms; only asymmetric ones are accepted."""
    auth_tenant_claim: str = "tenant_id"
    auth_leeway_seconds: int = 30

    # Scanner Agent authentication: mutual TLS terminated by a trusted reverse proxy,
    # which forwards the verified client certificate in a header. The headers are
    # honoured ONLY when the TCP peer is one of these proxies. Empty (the default) means
    # agent authentication is not configured: every agent endpoint fails closed (503).
    agent_mtls_trusted_proxies: list[str] = []
    """CIDRs or addresses of the TLS-terminating proxies, e.g. ["10.0.5.10/32"]."""
    agent_mtls_cert_header: str = "X-Client-Cert"
    """URL-encoded PEM of the verified client certificate (nginx $ssl_client_escaped_cert)."""
    agent_mtls_verify_header: str = "X-Client-Verify"
    """The proxy's verification result; must be exactly SUCCESS ($ssl_client_verify)."""

    # Agent health and task leases (Day 14). Health is computed from the server-side
    # ``last_seen_at``; client timestamps are never used. Bounds keep misconfiguration
    # from producing leases that never expire or expire before an agent can act.
    agent_heartbeat_interval_seconds: int = Field(default=30, ge=5, le=300)
    """Interval agents are told to heartbeat at (returned by check-in)."""
    agent_inactive_after_seconds: int = Field(default=90, ge=10, le=3600)
    """Silence after which an agent is ``inactive`` (gets no new work; tasks recovered)."""
    agent_unreachable_after_seconds: int = Field(default=600, ge=60, le=86400)
    """Silence after which an agent is ``unreachable``."""
    task_lease_seconds: int = Field(default=300, ge=60, le=3600)
    """Default task lease granted on claim and start, and by an extension without a
    requested duration."""

    # Maintenance scheduler (Day 16): ``python -m backend.agent_gateway.maintenance --loop``
    # runs the health and lease-recovery pass every interval.
    maintenance_interval_seconds: int = Field(default=30, ge=5, le=3600)
    """Time between the start of one maintenance pass and the next."""
    maintenance_recovery_batch_limit: int = Field(default=100, ge=1, le=1000)
    """Tasks recovered per batch (one transaction per task)."""
    maintenance_max_batches_per_pass: int = Field(default=10, ge=1, le=100)
    """Full batches drained in one pass before waiting for the next."""
    maintenance_max_backoff_seconds: int = Field(default=300, ge=5, le=3600)
    """Upper bound of the wait after consecutive failed passes."""

    # Service operation (Day 17).
    log_format: Literal["text", "json"] = "text"
    """Log line format of standalone Core services (the maintenance scheduler)."""
    maintenance_status_file: Path | None = None
    """Status file written by ``--loop`` and read by ``--health-check`` (its directory
    must exist). Unset: no status file."""
    maintenance_startup_timeout_seconds: int = Field(default=60, ge=0, le=600)
    """How long ``--loop`` waits for PostgreSQL at start-up before exiting with code 4."""

    @model_validator(mode="after")
    def _maintenance_backoff_bound(self) -> Self:
        if self.maintenance_max_backoff_seconds < self.maintenance_interval_seconds:
            raise ValueError("maintenance max backoff must be at least the maintenance interval")
        return self

    @model_validator(mode="after")
    def _ordered_health_thresholds(self) -> Self:
        if not (
            self.agent_heartbeat_interval_seconds
            < self.agent_inactive_after_seconds
            < self.agent_unreachable_after_seconds
        ):
            raise ValueError(
                "agent health thresholds must satisfy heartbeat interval < inactive after "
                "< unreachable after"
            )
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
