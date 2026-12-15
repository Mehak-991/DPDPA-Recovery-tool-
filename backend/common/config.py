"""Application settings loaded from environment variables / a local .env file.

No credentials are defined here: connection strings must come from the environment.
"""

from functools import lru_cache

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


@lru_cache
def get_settings() -> Settings:
    return Settings()
