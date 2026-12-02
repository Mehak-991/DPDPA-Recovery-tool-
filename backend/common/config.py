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


@lru_cache
def get_settings() -> Settings:
    return Settings()
