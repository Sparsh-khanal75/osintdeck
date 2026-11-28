"""Runtime configuration loaded from environment variables (prefix ``OSINTDECK_``)."""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings.

    Every value can be overridden with an environment variable, e.g.
    ``OSINTDECK_HTTP_TIMEOUT=5`` or ``OSINTDECK_VIRUSTOTAL_API_KEY=...``.
    A local ``.env`` file is also read if present.
    """

    model_config = SettingsConfigDict(env_prefix="OSINTDECK_", env_file=".env", extra="ignore")

    # Networking
    http_timeout: float = 10.0
    module_timeout: float = 30.0
    max_concurrency: int = 6
    user_agent: str = "OSINTdeck/1.0 (+https://github.com/Sparsh-khanal75/osintdeck)"
    max_body_bytes: int = 512 * 1024

    # Safety
    allow_private_targets: bool = False
    max_upload_mb: int = 15

    # Caching / abuse protection
    cache_ttl: int = 600
    cache_size: int = 2048
    rate_limit_per_minute: int = 60

    # Optional third-party API keys (modules needing them are disabled when unset)
    virustotal_api_key: str | None = None
    abuseipdb_api_key: str | None = None


@lru_cache
def get_settings() -> Settings:
    """Return a cached settings instance."""
    return Settings()
