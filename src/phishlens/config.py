"""Runtime configuration loaded from environment variables and an optional `.env` file."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


def _default_cache_dir() -> Path:
    return Path.home() / ".cache" / "phishlens"


class Settings(BaseSettings):
    """PhishLens settings.

    Environment variables:
      VT_API_KEY, URLHAUS_AUTH_KEY, PHISHLENS_CACHE_DIR, PHISHLENS_OFFLINE
    API keys are SecretStr so they never appear in logs / reprs.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    vt_api_key: SecretStr | None = Field(default=None, validation_alias="VT_API_KEY")
    urlhaus_auth_key: SecretStr | None = Field(default=None, validation_alias="URLHAUS_AUTH_KEY")
    cache_dir: Path = Field(
        default_factory=_default_cache_dir, validation_alias="PHISHLENS_CACHE_DIR"
    )
    offline: bool = Field(default=False, validation_alias="PHISHLENS_OFFLINE")


def get_settings() -> Settings:
    return Settings()
