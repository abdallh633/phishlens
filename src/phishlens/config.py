"""Runtime configuration loaded from environment variables and an optional `.env` file."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import AliasChoices, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _default_cache_dir() -> Path:
    return Path.home() / ".cache" / "phishlens"


class Settings(BaseSettings):
    """PhishLens settings.

    Environment variables:
      VT_API_KEY, URLHAUS_AUTH_KEY (abuse.ch Auth-Key, also used for MalwareBazaar; the alias
      ABUSECH_AUTH_KEY works too), PHISHLENS_CACHE_DIR, PHISHLENS_OFFLINE
    API keys are SecretStr so they never appear in logs / reprs. A blank key (``VT_API_KEY=``
    as in .env.example) counts as "not configured".
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    vt_api_key: SecretStr | None = Field(default=None, validation_alias="VT_API_KEY")
    urlhaus_auth_key: SecretStr | None = Field(
        default=None, validation_alias=AliasChoices("URLHAUS_AUTH_KEY", "ABUSECH_AUTH_KEY")
    )
    cache_dir: Path = Field(
        default_factory=_default_cache_dir, validation_alias="PHISHLENS_CACHE_DIR"
    )
    offline: bool = Field(default=False, validation_alias="PHISHLENS_OFFLINE")
    # Intel cache TTLs in seconds (fresh phishing URLs reach the feeds fast, hence 1 h unknown).
    ttl_malicious: int = Field(default=24 * 3600, ge=0, validation_alias="PHISHLENS_TTL_MALICIOUS")
    ttl_clean: int = Field(default=6 * 3600, ge=0, validation_alias="PHISHLENS_TTL_CLEAN")
    ttl_unknown: int = Field(default=3600, ge=0, validation_alias="PHISHLENS_TTL_UNKNOWN")

    def intel_ttls(self) -> dict[str, int]:
        return {
            "malicious": self.ttl_malicious,
            "suspicious": self.ttl_malicious,
            "clean": self.ttl_clean,
            "unknown": self.ttl_unknown,
        }

    @field_validator("vt_api_key", "urlhaus_auth_key", mode="before")
    @classmethod
    def _blank_is_none(cls, value: Any) -> Any:
        if value is None:
            return None
        raw = value.get_secret_value() if isinstance(value, SecretStr) else str(value)
        return raw.strip() or None

    @field_validator("cache_dir", mode="after")
    @classmethod
    def _expand_home(cls, value: Path) -> Path:
        return value.expanduser()


def get_settings() -> Settings:
    return Settings()
