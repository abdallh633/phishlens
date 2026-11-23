"""Intel provider protocol and the errors the HTTP layer raises.

SAFETY (PLAN §2): providers only *look up* IOCs by value. They never submit URLs for scanning
and never upload file content: only URLs, domains, IPs and SHA-256 hashes leave the machine.
"""

from __future__ import annotations

from typing import Protocol

from phishlens.models import IOC, IntelResult, IOCType


class IntelProvider(Protocol):
    name: str
    supports: frozenset[IOCType]
    per_minute: float  # token-bucket rate
    daily_limit: int | None  # persisted daily budget (None = unlimited)

    def lookup(self, ioc: IOC) -> IntelResult: ...


class IntelError(Exception):
    """Base class. Messages are safe to show: they never contain API keys."""


class ProviderAuthError(IntelError):
    """401/403: the key was rejected. The provider is disabled for the rest of the run."""


class RateLimitedError(IntelError):
    """429 that could not be waited out (no / too long Retry-After)."""


class ProviderError(IntelError):
    """Network failure, 5xx after retries, or an unexpected response."""
