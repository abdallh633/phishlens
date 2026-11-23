"""Enrichment pipeline: IOCs → (cache | rate limit | provider) → IntelResults.

IOCs are processed in priority order, so when the lookup cap or the wait budget runs out it
is always the least important ones that are skipped. Nothing here raises for network,
quota or key problems: they become ``error`` / ``skipped`` results plus a note.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from phishlens.config import Settings
from phishlens.detectors.base import DetectorContext, load_context
from phishlens.intel.base import IntelProvider, ProviderAuthError, ProviderError, RateLimitedError
from phishlens.intel.cache import IntelCache
from phishlens.intel.iocs import select_iocs
from phishlens.intel.malwarebazaar import MalwareBazaar
from phishlens.intel.ratelimit import DailyBudget, TokenBucket, WaitBudget
from phishlens.intel.urlhaus import URLhaus
from phishlens.intel.virustotal import VirusTotal
from phishlens.models import IOC, Finding, IntelResult, ParsedEmail

log = logging.getLogger(__name__)

DEFAULT_MAX_LOOKUPS = 20
DEFAULT_INTEL_WAIT = 60.0
NO_KEYS_NOTE = "Intel skipped: no API keys configured (see .env.example)"
OFFLINE_NOTE = "Intel skipped: offline mode (no network calls made)"

Progress = Callable[[int, int, str], None]  # (done, total, label)


def build_providers(
    settings: Settings,
    *,
    use_vt: bool = True,
    use_urlhaus: bool = True,
    use_malwarebazaar: bool = True,
) -> list[IntelProvider]:
    """Providers that have a key configured (and are not switched off by a CLI flag)."""
    providers: list[IntelProvider] = []
    if use_vt and settings.vt_api_key is not None:
        providers.append(VirusTotal(settings.vt_api_key))
    if settings.urlhaus_auth_key is not None:
        if use_urlhaus:
            providers.append(URLhaus(settings.urlhaus_auth_key))
        if use_malwarebazaar:
            providers.append(MalwareBazaar(settings.urlhaus_auth_key))
    return providers


def _skip(provider: str, ioc: IOC, why: str) -> IntelResult:
    return IntelResult(provider, ioc, "skipped", detail=why)


@dataclass
class _Limits:
    bucket: TokenBucket
    daily: DailyBudget | None


@dataclass
class EnrichRun:
    providers: list[IntelProvider]
    cache: IntelCache
    wait: WaitBudget
    clock: Callable[[], float]
    sleep: Callable[[float], None]
    notes: list[str]
    limits: dict[str, _Limits] = field(default_factory=dict)
    disabled: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        for p in self.providers:
            daily = DailyBudget(self.cache, p.name, p.daily_limit) if p.daily_limit else None
            bucket = TokenBucket(p.per_minute, clock=self.clock, sleep=self.sleep)
            self.limits[p.name] = _Limits(bucket, daily)

    def lookup(self, provider: IntelProvider, ioc: IOC) -> IntelResult:
        if provider.name in self.disabled:
            return _skip(provider.name, ioc, "provider disabled (key rejected)")
        cached = self.cache.get(provider.name, ioc)
        if cached is not None:
            return cached
        limits = self.limits[provider.name]
        if limits.daily is not None and not limits.daily.available():
            return _skip(provider.name, ioc, "daily budget exhausted")
        if not limits.bucket.acquire(self.wait):
            return _skip(provider.name, ioc, "rate limit budget")
        if limits.daily is not None:
            limits.daily.consume()
        try:
            result = provider.lookup(ioc)
        except ProviderAuthError as exc:
            self.disabled.add(provider.name)
            self.notes.append(str(exc))
            log.warning("%s", exc)
            return IntelResult(provider.name, ioc, "error", detail=str(exc))
        except RateLimitedError:
            return _skip(provider.name, ioc, "rate limited")
        except ProviderError as exc:
            log.info("%s lookup failed: %s", provider.name, exc)
            return IntelResult(provider.name, ioc, "error", detail=str(exc))
        except Exception as exc:  # a provider bug must not kill the analysis
            log.exception("%s lookup crashed", provider.name)
            return IntelResult(provider.name, ioc, "error", detail=type(exc).__name__)
        self.cache.put(result)
        return result


def enrich(
    email: ParsedEmail,
    findings: list[Finding],
    settings: Settings,
    providers: list[IntelProvider] | None = None,
    cache: IntelCache | None = None,
    *,
    ctx: DetectorContext | None = None,
    offline: bool = False,
    max_lookups: int = DEFAULT_MAX_LOOKUPS,
    intel_wait: float = DEFAULT_INTEL_WAIT,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    notes: list[str] | None = None,
    progress: Progress | None = None,
) -> list[IntelResult]:
    """Look up the email's IOCs with every provider that supports them, cache-first."""
    notes = notes if notes is not None else []
    if offline or settings.offline:
        notes.append(OFFLINE_NOTE)
        return []
    providers = build_providers(settings) if providers is None else providers
    if not providers:
        notes.append(NO_KEYS_NOTE)
        return []

    selection = select_iocs(email, findings, ctx or load_context())
    results = [_skip("phishlens", ioc, "allowlisted") for ioc in selection.allowlisted]
    lookups = selection.lookups[: max(0, max_lookups)]
    results.extend(
        _skip("phishlens", ioc, f"max lookups ({max_lookups}) reached")
        for ioc in selection.lookups[len(lookups) :]
    )

    own_cache = cache is None
    cache = cache or IntelCache(settings.cache_dir / "intel.db", clock=clock)
    run = EnrichRun(providers, cache, WaitBudget(intel_wait), clock, sleep, notes)
    try:
        for done, ioc in enumerate(lookups):
            if progress:
                progress(done, len(lookups), f"{ioc.type} ({ioc.origin})")
            for provider in providers:
                if ioc.type in provider.supports:
                    results.append(run.lookup(provider, ioc))
        if progress:
            progress(len(lookups), len(lookups), "done")
    finally:
        if own_cache:
            cache.close()

    if any(r.detail == "rate limit budget" for r in results):
        notes.append(
            f"Some lookups were skipped: the --intel-wait budget ({intel_wait:.0f}s) ran out."
        )
    order = {name: i for i, name in enumerate(["phishlens", *(p.name for p in providers)])}
    results.sort(key=lambda r: (r.ioc.priority, r.ioc.type, r.ioc.value, order.get(r.provider, 9)))
    return results
