"""Enrichment pipeline: IOCs → (cache | rate limit | provider) → IntelResults.

IOCs are processed in priority order, so when the lookup cap or the wait budget runs out it
is always the least important ones that are skipped. Nothing here raises for network,
quota or key problems: they become ``error`` / ``skipped`` results plus a note.

An :class:`IntelSession` (providers, cache, token buckets, daily budget, wait budget) can be
shared by every email of a batch, so quotas are respected across the whole run.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass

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
from phishlens.scoring.weights import IntelThresholds

log = logging.getLogger(__name__)

DEFAULT_MAX_LOOKUPS = 20
DEFAULT_INTEL_WAIT = 60.0
NO_KEYS_NOTE = "Intel skipped: no API keys configured (see .env.example)"
OFFLINE_NOTE = "Intel skipped: offline mode (no network calls made)"
WAIT_NOTE = "Some lookups were skipped: the --intel-wait budget ({wait:.0f}s) ran out."

Progress = Callable[[int, int, str], None]  # (done, total, label)


def build_providers(
    settings: Settings,
    *,
    use_vt: bool = True,
    use_urlhaus: bool = True,
    use_malwarebazaar: bool = True,
    thresholds: IntelThresholds | None = None,
) -> list[IntelProvider]:
    """Providers that have a key configured (and are not switched off by a CLI flag)."""
    providers: list[IntelProvider] = []
    if use_vt and settings.vt_api_key is not None:
        providers.append(VirusTotal(settings.vt_api_key, thresholds=thresholds))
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


class IntelSession:
    """Everything that must be shared across the emails of one run."""

    def __init__(
        self,
        providers: list[IntelProvider],
        cache: IntelCache,
        *,
        intel_wait: float = DEFAULT_INTEL_WAIT,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        refresh: bool = False,
        notes: list[str] | None = None,
        owns_cache: bool = False,
    ) -> None:
        self.providers = providers
        self.cache = cache
        self.wait = WaitBudget(intel_wait)
        self.intel_wait = intel_wait
        self.refresh = refresh
        self.notes: list[str] = notes if notes is not None else []
        self.disabled: set[str] = set()
        self.owns_cache = owns_cache
        self.limits: dict[str, _Limits] = {}
        for p in providers:
            daily = DailyBudget(cache, p.name, p.daily_limit) if p.daily_limit else None
            self.limits[p.name] = _Limits(
                TokenBucket(p.per_minute, clock=clock, sleep=sleep), daily
            )

    def note(self, message: str) -> None:
        if message not in self.notes:
            self.notes.append(message)

    def lookup(self, provider: IntelProvider, ioc: IOC) -> IntelResult:
        if provider.name in self.disabled:
            return _skip(provider.name, ioc, "provider disabled (key rejected)")
        if not self.refresh:  # --refresh: skip cache reads, still write fresh results
            cached = self.cache.get(provider.name, ioc)
            if cached is not None:
                return cached
        limits = self.limits[provider.name]
        if limits.daily is not None and not limits.daily.available():
            return _skip(provider.name, ioc, "daily budget exhausted")
        if not limits.bucket.acquire(self.wait):
            self.note(WAIT_NOTE.format(wait=self.intel_wait))
            return _skip(provider.name, ioc, "rate limit budget")
        if limits.daily is not None:
            limits.daily.consume()
        try:
            result = provider.lookup(ioc)
        except ProviderAuthError as exc:
            self.disabled.add(provider.name)
            self.note(str(exc))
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

    def close(self) -> None:
        if self.owns_cache:
            self.cache.close()


def open_session(
    settings: Settings,
    *,
    offline: bool = False,
    providers: list[IntelProvider] | None = None,
    use_vt: bool = True,
    use_urlhaus: bool = True,
    use_malwarebazaar: bool = True,
    thresholds: IntelThresholds | None = None,
    intel_wait: float = DEFAULT_INTEL_WAIT,
    refresh: bool = False,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    notes: list[str] | None = None,
) -> IntelSession | None:
    """A session for this run, or None (with a note) when offline or no key is configured."""
    notes = notes if notes is not None else []
    if offline or settings.offline:
        notes.append(OFFLINE_NOTE)
        return None
    if providers is None:
        providers = build_providers(
            settings,
            use_vt=use_vt,
            use_urlhaus=use_urlhaus,
            use_malwarebazaar=use_malwarebazaar,
            thresholds=thresholds,
        )
    if not providers:
        notes.append(NO_KEYS_NOTE)
        return None
    cache = IntelCache(settings.cache_dir / "intel.db", clock=clock, ttls=settings.intel_ttls())
    return IntelSession(
        providers,
        cache,
        intel_wait=intel_wait,
        clock=clock,
        sleep=sleep,
        refresh=refresh,
        notes=notes,
        owns_cache=True,
    )


def enrich_with(
    session: IntelSession,
    email: ParsedEmail,
    findings: list[Finding],
    *,
    ctx: DetectorContext | None = None,
    max_lookups: int = DEFAULT_MAX_LOOKUPS,
    progress: Progress | None = None,
) -> list[IntelResult]:
    """Look up one email's IOCs with a (possibly shared) session."""
    selection = select_iocs(email, findings, ctx or load_context())
    results = [_skip("phishlens", ioc, "allowlisted") for ioc in selection.allowlisted]
    lookups = selection.lookups[: max(0, max_lookups)]
    results.extend(
        _skip("phishlens", ioc, f"max lookups ({max_lookups}) reached")
        for ioc in selection.lookups[len(lookups) :]
    )
    for done, ioc in enumerate(lookups):
        if progress:
            progress(done, len(lookups), f"{ioc.type} ({ioc.origin})")
        for provider in session.providers:
            if ioc.type in provider.supports:
                results.append(session.lookup(provider, ioc))
    if progress:
        progress(len(lookups), len(lookups), "done")
    order = {name: i for i, name in enumerate(["phishlens", *(p.name for p in session.providers)])}
    results.sort(key=lambda r: (r.ioc.priority, r.ioc.type, r.ioc.value, order.get(r.provider, 9)))
    return results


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
    refresh: bool = False,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    notes: list[str] | None = None,
    progress: Progress | None = None,
) -> list[IntelResult]:
    """One-shot enrichment of a single email (opens and closes its own session)."""
    notes = notes if notes is not None else []
    if offline or settings.offline:
        notes.append(OFFLINE_NOTE)
        return []
    if cache is not None and providers:
        session: IntelSession | None = IntelSession(
            providers, cache, intel_wait=intel_wait, clock=clock, sleep=sleep, refresh=refresh,
            notes=notes,
        )  # fmt: skip
    else:
        session = open_session(
            settings, providers=providers, intel_wait=intel_wait, refresh=refresh,
            clock=clock, sleep=sleep, notes=notes,
        )  # fmt: skip
    if session is None:
        return []
    try:
        return enrich_with(session, email, findings, ctx=ctx, max_lookups=max_lookups,
                           progress=progress)  # fmt: skip
    finally:
        session.close()
