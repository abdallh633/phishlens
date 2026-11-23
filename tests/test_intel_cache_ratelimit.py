from __future__ import annotations

from pathlib import Path

import pytest

from phishlens.intel.cache import TTL_SECONDS, IntelCache, utc_day
from phishlens.intel.ratelimit import DailyBudget, TokenBucket, WaitBudget
from phishlens.models import IOC, IntelResult
from tests.conftest import FakeClock

IOC_A = IOC("domain", "evil.example", "from", 5)


def _result(status: str, provider: str = "virustotal") -> IntelResult:
    return IntelResult(provider, IOC_A, status, malicious=4, total=90, detail="4/90 engines",  # type: ignore[arg-type]
                       permalink="https://vt/gui/x", raw={"k": 1})  # fmt: skip


# ------------------------------------------------------------------ cache


def test_cache_round_trip_uses_current_ioc(clock: FakeClock) -> None:
    cache = IntelCache(":memory:", clock=clock)
    assert cache.put(_result("malicious"))
    other_origin = IOC("domain", "evil.example", "reply_to", 5)
    hit = cache.get("virustotal", other_origin)
    assert hit is not None and hit.cached and hit.ioc == other_origin
    assert (hit.status, hit.malicious, hit.total, hit.detail) == (
        "malicious",
        4,
        90,
        "4/90 engines",
    )
    assert hit.permalink == "https://vt/gui/x" and hit.raw == {"k": 1}
    assert cache.get("urlhaus", IOC_A) is None  # keyed per provider


@pytest.mark.parametrize(
    ("status", "ttl"), [("malicious", 86400), ("suspicious", 86400), ("clean", 21600),
                        ("unknown", 21600)]
)  # fmt: skip
def test_cache_ttls(clock: FakeClock, status: str, ttl: int) -> None:
    assert TTL_SECONDS[status] == ttl
    cache = IntelCache(":memory:", clock=clock)
    cache.put(_result(status))
    clock.advance(ttl - 1)
    assert cache.get("virustotal", IOC_A) is not None
    clock.advance(1)
    assert cache.get("virustotal", IOC_A) is None
    assert cache.stats() == {}


@pytest.mark.parametrize("status", ["error", "skipped"])
def test_errors_and_skips_are_never_cached(clock: FakeClock, status: str) -> None:
    cache = IntelCache(":memory:", clock=clock)
    assert cache.put(_result(status)) is False
    assert cache.get("virustotal", IOC_A) is None


def test_cache_stats_and_clear(clock: FakeClock, tmp_path: Path) -> None:
    cache = IntelCache(tmp_path / "sub" / "intel.db", clock=clock)
    cache.put(_result("clean"))
    cache.put(_result("malicious", provider="urlhaus"))
    cache.add_budget("virustotal")
    assert cache.stats() == {"urlhaus": 1, "virustotal": 1}
    assert cache.clear() == 2
    assert cache.stats() == {}
    assert cache.budget_used("virustotal") == 1  # quota record survives a clear
    cache.close()


# ------------------------------------------------------------------ token bucket


def test_bucket_starts_full_then_waits(clock: FakeClock) -> None:
    bucket = TokenBucket(4, clock=clock, sleep=clock.sleep)
    budget = WaitBudget(100)
    assert all(bucket.acquire(budget) for _ in range(4))
    assert clock.sleeps == []
    assert bucket.acquire(budget)  # 5th: waits one refill interval (15 s at 4/min)
    assert clock.sleeps == [pytest.approx(15.0)]
    assert budget.remaining == pytest.approx(85.0)


def test_bucket_refills_over_time(clock: FakeClock) -> None:
    bucket = TokenBucket(60, clock=clock, sleep=clock.sleep)
    budget = WaitBudget(0)
    for _ in range(60):
        assert bucket.acquire(budget)
    assert not bucket.acquire(budget)  # empty, no wait allowed
    clock.advance(1.0)  # 1 token per second at 60/min
    assert bucket.acquire(budget)
    assert clock.sleeps == []


def test_bucket_refuses_when_wait_exceeds_budget(clock: FakeClock) -> None:
    bucket = TokenBucket(4, clock=clock, sleep=clock.sleep)
    budget = WaitBudget(10)
    for _ in range(4):
        bucket.acquire(budget)
    assert not bucket.acquire(budget)  # needs 15 s > 10 s left
    assert clock.sleeps == [] and budget.remaining == 10


def test_bucket_rejects_bad_rate() -> None:
    with pytest.raises(ValueError):
        TokenBucket(0)


def test_wait_budget_never_negative() -> None:
    budget = WaitBudget(5)
    budget.spend(9)
    assert budget.remaining == 0


# ------------------------------------------------------------------ daily budget


def test_daily_budget_persists_across_runs(clock: FakeClock, tmp_path: Path) -> None:
    path = tmp_path / "intel.db"
    first = IntelCache(path, clock=clock)
    budget = DailyBudget(first, "virustotal", limit=2)
    assert budget.available()
    budget.consume()
    budget.consume()
    assert not budget.available()
    first.close()

    reopened = DailyBudget(IntelCache(path, clock=clock), "virustotal", limit=2)
    assert reopened.used() == 2 and not reopened.available()
    clock.advance(24 * 3600)  # next UTC day
    assert reopened.used() == 0 and reopened.available()


def test_utc_day() -> None:
    assert utc_day(0) == "1970-01-01"
