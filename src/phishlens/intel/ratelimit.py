"""Token-bucket rate limiting, a per-run wait budget, and the persisted daily budget.

Clock and sleep are injectable so tests never really sleep.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

from phishlens.intel.cache import IntelCache


@dataclass
class WaitBudget:
    """Total seconds a run may spend waiting for rate-limit tokens (``--intel-wait``)."""

    remaining: float

    def spend(self, seconds: float) -> None:
        self.remaining = max(0.0, self.remaining - seconds)


class TokenBucket:
    def __init__(
        self,
        per_minute: float,
        *,
        capacity: float | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if per_minute <= 0:
            raise ValueError("per_minute must be positive")
        self.rate = per_minute / 60.0  # tokens per second
        self.capacity = capacity if capacity is not None else per_minute
        self.tokens = self.capacity
        self.clock = clock
        self.sleep = sleep
        self._last = clock()

    def _refill(self) -> None:
        now = self.clock()
        self.tokens = min(self.capacity, self.tokens + (now - self._last) * self.rate)
        self._last = now

    def wait_time(self) -> float:
        """Seconds until a token is available (0 when one is available now)."""
        self._refill()
        return 0.0 if self.tokens >= 1 else (1 - self.tokens) / self.rate

    def acquire(self, budget: WaitBudget) -> bool:
        """Take a token, waiting if the wait budget allows it. False = would exceed budget."""
        needed = self.wait_time()
        if needed > 0:
            if needed > budget.remaining:
                return False
            self.sleep(needed)
            budget.spend(needed)
            self._refill()
            self.tokens = max(self.tokens, 1.0)  # a fake / coarse clock may lag the sleep
        self.tokens -= 1
        return True


class DailyBudget:
    """Requests per UTC day, persisted in the intel cache DB (VirusTotal: 500/day)."""

    def __init__(self, cache: IntelCache, provider: str, limit: int) -> None:
        self.cache = cache
        self.provider = provider
        self.limit = limit

    def used(self) -> int:
        return self.cache.budget_used(self.provider)

    def available(self) -> bool:
        return self.used() < self.limit

    def consume(self) -> int:
        return self.cache.add_budget(self.provider)
