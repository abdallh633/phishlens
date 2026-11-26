"""sqlite cache of intel results plus the persisted per-provider daily budget.

Key: (provider, ioc_type, ioc_value). Default TTL: malicious/suspicious 24 h, clean 6 h,
unknown 1 h (configurable via Settings / PHISHLENS_TTL_*).
``error`` and ``skipped`` results are never cached. The clock is injectable for tests.
"""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from phishlens.models import IOC, IntelResult, IntelStatus

TTL_SECONDS: dict[str, int] = {
    "malicious": 24 * 3600,
    "suspicious": 24 * 3600,
    "clean": 6 * 3600,
    "unknown": 3600,
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS intel (
    provider   TEXT NOT NULL,
    ioc_type   TEXT NOT NULL,
    ioc_value  TEXT NOT NULL,
    status     TEXT NOT NULL,
    payload    TEXT NOT NULL,
    stored_at  REAL NOT NULL,
    expires_at REAL NOT NULL,
    PRIMARY KEY (provider, ioc_type, ioc_value)
);
CREATE TABLE IF NOT EXISTS budget (
    provider TEXT NOT NULL,
    day      TEXT NOT NULL,
    used     INTEGER NOT NULL,
    PRIMARY KEY (provider, day)
);
"""


def utc_day(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, UTC).date().isoformat()


class IntelCache:
    def __init__(
        self,
        path: Path | str,
        clock: Callable[[], float] = time.time,
        ttls: dict[str, int] | None = None,
    ) -> None:
        self.ttls = dict(TTL_SECONDS if ttls is None else ttls)
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.clock = clock
        self._db = sqlite3.connect(str(path))
        self._db.executescript(_SCHEMA)

    # ---------------------------------------------------------------- results

    def get(self, provider: str, ioc: IOC) -> IntelResult | None:
        row = self._db.execute(
            "SELECT status, payload, expires_at FROM intel "
            "WHERE provider = ? AND ioc_type = ? AND ioc_value = ?",
            (provider, ioc.type, ioc.value),
        ).fetchone()
        if row is None:
            return None
        status, payload, expires_at = row
        if expires_at <= self.clock():
            self._db.execute(
                "DELETE FROM intel WHERE provider = ? AND ioc_type = ? AND ioc_value = ?",
                (provider, ioc.type, ioc.value),
            )
            self._db.commit()
            return None
        data = json.loads(payload)
        status_value: IntelStatus = status
        return IntelResult(
            provider=provider,
            ioc=ioc,  # the *current* email's IOC (origin / priority), not the cached one
            status=status_value,
            malicious=int(data.get("malicious", 0)),
            suspicious=int(data.get("suspicious", 0)),
            total=int(data.get("total", 0)),
            detail=str(data.get("detail", "")),
            permalink=data.get("permalink"),
            cached=True,
            raw=dict(data.get("raw", {})),
        )

    def put(self, result: IntelResult) -> bool:
        """Store a result; returns False for statuses that are never cached."""
        ttl = self.ttls.get(result.status)
        if ttl is None:
            return False
        now = self.clock()
        payload = json.dumps(
            {
                "malicious": result.malicious,
                "suspicious": result.suspicious,
                "total": result.total,
                "detail": result.detail,
                "permalink": result.permalink,
                "raw": result.raw,
            }
        )
        self._db.execute(
            "INSERT OR REPLACE INTO intel VALUES (?, ?, ?, ?, ?, ?, ?)",
            (result.provider, result.ioc.type, result.ioc.value, result.status, payload, now,
             now + ttl),
        )  # fmt: skip
        self._db.commit()
        return True

    def stats(self) -> dict[str, int]:
        """Live (unexpired) entries per provider."""
        rows = self._db.execute(
            "SELECT provider, COUNT(*) FROM intel WHERE expires_at > ? GROUP BY provider "
            "ORDER BY provider",
            (self.clock(),),
        ).fetchall()
        return {str(p): int(n) for p, n in rows}

    def clear(self) -> int:
        """Delete every cached result (the daily budget record is kept: it mirrors quota)."""
        count = int(self._db.execute("SELECT COUNT(*) FROM intel").fetchone()[0])
        self._db.execute("DELETE FROM intel")
        self._db.commit()
        return count

    # ---------------------------------------------------------------- daily budget

    def budget_used(self, provider: str, day: str | None = None) -> int:
        row = self._db.execute(
            "SELECT used FROM budget WHERE provider = ? AND day = ?",
            (provider, day or utc_day(self.clock())),
        ).fetchone()
        return int(row[0]) if row else 0

    def add_budget(self, provider: str, n: int = 1) -> int:
        day = utc_day(self.clock())
        self._db.execute(
            "INSERT INTO budget VALUES (?, ?, ?) "
            "ON CONFLICT(provider, day) DO UPDATE SET used = used + excluded.used",
            (provider, day, n),
        )
        self._db.commit()
        return self.budget_used(provider, day)

    def close(self) -> None:
        self._db.close()
