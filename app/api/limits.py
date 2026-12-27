"""Abuse limits kept in memory: per-client rate and a service-wide daily budget."""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable
from datetime import datetime, timezone

MAX_TRACKED_CLIENTS = 10_000


class SlidingWindowLimiter:
    def __init__(self, limit: int, window_s: float = 60.0, clock: Callable[[], float] = time.monotonic) -> None:
        self.limit, self.window_s, self._clock = limit, window_s, clock
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str) -> bool:
        now = self._clock()
        if len(self._hits) >= MAX_TRACKED_CLIENTS:
            self._purge(now)
        q = self._hits.setdefault(key, deque())
        while q and now - q[0] >= self.window_s:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True

    def retry_after(self, key: str) -> int:
        q = self._hits.get(key)
        if not q:
            return 1
        return max(int(self.window_s - (self._clock() - q[0])) + 1, 1)

    def _purge(self, now: float) -> None:
        for k in [k for k, q in self._hits.items() if not q or now - q[-1] >= self.window_s]:
            del self._hits[k]
        if len(self._hits) >= MAX_TRACKED_CLIENTS:  # still full of active clients: drop the oldest half
            for k in list(self._hits)[: MAX_TRACKED_CLIENTS // 2]:
                del self._hits[k]


class DailyBudget:
    def __init__(self, limit: int, today: Callable[[], str] | None = None) -> None:
        self.limit = limit
        self._today = today or (lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d"))
        self._day = self._today()
        self._used = 0

    def take(self) -> bool:
        day = self._today()
        if day != self._day:
            self._day, self._used = day, 0
        if self._used >= self.limit:
            return False
        self._used += 1
        return True

    def refund(self) -> None:
        self._used = max(self._used - 1, 0)
