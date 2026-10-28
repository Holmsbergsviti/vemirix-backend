"""
Failed sign-in limiting.

Purpose:
- Stops password guessing against one account: after too many failed
  password sign-ins for an email, further attempts get 429 for a while.

Keyed on the email, not the client address: the API runs behind the host's
proxy without forwarded-header trust, so every request shares one address.
Counts live in process memory, so each API worker keeps its own; with N
workers an attacker gets N times the budget, which still turns millions of
guesses into dozens.
"""
from __future__ import annotations

import time
from collections import deque
from threading import Lock

from app.core.errors import RateLimitError


class FailureLimiter:
    def __init__(self, max_failures: int, window_seconds: float) -> None:
        self.max_failures = max_failures
        self.window = window_seconds
        self._failures: dict[str, deque[float]] = {}
        self._lock = Lock()

    def _recent(self, key: str, now: float) -> deque[float]:
        times = self._failures.get(key)
        if times is None:
            return deque()
        while times and times[0] <= now - self.window:
            times.popleft()
        if not times:
            self._failures.pop(key, None)
        return times

    def check(self, key: str) -> None:
        """Raise RateLimitError if `key` has used up its failures."""
        now = time.monotonic()
        with self._lock:
            times = self._recent(key, now)
            if len(times) >= self.max_failures:
                retry_after = int(times[0] + self.window - now) + 1
                raise RateLimitError(
                    "Too many failed sign-in attempts. Try again in a few minutes.",
                    detail={"retry_after_seconds": retry_after},
                )

    def fail(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._recent(key, now)
            self._failures.setdefault(key, deque()).append(now)
            # Bound memory against a flood of distinct keys.
            if len(self._failures) > 50_000:
                self._failures.clear()

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


login_limiter = FailureLimiter(max_failures=10, window_seconds=15 * 60)
