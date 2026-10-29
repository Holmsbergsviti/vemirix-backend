"""
Rate limiting, in process memory.

Purpose:
- Stops password guessing against one account: after too many failed
  password sign-ins for an email, further attempts get 429 for a while.
- Caps how fast one API key can call the agent surface, so a looping agent
  or a leaked key cannot flood the API or the database.

Keyed on the email, not the client address: the API runs behind the host's
proxy without forwarded-header trust, so every request shares one address.
Counts live in process memory, so each API worker keeps its own; with N
workers an attacker gets N times the budget, which still turns millions of
guesses into dozens.
"""
from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable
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


class TokenBucket:
    """
    Per-key token bucket: `per_minute` requests a minute on average, bursts up
    to `per_minute` at once. The rate is read on every call so a settings
    change (or a test) takes effect without rebuilding the limiter.
    """

    def __init__(self, per_minute: Callable[[], int], what: str) -> None:
        self._per_minute = per_minute
        self._what = what
        # key -> (tokens left, monotonic time of last refill)
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = Lock()

    def take(self, key: str, cost: int = 1) -> None:
        """Spend `cost` tokens for `key`, or raise RateLimitError and spend none."""
        rate = self._per_minute()
        if rate <= 0:
            return
        capacity = float(rate)
        per_second = rate / 60.0
        # A batch bigger than the bucket costs a full bucket, not a refusal forever.
        cost = max(1, min(cost, rate))
        now = time.monotonic()
        with self._lock:
            tokens, last = self._buckets.get(key, (capacity, now))
            tokens = min(capacity, tokens + (now - last) * per_second)
            if tokens < cost:
                self._buckets[key] = (tokens, now)
                retry_after = int((cost - tokens) / per_second) + 1
                raise RateLimitError(
                    f"Too many requests for this {self._what}: the limit is {rate} a minute. "
                    f"Wait {retry_after} seconds and try again.",
                    detail={"retry_after_seconds": retry_after, "limit_per_minute": rate},
                )
            self._buckets[key] = (tokens - cost, now)
            if len(self._buckets) > 50_000:
                # Bound memory; a full bucket is the same as no entry.
                self._buckets = {k: v for k, v in self._buckets.items() if v[0] < capacity}

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


login_limiter = FailureLimiter(max_failures=10, window_seconds=15 * 60)


def _agent_rate() -> int:
    from app.core.config import settings
    return settings.agent_rate_limit_per_minute


agent_limiter = TokenBucket(_agent_rate, "API key")
