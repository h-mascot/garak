"""Per-key rolling 60-second rate limiter with integer Retry-After."""

from __future__ import annotations

import math
import threading
from collections import deque

from garak.clock import Clock, SystemClock


class SlidingWindowRateLimiter:
    """Enforces max_requests per key in a rolling window_seconds monotonic window."""

    def __init__(
        self,
        *,
        max_requests: int = 60,
        window_seconds: float = 60.0,
        clock: Clock | None = None,
    ) -> None:
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._clock = clock or SystemClock()
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}
        self._last_prune: float = self._clock.monotonic()

    def _prune_stale_locked(self, now: float) -> None:
        """Evict buckets whose newest entry is outside the rolling window."""
        stale_keys = [
            k
            for k, q in self._buckets.items()
            if not q or (now - q[-1]) >= self._window_seconds
        ]
        for k in stale_keys:
            del self._buckets[k]
        self._last_prune = now

    def check_and_record(self, key_id: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        with self._lock:
            now = self._clock.monotonic()
            if (
                len(self._buckets) > 256
                and (now - self._last_prune) >= self._window_seconds
            ):
                self._prune_stale_locked(now)
            q = self._buckets.get(key_id)
            if q is None:
                q = deque()
                self._buckets[key_id] = q
            while q and (now - q[0]) >= self._window_seconds:
                q.popleft()
            if len(q) >= self._max_requests:
                wait = self._window_seconds - (now - q[0])
                retry_after = max(1, int(math.ceil(wait)))
                return False, retry_after
            q.append(now)
            return True, 0
