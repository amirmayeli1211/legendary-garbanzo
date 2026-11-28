"""In-process rate limiter — single Railway instance, 5 failures / 15 min per IP."""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class RateLimiter:
    def __init__(self, max_failures: int = 5, window_seconds: int = 900,
                 api_max: int = 100, api_window: int = 60) -> None:
        self.max_failures = max_failures
        self.window = window_seconds
        self.api_max = api_max
        self.api_window = api_window
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self._requests: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, bucket: deque[float], now: float, window: int) -> None:
        while bucket and bucket[0] <= now - window:
            bucket.popleft()

    def check_api(self, ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            bucket = self._requests[ip]
            self._prune(bucket, now, self.api_window)
            if len(bucket) >= self.api_max:
                return False
            bucket.append(now)
            return True

    def check_login(self, ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            bucket = self._failures[ip]
            self._prune(bucket, now, self.window)
            return len(bucket) < self.max_failures

    def record_failure(self, ip: str) -> None:
        with self._lock:
            self._failures[ip].append(time.monotonic())

    def reset_failures(self, ip: str) -> None:
        with self._lock:
            self._failures.pop(ip, None)
