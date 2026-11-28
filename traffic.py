"""Real byte accounting for the policy daemon.

Counts bytes that actually passed through `StreamReader`/`StreamWriter`, never
API request counts. Directions follow the architecture section 4.2:

    bytes_in  = client -> engine   (what the user uploads)
    bytes_out = engine -> client   (what the user downloads)

Rows are aggregated into 5-minute windows (architecture section 3.2, migration
002) so a busy proxy writes a bounded number of rows. The window is aligned to
the wall clock, not to connection start, so rollups stay comparable.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

WINDOW_SECONDS = 300


@dataclass(frozen=True)
class TrafficRecord:
    user_id: int
    proxy_id: int | None
    bytes_in: int
    bytes_out: int
    window_start: float
    window_end: float


class TrafficAccumulator:
    """Single-event-loop, in-memory aggregator. Not thread safe by design."""

    def __init__(self, window_seconds: int = WINDOW_SECONDS, clock: Callable[[], float] = time.time):
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.window_seconds = window_seconds
        self._clock = clock
        self._rows: dict[tuple[int, int | None, int], list[int]] = {}

    def _window(self, now: float) -> int:
        return int(now // self.window_seconds) * self.window_seconds

    def add(
        self,
        user_id: int,
        proxy_id: int | None,
        bytes_in: int,
        bytes_out: int,
        *,
        now: float | None = None,
    ) -> None:
        if bytes_in < 0 or bytes_out < 0:
            raise ValueError("byte counts must be non-negative")
        if not bytes_in and not bytes_out:
            return
        now = self._clock() if now is None else now
        key = (user_id, proxy_id, self._window(now))
        row = self._rows.get(key)
        if row is None:
            row = [0, 0]
            self._rows[key] = row
        row[0] += bytes_in
        row[1] += bytes_out

    def live_bytes(self) -> dict[int, int]:
        """Per-user totals of not-yet-flushed traffic, for quota checks."""
        out: dict[int, int] = {}
        for (user_id, _pid, _w), (bi, bo) in self._rows.items():
            out[user_id] = out.get(user_id, 0) + bi + bo
        return out

    def collect(self, *, now: float | None = None, force: bool = False) -> list[TrafficRecord]:
        """Return records to persist.

        Closed windows are always returned. With `force=True` the current window
        is returned too (used on shutdown and on the 60s flush), keeping the DB
        close enough to reality for the quota worker.
        """
        now = self._clock() if now is None else now
        current = self._window(now)
        out: list[TrafficRecord] = []
        for key in list(self._rows):
            user_id, proxy_id, window_start = key
            if not force and window_start >= current:
                continue
            bi, bo = self._rows.pop(key)
            out.append(
                TrafficRecord(
                    user_id=user_id,
                    proxy_id=proxy_id,
                    bytes_in=bi,
                    bytes_out=bo,
                    window_start=float(window_start),
                    window_end=float(window_start + self.window_seconds),
                )
            )
        out.sort(key=lambda r: (r.user_id, r.window_start))
        return out

    def total_pending(self) -> int:
        return sum(bi + bo for bi, bo in self._rows.values())

    def __len__(self) -> int:
        return len(self._rows)
