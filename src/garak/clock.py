"""Monotonic and UTC wall clocks with deterministic fake for testing."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Protocol


class Clock(Protocol):
    def monotonic(self) -> float: ...
    def utc_now(self) -> datetime: ...


class SystemClock:
    def monotonic(self) -> float:
        return time.monotonic()

    def utc_now(self) -> datetime:
        return datetime.now(timezone.utc)


class FakeClock:
    """Controllable clock for deterministic boundary and expiry testing."""

    def __init__(
        self,
        *,
        monotonic_start: float = 1000.0,
        utc_start: datetime | None = None,
    ) -> None:
        self._mono = monotonic_start
        self._utc = utc_start or datetime(2026, 11, 23, 12, 0, 0, tzinfo=timezone.utc)

    def monotonic(self) -> float:
        return self._mono

    def utc_now(self) -> datetime:
        return self._utc

    def advance(self, seconds: float) -> None:
        self._mono += seconds
        self._utc = self._utc + timedelta(seconds=seconds)

    def set_utc(self, dt: datetime) -> None:
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        self._utc = dt
