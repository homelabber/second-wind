"""The speed limit for reading from Nutanix and writing second copies. Restores are never slowed down."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from datetime import datetime


def in_hours(start: str, end: str, now: str) -> bool:
    """Whether a time such as "06:30" lies between two others. The hours may pass midnight."""
    return start <= now < end if start < end else now >= start or now < end


class Throttle:
    """All transfers share one limit. Changing the settings takes effect at once."""

    def __init__(self, config: Callable[[], dict]):
        self.config = config
        self._free = 0.0  # when the connection is free again, if everything before went at the allowed speed
        self._mutex = threading.Lock()

    def rate(self) -> float:
        """Bytes per second allowed now, or 0 for no limit."""
        cfg = self.config()
        if cfg["start"] and not in_hours(cfg["start"], cfg["end"], f"{datetime.now():%H:%M}"):
            return 0
        return cfg["mbps"] * 2**20

    def __call__(self, count: int) -> None:
        """Wait as long as transferring this many bytes should take, after everyone else's."""
        rate = self.rate()
        if not rate or not count:
            return
        with self._mutex:
            start = max(self._free, time.monotonic())
            self._free = start + count / rate
        time.sleep(max(0.0, start - time.monotonic()))
