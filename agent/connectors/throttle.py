"""Query rate limit per source (Day 25): the scanner must not load a client's database.

Every statement sent through a throttled engine first waits for its turn, so a source sees
at most ``queries_per_second``, evenly spaced, without bursts. The limit covers all tasks an
agent runs against that source, because the caller keeps one throttle per source.

Not counted: the few statements the driver itself runs while connecting, and transaction
control (``BEGIN``, ``ROLLBACK``). How many connections are open at once needs no limit
here: an agent runs one task at a time on one connection, and the Core allows one open scan
per source.
"""

import math
import threading
import time
from collections.abc import Callable
from typing import Any, Final

from sqlalchemy import Engine, event

DEFAULT_QUERIES_PER_SECOND: Final = 5.0
MIN_QUERIES_PER_SECOND: Final = 0.1
MAX_QUERIES_PER_SECOND: Final = 100.0


def valid_rate(value: object) -> bool:
    return (
        isinstance(value, int | float)
        and not isinstance(value, bool)
        and math.isfinite(value)
        and MIN_QUERIES_PER_SECOND <= value <= MAX_QUERIES_PER_SECOND
    )


class QueryThrottle:
    """Thread-safe. Statements are spaced at least ``1 / queries_per_second`` apart."""

    def __init__(
        self,
        queries_per_second: float = DEFAULT_QUERIES_PER_SECOND,
        *,
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not valid_rate(queries_per_second):
            raise ValueError(
                f"queries_per_second must be between {MIN_QUERIES_PER_SECOND} and "
                f"{MAX_QUERIES_PER_SECOND}"
            )
        self.queries_per_second = float(queries_per_second)
        self._interval = 1.0 / self.queries_per_second
        self._monotonic = monotonic
        self._sleep = sleep
        self._lock = threading.Lock()
        self._next = -math.inf

    def acquire(self) -> None:
        """Wait until the next statement may be sent."""
        with self._lock:  # reserve a slot; the wait itself does not hold the lock
            now = self._monotonic()
            slot = max(now, self._next)
            self._next = slot + self._interval
        if slot > now:
            self._sleep(slot - now)

    def attach(self, engine: Engine) -> None:
        """Make every statement of ``engine`` wait for its turn."""

        def wait(*_: Any) -> None:
            self.acquire()

        event.listen(engine, "before_cursor_execute", wait)
