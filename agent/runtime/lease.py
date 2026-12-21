"""Lease keeper: keeps the agent's lease on a running task alive, conservatively.

The Core grants a lease on claim and start, and extends it on request (Day 14). The
keeper requests an extension every third of the lease, or more often when configured.
It tracks a *local deadline*, on the monotonic clock, that never overestimates the
real lease:

    deadline = (local time the extension request was sent) + (requested duration)

The Core sets the lease to *its* time of processing plus the duration, which is never
earlier than the moment the agent sent the request. So the local deadline is at or
before the real expiry, regardless of wall-clock differences between agent and Core.

Ownership is considered **lost**, the task's :class:`CancelToken` is set, and its
outcome must never be reported, when:

* the Core says the task is gone (404) or refuses the extension (409: expired, the task
  was cancelled with its scan, or recovered);
* the Core rejects the agent (401: revoked or deactivated);
* the Core cannot be reached and the local deadline (minus a safety margin) passes.
  A network outage never results in assumed ownership.
"""

import logging
import threading
import time
import uuid
from collections.abc import Callable
from typing import Final

from agent.runtime.core_client import (
    AgentUnauthorized,
    CoreClient,
    CoreError,
    CoreUnavailable,
    TaskConflict,
    TaskGone,
)
from agent.runtime.handlers import CancelToken

logger = logging.getLogger(__name__)

MIN_RETRY_SECONDS: Final = 1.0


class LeaseKeeper:
    def __init__(
        self,
        client: CoreClient,
        task_id: uuid.UUID,
        cancel: CancelToken,
        *,
        lease_seconds: int,
        renew_interval_seconds: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._client = client
        self._task_id = task_id
        self._cancel = cancel
        self._lease = lease_seconds
        self._clock = clock
        self._margin = min(30.0, lease_seconds / 10)
        # Renew every third of the lease, or more often when asked (never less often).
        self._interval = lease_seconds / 3
        if renew_interval_seconds is not None and renew_interval_seconds > 0:
            self._interval = min(self._interval, renew_interval_seconds)
        self._deadline = float("-inf")
        self._lost: str | None = None
        self._unauthorized = False
        self._last_failed = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ state

    @property
    def lost_reason(self) -> str | None:
        return self._lost

    @property
    def unauthorized(self) -> bool:
        """The Core rejected the agent itself (401): the runtime must stop."""
        return self._unauthorized

    def owned(self) -> bool:
        """Still safely inside a confirmed lease (checked before reporting)."""
        with self._lock:
            if self._lost is None and self._clock() >= self._deadline - self._margin:
                self._mark_lost("lease_deadline_passed")
            return self._lost is None

    def _mark_lost(self, reason: str) -> None:
        if self._lost is None:
            self._lost = reason
            self._cancel.cancel("lease_lost")
            logger.warning("Lost the lease on task %s (%s)", self._task_id, reason)

    # ------------------------------------------------------------------ renewal

    def renew(self) -> bool:
        """One extension attempt. Returns whether ownership is still held."""
        sent = self._clock()
        try:
            self._client.extend_lease(self._task_id, self._lease)
        except AgentUnauthorized:
            with self._lock:
                self._unauthorized = True
                self._mark_lost("agent_unauthorized")
            return False
        except (TaskGone, TaskConflict) as exc:
            with self._lock:
                self._mark_lost(exc.code or "ownership_lost")
            return False
        except CoreUnavailable:
            logger.info("Lease extension for task %s failed: Core unavailable", self._task_id)
            self._last_failed = True
            return self.owned()
        except CoreError:
            with self._lock:
                self._mark_lost("extension_rejected")
            return False
        with self._lock:
            if self._lost is None:
                self._deadline = max(self._deadline, sent + self._lease)
        self._last_failed = False
        return self.owned()

    def start(self) -> bool:
        """Confirm the lease once synchronously, then keep renewing in the background."""
        if not self.renew():
            return False
        self._thread = threading.Thread(
            target=self._loop, name=f"lease-{self._task_id}", daemon=True
        )
        self._thread.start()
        return True

    def _loop(self) -> None:
        interval = self._interval
        wait = interval
        while not self._stop.wait(wait):
            if not self.renew():
                return  # lost: the token is cancelled
            # During an outage retry quickly until it ends or the deadline passes.
            wait = min(MIN_RETRY_SECONDS, interval) if self._last_failed else interval

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=5)
