"""Scanner Agent status file (Day 17): liveness, Core contact and task outcome counts.

Written by :class:`AgentStatus`, an observer of :class:`~agent.runtime.engine.AgentRuntime`,
to ``DPDPA_AGENT_STATUS_FILE`` and read by ``python -m agent.runtime --health-check``.
It holds timestamps, a state, the client certificate's expiry and counts. It never
holds task, tenant, agent or source identifiers, hosts or messages.

Fields:

* ``state``: ``starting``, ``running``, ``stopping``, ``stopped`` or ``unauthorized``
  (rejected by the Core; terminal and unhealthy).
* ``last_check_in_at``, ``last_heartbeat_at``: last *successful* Core contact.
* ``consecutive_core_failures``: failed check-ins, heartbeats and claims since the last
  successful one (the Core or the network is down; restarting the agent does not help).
* ``last_cycle_at``: the main loop's last iteration.
* ``tasks_completed``, ``tasks_failed``, ``tasks_released``, ``tasks_abandoned``,
  ``tasks_unreported``, ``last_task_result``, ``last_task_at``.
* ``client_cert_not_after``: the health check fails once it has passed.
"""

import time
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from agent.runtime.engine import RunResult
from agent.runtime.observability import StatusFile, check_status

SERVICE: Final = "scanner-agent"
TASK_RESULTS: Final = frozenset(
    {
        RunResult.COMPLETED,
        RunResult.FAILED,
        RunResult.RELEASED,
        RunResult.ABANDONED,
        RunResult.UNREPORTED,
    }
)


def stale_after(poll_seconds: float, heartbeat_seconds: float, timeout_seconds: float) -> float:
    """How long the agent may go between status updates while it is alive.

    Updates come from the main loop (every poll) and from the heartbeat thread, which
    keeps running while a task executes. Each wait can include a request timeout.
    """
    return 3 * max(poll_seconds, heartbeat_seconds) + 2 * timeout_seconds + 30


class AgentStatus:
    def __init__(
        self,
        path: Path,
        *,
        poll_seconds: float,
        request_timeout_seconds: float,
        client_cert_not_after: datetime | None = None,
        wall: Callable[[], float] = time.time,
    ) -> None:
        self._poll = poll_seconds
        self._timeout = request_timeout_seconds
        self.file = StatusFile(
            path,
            service=SERVICE,
            stale_after_seconds=stale_after(poll_seconds, 0, request_timeout_seconds),
            wall=wall,
        )
        initial: dict[str, Any] = {"consecutive_core_failures": 0}
        for result in sorted(TASK_RESULTS):
            initial[f"tasks_{result.value}"] = 0
        if client_cert_not_after is not None:
            initial["client_cert_not_after"] = client_cert_not_after.isoformat(timespec="seconds")
        self.file.update(initial)

    def __repr__(self) -> str:
        return "AgentStatus()"

    # RuntimeObserver ---------------------------------------------------------------

    def state(self, name: str) -> None:
        self.file.update({"state": name})

    def checked_in(self, heartbeat_interval_seconds: float) -> None:
        self.file.update(
            {
                "state": "running",
                "last_check_in_at": self.file.now_iso(),
                "consecutive_core_failures": 0,
                "stale_after_seconds": stale_after(
                    self._poll, heartbeat_interval_seconds, self._timeout
                ),
            }
        )

    def check_in_failed(self) -> None:
        self.file.update(increment={"consecutive_core_failures": 1})

    def heartbeat(self, ok: bool) -> None:
        if ok:
            self.file.update(
                {"last_heartbeat_at": self.file.now_iso(), "consecutive_core_failures": 0}
            )
        else:
            self.file.update(increment={"consecutive_core_failures": 1})

    def cycle(self, result: RunResult) -> None:
        now = self.file.now_iso()
        fields: dict[str, Any] = {"last_cycle_at": now}
        increment: dict[str, int] = {}
        if result is RunResult.CORE_UNAVAILABLE:
            increment["consecutive_core_failures"] = 1
        elif result in TASK_RESULTS or result is RunResult.IDLE:
            fields["consecutive_core_failures"] = 0
        if result in TASK_RESULTS:
            increment[f"tasks_{result.value}"] = 1
            fields["last_task_result"] = result.value
            fields["last_task_at"] = now
        self.file.update(fields, increment=increment)


def _certificate_check(data: Mapping[str, Any], now: float) -> str | None:
    not_after = data.get("client_cert_not_after")
    if not isinstance(not_after, str):
        return None
    try:
        expired = datetime.fromisoformat(not_after).timestamp() <= now
    except ValueError:
        return "status file invalid"
    return "client certificate expired" if expired else None


def health_check(
    path: Path, *, max_age: float | None = None, wall: Callable[[], float] = time.time
) -> tuple[bool, str]:
    return check_status(path, max_age=max_age, wall=wall, extra=_certificate_check)
