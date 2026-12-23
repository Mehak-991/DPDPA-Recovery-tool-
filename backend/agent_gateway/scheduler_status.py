"""Maintenance scheduler status file (Day 17).

Written by :class:`SchedulerStatus`, an observer of
:class:`~backend.agent_gateway.scheduler.MaintenanceScheduler`, to
``MAINTENANCE_STATUS_FILE``, and read by
``python -m backend.agent_gateway.maintenance --health-check``. It holds timestamps,
states, step and exception class names and counts. It never holds tenant, task or
agent identifiers, database hosts or messages.

Fields:

* ``state``: ``starting``, ``running``, ``stopping``, ``stopped`` or ``failed`` (start-up
  failed; ``last_error`` says why, e.g. ``startup:unreachable``).
* ``role``: ``active`` (this process ran the last pass), ``standby`` (another process
  holds the cluster lock; normal with several replicas) or ``unknown`` (the lock could
  not be checked, e.g. the database is down).
* ``last_pass_at``: the last pass attempt; ``last_success_at``: the last pass that ran
  with no failed step; ``consecutive_failures``; ``last_error`` (``step:ExceptionClass``).
* ``passes_run``, ``passes_skipped``, ``tasks_recovered``, ``recovery_failed``: running
  totals; ``last_recovered``: tasks recovered by the last pass that ran.
* ``stale_after_seconds``: the next wait plus :data:`PASS_ALLOWANCE_SECONDS`, rewritten
  after every pass, so the health check follows the backoff.
"""

import time
from collections.abc import Callable
from pathlib import Path
from typing import Final

from backend.agent_gateway.scheduler import PassReport
from backend.common.observability import StatusFile, check_status

SERVICE: Final = "maintenance-scheduler"
PASS_ALLOWANCE_SECONDS: Final = 120
"""Time a pass may take beyond the wait before the status counts as stale (hung)."""


class SchedulerStatus:
    def __init__(
        self,
        path: Path,
        *,
        interval_seconds: float,
        startup_timeout_seconds: float,
        wall: Callable[[], float] = time.time,
    ) -> None:
        self.file = StatusFile(
            path,
            service=SERVICE,
            stale_after_seconds=startup_timeout_seconds + interval_seconds + PASS_ALLOWANCE_SECONDS,
            wall=wall,
        )
        self.file.update(
            {
                "role": "unknown",
                "consecutive_failures": 0,
                "passes_run": 0,
                "passes_skipped": 0,
                "tasks_recovered": 0,
                "recovery_failed": 0,
            }
        )

    def __repr__(self) -> str:
        return "SchedulerStatus()"

    # SchedulerObserver ------------------------------------------------------------

    def state(self, name: str) -> None:
        self.file.update({"state": name})

    def startup_failed(self, reason: str) -> None:
        self.file.update({"state": "failed", "last_error": f"startup:{reason}"})

    def pass_finished(self, report: PassReport, next_wait_seconds: float) -> None:
        now = self.file.now_iso()
        fields: dict[str, object] = {
            "last_pass_at": now,
            "stale_after_seconds": next_wait_seconds + PASS_ALLOWANCE_SECONDS,
        }
        increment: dict[str, int] = {}
        if report.ran:
            fields["role"] = "active"
            fields["last_recovered"] = report.recovered
            increment["passes_run"] = 1
            increment["tasks_recovered"] = report.recovered
            increment["recovery_failed"] = report.recovery_failed
        else:
            increment["passes_skipped"] = 1
            if report.skipped_reason == "locked_elsewhere":
                fields["role"] = "standby"
            elif report.errors:
                fields["role"] = "unknown"
        if report.errors:
            fields["last_error"] = report.errors[0]
            increment["consecutive_failures"] = 1
        elif report.ran:
            fields["last_success_at"] = now
            fields["consecutive_failures"] = 0
        self.file.update(fields, increment=increment)

    def pass_crashed(self, cause: str, next_wait_seconds: float) -> None:
        self.file.update(
            {
                "last_pass_at": self.file.now_iso(),
                "last_error": f"pass:{cause}",
                "stale_after_seconds": next_wait_seconds + PASS_ALLOWANCE_SECONDS,
            },
            increment={"consecutive_failures": 1},
        )


def health_check(path: Path, *, max_age: float | None = None) -> tuple[bool, str]:
    return check_status(path, max_age=max_age)
