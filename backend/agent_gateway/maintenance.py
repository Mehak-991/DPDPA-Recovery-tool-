"""Agent maintenance: health evaluation, then lease recovery (Day 14), and its CLI.

:func:`run_maintenance_pass` is one pass as a plain function (cron job, systemd timer,
Kubernetes CronJob). Since Day 16 the CLI can also run the periodic scheduler
(:mod:`backend.agent_gateway.scheduler`) as a standalone process. Passes are safe to run
concurrently (row locks with ``SKIP LOCKED``) and safe to repeat (unchanged agents and
healthy tasks cost no write).

    python -m backend.agent_gateway.maintenance --once   # one pass, counts on stdout
    python -m backend.agent_gateway.maintenance --loop   # scheduler until SIGINT/SIGTERM

Output and logs carry counts only: no identifiers, names or exception messages.
"""

import argparse
import logging
import signal
import sys
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from types import FrameType

from pydantic import ValidationError
from sqlalchemy.orm import Session

from backend.agent_gateway.health import HealthPassResult
from backend.agent_gateway.recovery import DEFAULT_BATCH_LIMIT, RecoveryResult
from backend.agent_gateway.scheduler import MaintenanceScheduler, build_services
from backend.common.config import Settings, get_settings
from backend.orchestrator.errors import ScanPersistenceError


@dataclass(frozen=True, slots=True)
class MaintenanceResult:
    health: HealthPassResult
    recovery: RecoveryResult


def run_maintenance_pass(
    session_factory: Callable[[], Session],
    *,
    settings: Settings | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    tenant_id: uuid.UUID | None = None,
    recovery_limit: int = DEFAULT_BATCH_LIMIT,
) -> MaintenanceResult:
    health, recovery = build_services(session_factory, settings or get_settings(), clock=clock)
    health_result = health.evaluate(tenant_id=tenant_id)
    recovery_result = recovery.recover(tenant_id=tenant_id, limit=recovery_limit)
    return MaintenanceResult(health=health_result, recovery=recovery_result)


def _settings() -> Settings | None:
    try:
        return get_settings()
    except ValidationError as exc:
        fields = sorted(
            {".".join(str(p) for p in error["loc"]) or "settings" for error in exc.errors()}
        )
        print(f"configuration error: invalid setting(s): {', '.join(fields)}")
        return None


def run_scheduler(session_factory: Callable[[], Session], settings: Settings) -> int:
    """Run the scheduler in the foreground until SIGINT/SIGTERM (graceful stop)."""
    scheduler = MaintenanceScheduler(session_factory, settings=settings)

    def stop(signum: int, frame: FrameType | None) -> None:
        scheduler.request_stop()

    signal.signal(signal.SIGINT, stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, stop)
    scheduler.run_forever()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run agent health evaluation and lease recovery: one pass or periodically."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--once", action="store_true", help="run a single pass")
    mode.add_argument(
        "--loop", action="store_true", help="run the scheduler until SIGINT/SIGTERM (Day 16)"
    )
    parser.add_argument("--limit", type=int, default=DEFAULT_BATCH_LIMIT, help="--once only")
    args = parser.parse_args(argv)
    settings = _settings()
    if settings is None:
        return 2
    from backend.store.database import get_session_factory  # needs DATABASE_URL

    if args.loop:
        logging.basicConfig(
            level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
        )
        return run_scheduler(get_session_factory(), settings)
    try:
        result = run_maintenance_pass(
            get_session_factory(), settings=settings, recovery_limit=args.limit
        )
    except ScanPersistenceError:
        print("maintenance pass failed: database unavailable; nothing was committed")
        return 2
    print(
        f"health: evaluated={result.health.evaluated} changed={result.health.changed} "
        f"skipped={result.health.skipped_locked}; "
        f"recovery: recovered={len(result.recovery.recovered)} "
        f"skipped={result.recovery.skipped} failed={result.recovery.failed}"
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
