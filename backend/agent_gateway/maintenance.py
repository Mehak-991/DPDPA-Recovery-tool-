"""Agent maintenance: health evaluation, lease recovery (Day 14), then scan settlement
(Day 20), and its CLI.

:func:`run_maintenance_pass` is one pass as a plain function (cron job, systemd timer,
Kubernetes CronJob). Since Day 16 the CLI can also run the periodic scheduler
(:mod:`backend.agent_gateway.scheduler`) as a standalone process. Passes are safe to run
concurrently (row locks with ``SKIP LOCKED``) and safe to repeat (unchanged agents and
healthy tasks cost no write).

    python -m backend.agent_gateway.maintenance --once          # one pass, counts on stdout
    python -m backend.agent_gateway.maintenance --loop          # scheduler until SIGINT/SIGTERM
    python -m backend.agent_gateway.maintenance --health-check  # status file check (Day 17)

Since Day 17, ``--loop`` first checks the database (:mod:`backend.agent_gateway.preflight`),
logs as text or JSON (``LOG_FORMAT``) and keeps a status file
(``MAINTENANCE_STATUS_FILE``, :mod:`backend.agent_gateway.scheduler_status`).

Exit codes (a supervisor should not restart on 2; see ``infrastructure/``):

* 0: stopped normally, or the pass finished;
* 1: unexpected error (logged by exception class only), or ``--health-check`` unhealthy;
* 2: configuration error (invalid settings, no ``DATABASE_URL``, not PostgreSQL), or
  ``--once`` could not reach the database;
* 4: ``--loop`` start-up: the database stayed unreachable for
  ``MAINTENANCE_STARTUP_TIMEOUT_SECONDS``, or its schema is not at the code's revision.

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
from pathlib import Path
from types import FrameType

from pydantic import ValidationError
from sqlalchemy.orm import Session

from backend.agent_gateway.health import HealthPassResult
from backend.agent_gateway.preflight import DatabaseNotReady, wait_for_database
from backend.agent_gateway.recovery import DEFAULT_BATCH_LIMIT, RecoveryResult
from backend.agent_gateway.scheduler import MaintenanceScheduler, build_services, engine_of
from backend.agent_gateway.scheduler_status import SERVICE, SchedulerStatus, health_check
from backend.common.config import Settings, describe_settings_error, get_settings
from backend.common.observability import configure_logging
from backend.orchestrator.errors import ScanPersistenceError
from backend.orchestrator.settlement import ScanSettlementService, SettlementResult

logger = logging.getLogger(__name__)

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_CONFIG = 2
EXIT_DATABASE_NOT_READY = 4

DatabaseCheck = Callable[[Callable[[float], bool]], bool]
"""Start-up database check: gets a stop-aware ``sleep``; ``False`` means stop requested."""


@dataclass(frozen=True, slots=True)
class MaintenanceResult:
    health: HealthPassResult
    recovery: RecoveryResult
    settlement: SettlementResult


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
    settlement_result = ScanSettlementService(session_factory, clock=clock).settle(
        tenant_id=tenant_id, limit=recovery_limit
    )
    return MaintenanceResult(
        health=health_result, recovery=recovery_result, settlement=settlement_result
    )


def _settings() -> Settings | None:
    try:
        return get_settings()
    except ValidationError as exc:
        print(describe_settings_error(exc))
        return None


def run_scheduler(
    session_factory: Callable[[], Session],
    settings: Settings,
    *,
    check_database: DatabaseCheck | None = None,
) -> int:
    """Check the database, then run the scheduler in the foreground until SIGINT/SIGTERM
    (graceful stop). Returns the process exit code."""
    status = None
    if settings.maintenance_status_file is not None:
        status = SchedulerStatus(
            settings.maintenance_status_file,
            interval_seconds=settings.maintenance_interval_seconds,
            startup_timeout_seconds=settings.maintenance_startup_timeout_seconds,
        )
    scheduler = MaintenanceScheduler(session_factory, settings=settings, observer=status)

    def stop(signum: int, frame: FrameType | None) -> None:
        scheduler.request_stop()

    signal.signal(signal.SIGINT, stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, stop)

    if check_database is None:
        engine = engine_of(session_factory)

        def check_database(sleep: Callable[[float], bool]) -> bool:
            return wait_for_database(
                engine(),
                timeout_seconds=settings.maintenance_startup_timeout_seconds,
                sleep=sleep,
                restricted_login=settings.is_production,
            )

    try:
        ready = check_database(lambda seconds: scheduler.sleep(seconds))
    except DatabaseNotReady as exc:
        logger.error("Maintenance scheduler cannot start: database %s", exc.reason)
        if status is not None:
            status.startup_failed(exc.reason)
        return EXIT_CONFIG if exc.reason == "not_postgresql" else EXIT_DATABASE_NOT_READY
    if not ready:
        logger.info("Maintenance scheduler stopped during start-up")
        if status is not None:
            status.state("stopped")
        return EXIT_OK
    scheduler.run_forever()
    return EXIT_OK


def _health(settings: Settings, max_age: float | None) -> int:
    path: Path | None = settings.maintenance_status_file
    if path is None:
        print("unhealthy: MAINTENANCE_STATUS_FILE is not set")
        return EXIT_ERROR
    healthy, reason = health_check(path, max_age=max_age)
    print(f"{'healthy' if healthy else 'unhealthy'}: {reason}")
    return EXIT_OK if healthy else EXIT_ERROR


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run agent health evaluation and lease recovery: one pass or periodically."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--once", action="store_true", help="run a single pass")
    mode.add_argument(
        "--loop", action="store_true", help="run the scheduler until SIGINT/SIGTERM (Day 16)"
    )
    mode.add_argument(
        "--health-check",
        action="store_true",
        help="exit 0 if the status file shows a live, healthy scheduler, else 1 (Day 17)",
    )
    parser.add_argument("--limit", type=int, default=DEFAULT_BATCH_LIMIT, help="--once only")
    parser.add_argument(
        "--max-age",
        type=float,
        default=None,
        help="--health-check: maximum status age in seconds (default: the scheduler's own)",
    )
    args = parser.parse_args(argv)
    settings = _settings()
    if settings is None:
        return EXIT_ERROR if args.health_check else EXIT_CONFIG
    if args.health_check:
        return _health(settings, args.max_age)
    from backend.store.database import (  # needs DATABASE_URL
        DatabaseNotConfiguredError,
        get_ops_session_factory,
    )

    try:
        session_factory = get_ops_session_factory()
    except DatabaseNotConfiguredError:
        print("configuration error: DATABASE_URL is not set")
        return EXIT_CONFIG
    if args.loop:
        configure_logging(settings.log_format, service=SERVICE, level=settings.log_level)
        try:
            return run_scheduler(session_factory, settings)
        except Exception as exc:  # never print a traceback: it can carry local values
            logger.error("Maintenance scheduler failed unexpectedly (%s)", type(exc).__name__)
            return EXIT_ERROR
    try:
        result = run_maintenance_pass(session_factory, settings=settings, recovery_limit=args.limit)
    except ScanPersistenceError:
        print("maintenance pass failed: database unavailable; nothing was committed")
        return EXIT_CONFIG
    print(
        f"health: evaluated={result.health.evaluated} changed={result.health.changed} "
        f"skipped={result.health.skipped_locked}; "
        f"recovery: recovered={len(result.recovery.recovered)} "
        f"skipped={result.recovery.skipped} failed={result.recovery.failed}; "
        f"scans: settled={result.settlement.settled} "
        f"skipped={result.settlement.skipped} failed={result.settlement.failed}"
    )
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
