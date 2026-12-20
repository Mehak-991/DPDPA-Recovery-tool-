"""One agent-maintenance pass: health evaluation, then lease recovery (Day 14).

This is the scheduler integration point. It is a plain function: run it from a cron
job, a systemd timer, a Kubernetes CronJob, or a future worker process. Nothing here
starts threads, workers or queues. Passes are safe to run concurrently (row locks with
``SKIP LOCKED``) and safe to repeat (unchanged agents and healthy tasks cost no write).

    python -m backend.agent_gateway.maintenance --once

The CLI prints counts only: no identifiers, names or exception messages.
"""

import argparse
import sys
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from backend.agent_gateway.health import AgentHealthService, HealthPassResult, HealthThresholds
from backend.agent_gateway.recovery import (
    DEFAULT_BATCH_LIMIT,
    LeaseRecoveryService,
    RecoveryResult,
)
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
    settings = settings or get_settings()
    recovery = LeaseRecoveryService(session_factory, clock=clock)
    health = AgentHealthService(
        recovery.tasks._transaction,
        clock=clock,
        thresholds=HealthThresholds.from_seconds(
            settings.agent_heartbeat_interval_seconds,
            settings.agent_inactive_after_seconds,
            settings.agent_unreachable_after_seconds,
        ),
    )
    health_result = health.evaluate(tenant_id=tenant_id)
    recovery_result = recovery.recover(tenant_id=tenant_id, limit=recovery_limit)
    return MaintenanceResult(health=health_result, recovery=recovery_result)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run one agent health and lease-recovery pass.")
    parser.add_argument("--once", action="store_true", required=True, help="run a single pass")
    parser.add_argument("--limit", type=int, default=DEFAULT_BATCH_LIMIT)
    args = parser.parse_args(argv)
    from backend.store.database import get_session_factory  # needs DATABASE_URL

    try:
        result = run_maintenance_pass(get_session_factory(), recovery_limit=args.limit)
    except ScanPersistenceError:
        print("maintenance pass failed: database unavailable; nothing was committed")
        return 2
    print(
        f"health: evaluated={result.health.evaluated} changed={result.health.changed} "
        f"skipped={result.health.skipped_locked}; "
        f"recovery: recovered={len(result.recovery.recovered)} "
        f"skipped={result.recovery.skipped}"
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
