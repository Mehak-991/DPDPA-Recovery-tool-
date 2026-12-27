"""Maintenance scheduler (Day 16): runs agent health evaluation and lease recovery
periodically, in one standalone process.

    python -m backend.agent_gateway.maintenance --loop

It adds no recovery logic of its own. Every pass calls the existing services:
:class:`~backend.agent_gateway.health.AgentHealthService` (health) and
:class:`~backend.agent_gateway.recovery.LeaseRecoveryService` (expired or orphaned
leases; retry limits, parent-scan checks, state machine and audit events all live
there), then :class:`~backend.orchestrator.settlement.ScanSettlementService` (Day 20:
automatic retries, and closing scans whose tasks are finished).

Behaviour:

* **No overlapping passes.** In-process, a non-blocking lock skips a pass while another
  is running. Across processes, a PostgreSQL session-level advisory lock
  (``pg_try_advisory_lock``) lets one pass run cluster-wide at a time; a process that
  doesn't get it skips that pass. The lock is held on a dedicated connection and is
  released by the server if that connection or process dies. Correctness never depends
  on it: recovery and health already lock rows with ``SKIP LOCKED``.
* **Isolated steps.** Health, recovery and settlement are separate steps; a failure in one
  doesn't skip the others. Recovery isolates failing tasks (see ``recovery.py``) and
  settlement isolates failing scans. Full recovery batches
  are drained up to ``MAINTENANCE_MAX_BATCHES_PER_PASS``.
* **Never stops on errors.** Any exception is logged by class name only and the next
  pass still runs; after consecutive failed passes the wait doubles up to
  ``MAINTENANCE_MAX_BACKOFF_SECONDS``.
* **Graceful shutdown.** :meth:`MaintenanceScheduler.request_stop` (SIGINT/SIGTERM in
  the CLI) starts no new pass or batch. A batch in progress finishes its current task
  transaction and at most its remaining tasks (bounded by the batch limit).
* **Sanitized logs.** Counts only: no tenant, task or agent identifiers, names or
  exception messages.
* **Observable (Day 17).** An optional :class:`SchedulerObserver` (the status file) is
  told about every pass and state change; observer errors never stop the loop.
"""

import hashlib
import logging
import threading
import time
import uuid
from collections import Counter
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Final, Protocol

from sqlalchemy import Connection, Engine, text
from sqlalchemy.orm import Session

from backend.agent_gateway.health import AgentHealthService, HealthPassResult, HealthThresholds
from backend.agent_gateway.recovery import LeaseRecoveryService, RecoveryResult
from backend.common.config import Settings, get_settings
from backend.orchestrator.settlement import ScanSettlementService, SettlementResult

logger = logging.getLogger(__name__)

ADVISORY_LOCK_KEY: Final = int.from_bytes(
    hashlib.sha256(b"dpdpa:agent-maintenance").digest()[:8], "big", signed=True
)
"""Fixed 64-bit key of the cluster-wide maintenance lock (derived, not configurable)."""


# --------------------------------------------------------------------------- services


class HealthEvaluator(Protocol):
    def evaluate(self, *, tenant_id: uuid.UUID | None = None) -> HealthPassResult: ...


class LeaseRecoverer(Protocol):
    def recover(
        self,
        *,
        tenant_id: uuid.UUID | None = None,
        limit: int = ...,
        exclude: Collection[uuid.UUID] = ...,
    ) -> RecoveryResult: ...


class ScanSettler(Protocol):
    def settle(
        self, *, tenant_id: uuid.UUID | None = None, limit: int = ...
    ) -> SettlementResult: ...


def build_services(
    session_factory: Callable[[], Session],
    settings: Settings,
    *,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> tuple[AgentHealthService, LeaseRecoveryService]:
    """The existing health and recovery services, configured from settings."""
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
    return health, recovery


# --------------------------------------------------------------------------- locks


class PassLock(Protocol):
    def acquire(self) -> bool:
        """Try to become the only running pass; never blocks."""
        ...

    def release(self) -> None: ...


class NoClusterLock:
    """No cross-process exclusion (tests, or a deliberately single instance)."""

    def acquire(self) -> bool:
        return True

    def release(self) -> None:
        return None


class PostgresAdvisoryLock:
    """Cluster-wide exclusion with a PostgreSQL session-level advisory lock.

    The lock lives on one connection checked out for the duration of the pass. It is
    unlocked before the connection goes back to the pool; if unlocking fails, the
    connection is invalidated (closed), which makes the server release the lock.
    Non-PostgreSQL databases get no cluster lock (only the in-process one applies).
    """

    def __init__(
        self, bind: Engine | Callable[[], Engine], *, key: int = ADVISORY_LOCK_KEY
    ) -> None:
        self._bind = bind
        self._key = key
        self._conn: Connection | None = None

    def __repr__(self) -> str:
        return "PostgresAdvisoryLock()"

    def _engine(self) -> Engine:
        return self._bind if isinstance(self._bind, Engine) else self._bind()

    def acquire(self) -> bool:
        engine = self._engine()
        if engine.dialect.name != "postgresql":
            return True
        conn = engine.connect()
        try:
            got = bool(
                conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": self._key}).scalar()
            )
            conn.commit()  # ends the transaction; a session-level lock survives it
        except BaseException:
            conn.invalidate()
            conn.close()
            raise
        if not got:
            conn.close()
            return False
        self._conn = conn
        return True

    def release(self) -> None:
        conn, self._conn = self._conn, None
        if conn is None:
            return
        try:
            conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": self._key})
            conn.commit()
        except BaseException:
            conn.invalidate()  # dropping the session releases the lock server-side
            raise
        finally:
            conn.close()


def engine_of(session_factory: Callable[[], Session]) -> Callable[[], Engine]:
    """Resolve the session factory's engine lazily (at the first pass, not at import)."""
    resolved: list[Engine] = []

    def get() -> Engine:
        if not resolved:
            with session_factory() as session:
                bind = session.get_bind()
            resolved.append(bind if isinstance(bind, Engine) else bind.engine)
        return resolved[0]

    return get


# --------------------------------------------------------------------------- reports


@dataclass(frozen=True, slots=True)
class PassReport:
    """What one pass did. Counts and step names only (safe to log)."""

    ran: bool
    skipped_reason: str | None = None
    """``in_progress`` (this process) or ``locked_elsewhere`` (another process)."""
    health: HealthPassResult | None = None
    batches: int = 0
    recovered: int = 0
    outcomes: Mapping[str, int] = field(default_factory=dict)
    recovery_skipped: int = 0
    recovery_failed: int = 0
    errors: tuple[str, ...] = ()
    """``step:ExceptionClass`` per failed step (``lock``, ``health``, ``recovery``,
    ``settlement``)."""
    stopped_early: bool = False
    settlements: Mapping[str, int] = field(default_factory=dict)
    """Scans per settlement outcome (``completed``, ``failed``, ``cancelled``,
    ``retry_scheduled``)."""
    settlement_skipped: int = 0
    settlement_failed: int = 0

    @property
    def ok(self) -> bool:
        return not self.errors

    @property
    def changed(self) -> bool:
        return bool(
            self.recovered or self.settlements or (self.health is not None and self.health.changed)
        )


class SchedulerObserver(Protocol):
    """Receives scheduler events (reports carry counts and step names only)."""

    def state(self, name: str) -> None: ...

    def pass_finished(self, report: PassReport, next_wait_seconds: float) -> None: ...

    def pass_crashed(self, cause: str, next_wait_seconds: float) -> None: ...


def _error(step: str, exc: BaseException) -> str:
    return f"{step}:{type(exc).__name__}"


# --------------------------------------------------------------------------- scheduler


class MaintenanceScheduler:
    def __init__(
        self,
        session_factory: Callable[[], Session],
        *,
        settings: Settings | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        lock: PassLock | None = None,
        health: HealthEvaluator | None = None,
        recovery: LeaseRecoverer | None = None,
        settlement: ScanSettler | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        observer: SchedulerObserver | None = None,
    ) -> None:
        settings = settings or get_settings()
        self._observer = observer
        self.interval = float(settings.maintenance_interval_seconds)
        self.max_backoff = float(settings.maintenance_max_backoff_seconds)
        self.batch_limit = settings.maintenance_recovery_batch_limit
        self.max_batches = settings.maintenance_max_batches_per_pass
        if health is None or recovery is None:
            default_health, default_recovery = build_services(
                session_factory, settings, clock=clock
            )
            health = health or default_health
            recovery = recovery or default_recovery
            settlement = settlement or ScanSettlementService(session_factory, clock=clock)
        self._health = health
        self._recovery = recovery
        self._settlement = settlement
        """``None`` only when health and recovery were injected without it (no step)."""
        self._lock = lock if lock is not None else PostgresAdvisoryLock(engine_of(session_factory))
        self._monotonic = monotonic
        self._running = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.passes = 0
        """Passes that actually ran (not skipped)."""
        self.consecutive_failures = 0
        self.last_report: PassReport | None = None

    def __repr__(self) -> str:
        return "MaintenanceScheduler()"

    def _notify(self, event: str, *args: object) -> None:
        if self._observer is None:
            return
        try:
            getattr(self._observer, event)(*args)
        except Exception as exc:  # observability must never stop maintenance
            logger.debug("Scheduler observer failed (%s)", type(exc).__name__)

    # ------------------------------------------------------------------ one pass

    def run_pass(self) -> PassReport:
        """Run one pass now, unless one is already running (here or elsewhere)."""
        if not self._running.acquire(blocking=False):
            return PassReport(ran=False, skipped_reason="in_progress")
        try:
            try:
                got = self._lock.acquire()
            except Exception as exc:
                return PassReport(ran=False, errors=(_error("lock", exc),))
            if not got:
                return PassReport(ran=False, skipped_reason="locked_elsewhere")
            try:
                return self._steps()
            finally:
                try:
                    self._lock.release()
                except Exception as exc:
                    logger.warning("Maintenance lock release failed (%s)", type(exc).__name__)
        finally:
            self._running.release()

    def _steps(self) -> PassReport:
        self.passes += 1
        errors: list[str] = []
        health: HealthPassResult | None = None
        try:
            health = self._health.evaluate()
        except Exception as exc:
            errors.append(_error("health", exc))
        batches = recovered = skipped = failed = 0
        outcomes: Counter[str] = Counter()
        failed_ids: set[uuid.UUID] = set()  # not retried again within this pass
        stopped = False
        try:
            for _ in range(self.max_batches):
                if self._stop.is_set():
                    stopped = True
                    break
                result = self._recovery.recover(limit=self.batch_limit, exclude=failed_ids)
                failed_ids.update(result.failed_task_ids)
                batches += 1
                recovered += len(result.recovered)
                skipped += result.skipped
                failed += result.failed
                outcomes.update(task.outcome.value for task in result.recovered)
                if len(result.recovered) < self.batch_limit:
                    break
        except Exception as exc:
            errors.append(_error("recovery", exc))
        settled = SettlementResult()
        if self._settlement is not None and not self._stop.is_set():
            try:  # after recovery, so an exhausted task's scan is closed in the same pass
                settled = self._settlement.settle(limit=self.batch_limit)
            except Exception as exc:
                errors.append(_error("settlement", exc))
        return PassReport(
            ran=True,
            health=health,
            batches=batches,
            recovered=recovered,
            outcomes=dict(outcomes),
            recovery_skipped=skipped,
            recovery_failed=failed,
            errors=tuple(errors),
            stopped_early=stopped,
            settlements=dict(settled.outcomes),
            settlement_skipped=settled.skipped,
            settlement_failed=settled.failed,
        )

    # ------------------------------------------------------------------ loop

    def next_wait(self) -> float:
        """Seconds between pass starts: the interval, doubled per consecutive failed
        pass, capped at the maximum backoff."""
        if self.consecutive_failures == 0:
            return self.interval
        return min(self.interval * 2.0 ** min(self.consecutive_failures, 16), self.max_backoff)

    def run_forever(self) -> None:
        """Run passes until :meth:`request_stop`. Never raises for a failed pass."""
        logger.info(
            "Maintenance scheduler started (interval %ss, batch limit %s)",
            int(self.interval),
            self.batch_limit,
        )
        self._notify("state", "running")
        while not self._stop.is_set():
            started = self._monotonic()
            try:
                report = self.run_pass()
                self.last_report = report
                if report.ran or report.errors:
                    self.consecutive_failures = 0 if report.ok else self.consecutive_failures + 1
                _log(report)
                self._notify("pass_finished", report, self.next_wait())
            except Exception as exc:  # defensive: a reporting bug must not end the loop
                self.consecutive_failures += 1
                logger.error("Maintenance pass crashed (%s)", type(exc).__name__)
                self._notify("pass_crashed", type(exc).__name__, self.next_wait())
            elapsed = self._monotonic() - started
            self._stop.wait(max(0.0, self.next_wait() - elapsed))
        logger.info("Maintenance scheduler stopped")
        self._notify("state", "stopped")

    def request_stop(self) -> None:
        if not self._stop.is_set():
            self._stop.set()
            self._notify("state", "stopping")

    def sleep(self, seconds: float) -> bool:
        """Wait up to ``seconds``; ``True`` if a stop was requested (start-up retries)."""
        return self._stop.wait(seconds)

    @property
    def stopping(self) -> bool:
        return self._stop.is_set()

    def start(self) -> None:
        """Run :meth:`run_forever` on a background thread."""
        if self._thread is not None and self._thread.is_alive():
            raise RuntimeError("the maintenance scheduler is already running")
        self._stop.clear()
        self._thread = threading.Thread(
            target=self.run_forever, name="maintenance-scheduler", daemon=True
        )
        self._thread.start()

    def stop(self, timeout: float | None = None) -> bool:
        """Request a stop and wait for the loop to end; returns whether it ended."""
        self.request_stop()
        if self._thread is None:
            return True
        self._thread.join(timeout)
        return not self._thread.is_alive()


def _log(report: PassReport) -> None:
    for error in report.errors:
        step, _, cause = error.partition(":")
        logger.warning("Maintenance step %s failed (%s); retrying next pass", step, cause)
    if not report.ran:
        logger.debug("Maintenance pass skipped (%s)", report.skipped_reason or "error")
        return
    health = report.health
    outcomes = report.outcomes
    settlements = report.settlements
    notable = report.changed or report.recovery_failed or report.settlement_failed
    level = logging.INFO if notable else logging.DEBUG
    logger.log(
        level,
        "Maintenance pass: health evaluated=%d changed=%d skipped=%d; recovery batches=%d "
        "recovered=%d released=%d retry_scheduled=%d exhausted=%d cancelled=%d "
        "skipped=%d failed=%d; scans completed=%d failed=%d cancelled=%d retried=%d "
        "skipped=%d errors=%d%s",
        health.evaluated if health else 0,
        health.changed if health else 0,
        health.skipped_locked if health else 0,
        report.batches,
        report.recovered,
        outcomes.get("released", 0),
        outcomes.get("retry_scheduled", 0),
        outcomes.get("exhausted", 0),
        outcomes.get("cancelled", 0),
        report.recovery_skipped,
        report.recovery_failed,
        settlements.get("completed", 0),
        settlements.get("failed", 0),
        settlements.get("cancelled", 0),
        settlements.get("retry_scheduled", 0),
        report.settlement_skipped,
        report.settlement_failed,
        " (stopped early)" if report.stopped_early else "",
    )
