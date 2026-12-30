"""Scan settlement (Day 20): retry failed tasks and close scans whose work is finished.

A running scan is *settled* when none of its tasks is pending, claimed or running. What
happens then depends only on its tasks (:func:`decide`):

=============================================  =======================================
Tasks                                          Result
=============================================  =======================================
a temporary failure with attempts left, and    each such task is retried after 1, 2, 4
no final failure                               ... (at most 15) minutes
a final failure: permanent category, or no     scan ``failed`` with the task's category
attempts left                                  and code
otherwise, a cancelled task                    scan ``cancelled``
all completed, but a ``discover_assets`` task  scan ``failed`` (``agent_error``,
without a recorded inventory                   ``results_missing``)
all completed                                  scan ``completed``
=============================================  =======================================

Accepting an inventory settles its scan in the same transaction
(``backend.agent_gateway.ingestion``). Every other case is handled by the maintenance
scheduler, so the answers of the existing agent and operator endpoints do not change: a
reported failure is still answered with ``failed``, and the retry follows separately.

Every change goes through the existing state machines, retry limits and audit events.

Concurrency: tasks are locked before the scan (the repository's lock order), and the scan
``FOR UPDATE`` before the decision. Completing, failing, retrying and creating tasks all
need the scan ``FOR SHARE``, so they cannot interleave. A busy scan is left for the next
pass, and a failing one is rolled back and does not affect the others.
"""

import logging
import uuid
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Final

from sqlalchemy import exists, select
from sqlalchemy.orm import Session

from backend.orchestrator import task_repository as repo
from backend.orchestrator.service import DEFAULT_LOCK_TIMEOUT_MS, ScanLifecycleService
from backend.orchestrator.state_machine import ScanEvent
from backend.orchestrator.task_service import ScanTaskService
from backend.store import asset_repository, tenancy
from backend.store.models import (
    FailureCategory,
    Scan,
    ScanStatus,
    ScanTask,
    TaskStatus,
    TaskType,
)

logger = logging.getLogger(__name__)

SETTLEMENT_ACTOR: Final = "system:scan-settlement"
CAUSE_AUTOMATIC_RETRY: Final = "automatic_retry"
RESULTS_MISSING: Final = "results_missing"
RETRY_BASE_DELAY: Final = timedelta(minutes=1)
RETRY_MAX_DELAY: Final = timedelta(minutes=15)
DEFAULT_SETTLEMENT_LIMIT: Final = 100

PERMANENT_FAILURES: Final = frozenset(
    {
        FailureCategory.CONFIGURATION,
        FailureCategory.AUTHENTICATION,
        FailureCategory.AUTHORIZATION,
        FailureCategory.NOT_FOUND,
        FailureCategory.UNSUPPORTED_OPERATION,
    }
)
"""Trying again without a person changing something would only fail again."""


class Settlement(StrEnum):
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    RETRY_SCHEDULED = "retry_scheduled"


@dataclass(frozen=True, slots=True)
class Decision:
    outcome: Settlement
    category: FailureCategory | None = None
    code: str | None = None
    retry: tuple[ScanTask, ...] = ()


def is_retryable(task: ScanTask) -> bool:
    return (
        task.status is TaskStatus.FAILED
        and task.failure_category not in PERMANENT_FAILURES
        and task.attempt_count < task.max_attempts
    )


def retry_delay(attempt_count: int) -> timedelta:
    """1, 2, 4 ... minutes after the 1st, 2nd, 3rd ... attempt, at most 15."""
    factor: int = 2 ** max(0, attempt_count - 1)
    return min(RETRY_BASE_DELAY * factor, RETRY_MAX_DELAY)


def decide(tasks: Sequence[ScanTask]) -> Decision | None:
    """What to do with a running scan, or ``None`` while it still has work (or no tasks)."""
    if not tasks or any(t.status in repo.OPEN_TASK_STATES for t in tasks):
        return None
    failed = [t for t in tasks if t.status is TaskStatus.FAILED]
    final = [t for t in failed if not is_retryable(t)]
    if final:
        return Decision(
            Settlement.FAILED,
            category=final[0].failure_category or FailureCategory.INTERNAL,
            code=final[0].failure_code,
        )
    if failed:
        return Decision(Settlement.RETRY_SCHEDULED, retry=tuple(failed))
    if any(t.status is TaskStatus.CANCELLED for t in tasks):
        return Decision(Settlement.CANCELLED)
    if any(t.task_type is TaskType.DISCOVER_ASSETS and t.result_asset_count is None for t in tasks):
        return Decision(
            Settlement.FAILED, category=FailureCategory.AGENT_ERROR, code=RESULTS_MISSING
        )
    return Decision(Settlement.COMPLETED)


@dataclass(frozen=True, slots=True)
class SettlementResult:
    """Counts only (safe to log)."""

    outcomes: Mapping[str, int] = field(default_factory=dict)
    skipped: int = 0
    """Scans left for a later pass (busy, or changed meanwhile)."""
    failed: int = 0
    """Scans whose transaction failed and was rolled back."""

    @property
    def settled(self) -> int:
        return sum(self.outcomes.values())


class ScanSettlementService:
    def __init__(
        self,
        session_factory: Callable[[], Session],
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        lock_timeout_ms: int = DEFAULT_LOCK_TIMEOUT_MS,
    ) -> None:
        self.scans = ScanLifecycleService(
            session_factory, clock=clock, lock_timeout_ms=lock_timeout_ms
        )
        self.tasks = ScanTaskService(session_factory, clock=clock, lock_timeout_ms=lock_timeout_ms)

    # ------------------------------------------------------------------ one scan

    def settle_in(self, session: Session, scan: Scan, actor: str) -> Settlement | None:
        """Settle ``scan``, which the caller holds ``FOR UPDATE`` (no commit). ``None`` when
        there is nothing to do."""
        if scan.status is not ScanStatus.RUNNING:
            return None
        decision = decide(repo.list_for_scan(session, scan.id, scan.tenant_id))
        if decision is None:
            return None
        if decision.outcome is Settlement.RETRY_SCHEDULED:
            for task in decision.retry:
                failed_at = task.completed_at or self.tasks._now()
                self.tasks._retry_in(
                    session,
                    task,
                    task.tenant_id,
                    actor,
                    failed_at + retry_delay(task.attempt_count),
                    {"cause": CAUSE_AUTOMATIC_RETRY},
                )
            return decision.outcome
        event = {
            Settlement.COMPLETED: ScanEvent.COMPLETE,
            Settlement.FAILED: ScanEvent.FAIL,
            Settlement.CANCELLED: ScanEvent.CANCEL,
        }[decision.outcome]
        self.scans._apply_transition(
            session,
            scan,
            event,
            actor,
            failure_category=decision.category,
            detail_code=decision.code,
        )
        return decision.outcome

    # ------------------------------------------------------------------ all scans

    def settle(
        self, *, tenant_id: uuid.UUID | None = None, limit: int = DEFAULT_SETTLEMENT_LIMIT
    ) -> SettlementResult:
        """Settle up to ``limit`` scans of every tenant (or of one), one tenant at a time
        and one transaction per scan, then delete staged results nobody can complete."""
        results: list[SettlementResult] = []

        def work(tenant: uuid.UUID) -> None:
            seen = sum(r.settled + r.skipped + r.failed for r in results)
            results.append(self._settle_tenant(tenant, limit - seen))

        tenancy.for_each_tenant(
            tenancy.tenant_ids(self.scans._transaction) if tenant_id is None else [tenant_id],
            work,
        )
        outcomes: Counter[str] = Counter()
        for result in results:
            outcomes.update(result.outcomes)
        return SettlementResult(
            outcomes=dict(outcomes),
            skipped=sum(r.skipped for r in results),
            failed=sum(r.failed for r in results),
        )

    def _settle_tenant(self, tenant_id: uuid.UUID, limit: int) -> SettlementResult:
        outcomes: Counter[str] = Counter()
        skipped = failed = 0
        with self.scans._transaction(tenant_id) as session:
            candidates = self._candidates(session, tenant_id, limit)
        for scan_id in candidates:
            try:
                with self.scans._transaction(tenant_id) as session:
                    outcome = self._settle_one(session, scan_id, tenant_id)
            except Exception as exc:
                failed += 1
                logger.warning(
                    "Settling one scan failed (%s); rolled back and skipped", type(exc).__name__
                )
                continue
            if outcome is None:
                skipped += 1
            else:
                outcomes[outcome.value] += 1
        with self.scans._transaction(tenant_id) as session:
            asset_repository.discard_abandoned(session, tenant_id)
        return SettlementResult(outcomes=dict(outcomes), skipped=skipped, failed=failed)

    @staticmethod
    def _candidates(session: Session, tenant_id: uuid.UUID, limit: int) -> list[uuid.UUID]:
        if limit <= 0:
            return []
        of_scan = ScanTask.scan_id == Scan.id
        stmt = (
            select(Scan.id)
            .where(
                Scan.tenant_id == tenant_id,
                Scan.status == ScanStatus.RUNNING,
                exists().where(of_scan),
                ~exists().where(of_scan, ScanTask.status.in_(repo.OPEN_TASK_STATES)),
            )
            .order_by(Scan.started_at, Scan.id)
            .limit(limit)
        )
        return list(session.scalars(stmt))

    def _settle_one(
        self, session: Session, scan_id: uuid.UUID, tenant_id: uuid.UUID
    ) -> Settlement | None:
        tasks = select(ScanTask).where(ScanTask.scan_id == scan_id, ScanTask.tenant_id == tenant_id)
        locked = session.scalars(tasks.order_by(ScanTask.id).with_for_update()).all()
        scan = session.scalars(
            select(Scan)
            .where(Scan.id == scan_id, Scan.tenant_id == tenant_id)
            .with_for_update(skip_locked=True)
        ).one_or_none()
        if scan is None:
            return None  # busy: the next pass sees its result
        if {t.id for t in repo.list_for_scan(session, scan_id, tenant_id)} != {
            t.id for t in locked
        }:
            return None  # a task was added before the scan was locked
        return self.settle_in(session, scan, SETTLEMENT_ACTOR)
