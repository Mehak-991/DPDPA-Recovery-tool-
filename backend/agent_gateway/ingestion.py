"""Asset result ingestion (Day 20): what an agent's ``discover_assets`` task found.

Two steps, both for a task the calling agent is running:

1. :meth:`AssetIngestionService.store_batch`: upload assets in batches. They wait in
   ``discovery_staging`` and change nothing in the inventory.
2. :meth:`AssetIngestionService.complete`: confirm the complete list. In **one
   transaction** the Core compares the number of assets, moves them to ``data_assets``,
   marks assets that disappeared, completes the task, settles its scan and writes the audit
   events. If any part fails, nothing changes.

Guarantees:

* **Identity and ownership.** The agent row is locked and re-checked, and the task must be
  running, held by this agent and inside its lease, on a running scan.
* **Tenant isolation.** The tenant and data source come from the task. Requests cannot name
  them.
* **Repeats are safe.** A repeated batch hits the same rows. A repeated completion with the
  same result is answered with ``changed=False``.
* **No stale results.** Every request names its attempt; one of an earlier attempt is
  refused, even from the same agent.
* **Metadata only.** Audit events and logs carry counts, never asset names.

Lock order: agent, task, scan, data source. ``complete`` takes the scan ``FOR UPDATE``
straight away. Upgrading the shared lock of the task service instead would let two tasks of
one scan that finish together deadlock.
"""

import logging
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from sqlalchemy.orm import Session

from backend.agent_gateway.service import AgentGatewayService, AgentTaskView
from backend.agent_registry.authentication import AgentPrincipal
from backend.orchestrator import task_repository as repo
from backend.orchestrator.errors import (
    AssetCountMismatchError,
    AssetLimitExceededError,
    InvalidTaskConfigurationError,
    InvalidTaskTransitionError,
    ResultsNotAcceptedError,
    ScanNotFoundError,
    StaleAttemptError,
)
from backend.orchestrator.settlement import ScanSettlementService
from backend.orchestrator.task_service import _view
from backend.store import asset_repository as assets_repo
from backend.store.asset_repository import ASSET_PATH_RE, AssetRecord
from backend.store.models import AssetType, AuditLog, Scan, ScanTask, TaskStatus, TaskType

logger = logging.getLogger(__name__)

ACTION_INVENTORY_RECORDED: Final = "inventory.recorded"
INVENTORY_SOURCE_TYPES: Final = frozenset({"postgresql", "mysql"})
"""Source types whose inventory the Core accepts. S3 is not part of the pilot."""
INVENTORY_ASSET_TYPES: Final = frozenset({AssetType.TABLE, AssetType.VIEW})
MAX_BATCH_ASSETS: Final = 500
MAX_TASK_ASSETS: Final = 100_000


@dataclass(frozen=True, slots=True)
class BatchReceipt:
    received: int
    staged: int
    """Assets received for this attempt so far."""


class AssetIngestionService:
    def __init__(self, gateway: AgentGatewayService, settlement: ScanSettlementService) -> None:
        self._gateway = gateway
        self._tasks = gateway.tasks
        self._settlement = settlement

    # ------------------------------------------------------------------ checks

    @staticmethod
    def _refuse(
        kind: type[InvalidTaskTransitionError], task: ScanTask, message: str
    ) -> InvalidTaskTransitionError:
        return kind(task.status.value, TaskStatus.COMPLETED.value, message)

    def _task(self, session: Session, principal: AgentPrincipal, task_id: uuid.UUID) -> ScanTask:
        """The locked task of an agent that may still act. Other tasks are not found."""
        self._gateway._lock_agent(session, principal, exclusive=False)
        task = self._gateway._visible_task(session, principal, task_id, claimable=False)
        if task.task_type is not TaskType.DISCOVER_ASSETS:
            raise self._refuse(
                ResultsNotAcceptedError, task, "This task type has no asset inventory"
            )
        return task

    def _require_current(self, task: ScanTask, attempt: int) -> None:
        if task.status is not TaskStatus.RUNNING:
            raise self._refuse(
                InvalidTaskTransitionError,
                task,
                f"Only a running task accepts results (task is {task.status.value})",
            )
        if attempt != task.attempt_count:
            raise self._refuse(
                StaleAttemptError, task, "The result belongs to another attempt of this task"
            )
        self._tasks._require_live_lease(task, TaskStatus.COMPLETED)

    def _require_supported_source(
        self, session: Session, task: ScanTask, principal: AgentPrincipal
    ) -> uuid.UUID:
        source = repo.source_of_scan(session, task.scan_id, principal.tenant_id)
        if source is None:
            raise ScanNotFoundError(f"Scan {task.scan_id} not found")
        source_id, source_type = source
        if source_type.strip().lower() not in INVENTORY_SOURCE_TYPES:
            raise self._refuse(
                ResultsNotAcceptedError, task, "This data source type has no asset inventory"
            )
        return source_id

    # ------------------------------------------------------------------ operations

    def store_batch(
        self,
        principal: AgentPrincipal,
        task_id: uuid.UUID,
        *,
        attempt: int,
        assets: Sequence[AssetRecord],
    ) -> BatchReceipt:
        """Stage one batch (1-500 assets with distinct paths) of the running attempt.

        Raises:
            InvalidTaskConfigurationError: batch size, duplicates, or a disallowed path or
                asset type (the API model checks the same rules first).
            StaleAttemptError, AssetLimitExceededError, ResultsNotAcceptedError,
            TaskLeaseExpiredError, InvalidTaskTransitionError, TaskNotFoundError.
        """
        if not 1 <= len(assets) <= MAX_BATCH_ASSETS:
            raise InvalidTaskConfigurationError(f"a batch has 1-{MAX_BATCH_ASSETS} assets")
        if any(
            not ASSET_PATH_RE.fullmatch(a.path) or a.asset_type not in INVENTORY_ASSET_TYPES
            for a in assets
        ):
            raise InvalidTaskConfigurationError("a batch contains an invalid asset")
        if len({a.path for a in assets}) != len(assets):
            raise InvalidTaskConfigurationError("a batch contains duplicate assets")
        with self._gateway._transaction(principal) as session:
            task = self._task(session, principal, task_id)
            self._require_current(task, attempt)
            self._tasks._require_running_scan(
                session, task, principal.tenant_id, TaskStatus.COMPLETED
            )
            self._require_supported_source(session, task, principal)
            assets_repo.discard_staged(session, task.id, keep_attempt=attempt)
            assets_repo.stage_assets(session, task.id, attempt, assets)
            staged = assets_repo.staged_count(session, task.id, attempt)
            if staged > MAX_TASK_ASSETS:  # rolls the batch back
                raise self._refuse(
                    AssetLimitExceededError,
                    task,
                    f"A result has at most {MAX_TASK_ASSETS} assets",
                )
            return BatchReceipt(received=len(assets), staged=staged)

    def complete(
        self,
        principal: AgentPrincipal,
        task_id: uuid.UUID,
        *,
        attempt: int,
        asset_count: int,
        truncated: bool,
    ) -> AgentTaskView:
        """Accept the staged result as the source's inventory and complete the task.

        ``truncated`` means the agent stopped at its own limit. Nothing is marked missing
        then, nor for an empty result or a discovery limited to some schemas: the absence
        of an asset would prove nothing.

        Raises:
            AssetCountMismatchError: ``asset_count`` differs from what was received.
            The errors of :meth:`store_batch`. Nothing is changed.
        """
        with self._gateway._transaction(principal) as session:
            task = self._task(session, principal, task_id)
            if task.status is TaskStatus.COMPLETED:
                same = (attempt, asset_count, truncated) == (
                    task.attempt_count,
                    task.result_asset_count,
                    task.result_truncated,
                )
                if same:  # an answer was lost: repeat it
                    return self._gateway._agent_view(session, _view(task, changed=False), principal)
            self._require_current(task, attempt)
            scan: Scan = self._settlement.scans._load(
                session, task.scan_id, principal.tenant_id, lock=True
            )
            self._tasks._require_running_scan(
                session, task, principal.tenant_id, TaskStatus.COMPLETED
            )
            source_id = self._require_supported_source(session, task, principal)
            if assets_repo.staged_count(session, task.id, attempt) != asset_count:
                raise self._refuse(
                    AssetCountMismatchError,
                    task,
                    "The number of assets received differs from the number declared",
                )
            assets_repo.lock_source(session, source_id, principal.tenant_id)
            started_at = task.started_at
            assert started_at is not None  # noqa: S101 - CHECK running_state
            change = assets_repo.accept_staged(
                session,
                task_id=task.id,
                attempt=attempt,
                source_id=source_id,
                tenant_id=principal.tenant_id,
                scan_id=scan.id,
                seen_at=started_at,
                now=self._tasks._now(),
                mark_missing=not truncated and asset_count > 0 and "schemas" not in task.parameters,
            )
            agent_id = str(principal.agent_id)
            self._tasks._complete_in(session, task.id, principal.tenant_id, agent_id)
            task.result_asset_count = asset_count
            task.result_truncated = truncated
            session.add(
                AuditLog(
                    tenant_id=principal.tenant_id,
                    actor=principal.actor,
                    action=ACTION_INVENTORY_RECORDED,
                    resource_type="data_source",
                    resource_id=str(source_id),
                    event_metadata={
                        "agent_id": agent_id,
                        "scan_id": str(scan.id),
                        "task_id": str(task.id),
                        "attempt": attempt,
                        "assets": change.assets,
                        "new": change.new,
                        "missing": change.missing,
                        "truncated": truncated,
                    },
                )
            )
            session.flush()
            self._settlement.settle_in(session, scan, principal.actor)
            session.refresh(task)
            view = self._gateway._agent_view(session, _view(task), principal)
        logger.info(
            "Recorded an inventory: assets=%d new=%d missing=%d truncated=%s",
            change.assets,
            change.new,
            change.missing,
            truncated,
        )
        return view
