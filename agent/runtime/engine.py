"""Scanner Agent execution engine: one task at a time, pull-based.

Lifecycle of one task (:meth:`AgentRuntime.run_once`):

1. ``claim-next`` for the task types this agent has handlers for (the Core's
   ``SKIP LOCKED`` claim guarantees no other agent receives the same task);
2. ``start`` (the Core checks ownership, lease, scan status and attempts). **Nothing
   executes before a successful claim and start.** A refused start releases the task;
3. the :class:`LeaseKeeper` confirms the lease and keeps renewing it in the background;
4. parameters are validated and the handler runs in a worker thread;
5. the outcome is reported (``completed``, or ``failed`` with a predefined category and
   short code) **only while the lease is still confirmed**. An outcome with an inventory
   is uploaded in batches and then confirmed (Day 20). If ownership was lost
   (expired, recovered, cancelled with its scan, agent revoked), the outcome is
   discarded and never reported as success.

Shutdown (:meth:`AgentRuntime.request_stop`): no new claims; a claimed task that has
not started is released; a running task has ``shutdown_grace_seconds`` to finish and
report, after which it is abandoned unreported (its lease lapses and Day 14 recovery
returns it to the pool). A 401 from the Core stops the runtime at once.

Logs contain task ids, outcomes, categories and counts only.

An optional :class:`RuntimeObserver` (Day 17: the status file) is told about check-ins,
heartbeats, loop iterations and state changes. Observer errors never affect the runtime.
"""

import logging
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Any, Final, Protocol

from agent.runtime.core_client import (
    ASSET_BATCH_SIZE,
    AgentUnauthorized,
    AssetUpload,
    CoreClient,
    CoreError,
    CoreRequestRejected,
    CoreUnavailable,
    TaskConflict,
    TaskInfo,
)
from agent.runtime.errors import TaskFailure
from agent.runtime.handlers import (
    CancelToken,
    Inventory,
    TaskCancelled,
    TaskContext,
    TaskHandlerRegistry,
    TaskOutcome,
    UnsupportedTaskTypeError,
)
from agent.runtime.lease import LeaseKeeper

logger = logging.getLogger(__name__)

REPORT_ATTEMPTS: Final = 3
JOIN_STEP_SECONDS: Final = 0.2
RESULT_REFUSALS: Final = frozenset(
    {"results_not_accepted", "asset_count_mismatch", "asset_limit_exceeded"}
)
"""409 codes about the result itself: the task is still ours, so its failure is reported."""


class RunResult(StrEnum):
    IDLE = "idle"
    COMPLETED = "completed"
    FAILED = "failed"
    """The task's failure was reported to the Core."""
    RELEASED = "released"
    ABANDONED = "abandoned"
    """Ownership lost or shutdown: nothing was reported; Core recovery takes over."""
    UNREPORTED = "unreported"
    """The handler finished but the Core never confirmed the report."""
    CORE_UNAVAILABLE = "core_unavailable"
    UNAUTHORIZED = "unauthorized"
    STOPPED = "stopped"


class RuntimeObserver(Protocol):
    """Receives runtime events (counts and states only; never task data)."""

    def state(self, name: str) -> None: ...

    def checked_in(self, heartbeat_interval_seconds: float) -> None: ...

    def check_in_failed(self) -> None: ...

    def heartbeat(self, ok: bool) -> None: ...

    def cycle(self, result: "RunResult") -> None: ...


class _ResultRejected(Exception):
    """The Core refused the result, not the task."""


@dataclass
class _Holder:
    outcome: TaskOutcome | None = None
    error: BaseException | None = None


class AgentRuntime:
    def __init__(
        self,
        client: CoreClient,
        handlers: TaskHandlerRegistry,
        *,
        lease_seconds: int = 300,
        lease_renew_seconds: float | None = None,
        poll_seconds: float = 10.0,
        shutdown_grace_seconds: float = 30.0,
        report_retry_seconds: float = 2.0,
        clock: Callable[[], float] = time.monotonic,
        observer: RuntimeObserver | None = None,
    ) -> None:
        self._client = client
        self._observer = observer
        self._handlers = handlers
        self._lease_seconds = lease_seconds
        self._lease_renew = lease_renew_seconds
        self._poll = poll_seconds
        self._grace = shutdown_grace_seconds
        self._report_retry = report_retry_seconds
        self._clock = clock
        self._stopping = threading.Event()
        self._stop_requested_at: float | None = None
        self._unauthorized = False
        self.last_outcome: TaskOutcome | None = None
        """The latest successful handler outcome (kept on the agent only)."""

    def __repr__(self) -> str:
        return "AgentRuntime()"

    def _notify(self, event: str, *args: Any) -> None:
        if self._observer is None:
            return
        try:
            getattr(self._observer, event)(*args)
        except Exception as exc:  # observability must never stop the agent
            logger.debug("Runtime observer failed (%s)", type(exc).__name__)

    # ------------------------------------------------------------------ control

    @property
    def stopping(self) -> bool:
        return self._stopping.is_set()

    def request_stop(self) -> None:
        if not self._stopping.is_set():
            self._stop_requested_at = self._clock()
            self._stopping.set()
            logger.info("Shutdown requested")
            self._notify("state", "stopping")

    def _unauthorized_stop(self) -> RunResult:
        if not self._unauthorized:
            logger.error("The Core rejected this agent (401); stopping")
        self._unauthorized = True
        self.request_stop()
        return RunResult.UNAUTHORIZED

    # ------------------------------------------------------------------ one task

    def run_once(self) -> RunResult:
        if self.stopping:
            return RunResult.STOPPED
        try:
            task = self._client.claim_next(self._handlers.task_types())
        except AgentUnauthorized:
            return self._unauthorized_stop()
        except CoreError:
            return RunResult.CORE_UNAVAILABLE
        if task is None:
            return RunResult.IDLE
        logger.info("Claimed task %s (%s)", task.task_id, task.task_type)
        try:
            handler = self._handlers.get(task.task_type)
        except UnsupportedTaskTypeError:
            return self._release(task, "unsupported_task_type")
        if self.stopping:
            return self._release(task, "shutdown")
        try:
            started = self._client.start(task.task_id)
        except AgentUnauthorized:
            return self._unauthorized_stop()
        except CoreUnavailable:
            # Unknown whether the start happened; releasing works only if it did not.
            # Never execute without a confirmed start.
            self._release(task, "start_unconfirmed")
            return RunResult.ABANDONED
        except CoreError as exc:
            return self._release(task, exc.code or "start_refused")
        # Results must name the attempt they belong to.
        return self._execute(replace(task, attempt_count=started.task.attempt_count), handler)

    def _release(self, task: TaskInfo, why: str) -> RunResult:
        try:
            self._client.release(task.task_id)
        except AgentUnauthorized:
            return self._unauthorized_stop()
        except CoreError:
            logger.info("Could not release task %s (%s); leaving it to recovery", task.task_id, why)
            return RunResult.ABANDONED
        logger.info("Released task %s (%s)", task.task_id, why)
        return RunResult.RELEASED

    def _execute(self, task: TaskInfo, handler: Any) -> RunResult:
        cancel = CancelToken()
        keeper = LeaseKeeper(
            self._client, task.task_id, cancel, lease_seconds=self._lease_seconds,
            renew_interval_seconds=self._lease_renew, clock=self._clock,
        )  # fmt: skip
        try:
            if not keeper.start():
                return self._after_loss(keeper)
            context = TaskContext(task, cancel)
            holder = _Holder()
            worker = threading.Thread(
                target=self._run_handler,
                args=(handler, context, holder),
                name=f"task-{task.task_id}",
                daemon=True,
            )
            worker.start()
            while worker.is_alive():
                worker.join(JOIN_STEP_SECONDS)
                if keeper.lost_reason is not None:
                    break
                if self._grace_exceeded():
                    cancel.cancel("shutdown")
                    break
            if worker.is_alive():
                # Lease lost or shutdown grace exceeded: abandon without reporting.
                # The handler stops at its next safe point; it holds no lease.
                logger.warning("Abandoned task %s while running", task.task_id)
                return self._after_loss(keeper)
            if isinstance(holder.error, TaskCancelled) or not keeper.owned():
                return self._after_loss(keeper)
            return self._report(task, keeper, holder)
        finally:
            keeper.stop()

    def _grace_exceeded(self) -> bool:
        started = self._stop_requested_at
        return started is not None and self._clock() - started >= self._grace

    def _after_loss(self, keeper: LeaseKeeper) -> RunResult:
        if keeper.unauthorized:
            return self._unauthorized_stop()
        return RunResult.ABANDONED

    @staticmethod
    def _run_handler(handler: Any, context: TaskContext, holder: _Holder) -> None:
        try:
            parameters = handler.validate(context.task.parameters)
            context.check()
            holder.outcome = handler.run(context, parameters)
        except BaseException as exc:
            holder.error = exc

    # ------------------------------------------------------------------ reporting

    def _report(self, task: TaskInfo, keeper: LeaseKeeper, holder: _Holder) -> RunResult:
        error = holder.error
        outcome = holder.outcome
        if error is None and outcome is not None:
            try:
                if outcome.inventory is not None:
                    problem = self._send_inventory(task, keeper, outcome.inventory)
                else:
                    problem = self._send(task, keeper, lambda: self._client.complete(task.task_id))
            except _ResultRejected:
                failure = TaskFailure("internal", "results_rejected")
            else:
                if problem is not None:
                    return problem
                self.last_outcome = outcome
                logger.info("Task %s completed %s", task.task_id, dict(outcome.summary))
                return RunResult.COMPLETED
        elif isinstance(error, TaskFailure):
            failure = error
        else:
            cause = type(error).__name__ if error is not None else "NoOutcome"
            logger.error("Task %s handler error (%s)", task.task_id, cause)
            failure = TaskFailure("agent_error", "handler_error", cause_type=cause)
        problem = self._send(
            task,
            keeper,
            lambda: self._client.fail(task.task_id, failure.category, failure.code),
        )
        if problem is not None:
            return problem
        logger.info("Task %s failed:%s:%s", task.task_id, failure.category, failure.code)
        return RunResult.FAILED

    def _send_inventory(
        self, task: TaskInfo, keeper: LeaseKeeper, inventory: Inventory
    ) -> RunResult | None:
        """Upload the assets, then confirm them. Batches are safe to repeat, and nothing
        reaches the Core's inventory before the confirmation."""
        assets, attempt = inventory.assets, task.attempt_count
        for first in range(0, len(assets), ASSET_BATCH_SIZE):
            if self._grace_exceeded():
                logger.warning("Abandoned task %s while uploading", task.task_id)
                return RunResult.ABANDONED
            batch = assets[first : first + ASSET_BATCH_SIZE]

            def upload(batch: Sequence[AssetUpload] = batch) -> object:
                self._client.send_assets(task.task_id, attempt, batch)
                return None

            problem = self._send(task, keeper, upload, is_result=True)
            if problem is not None:
                return problem
        return self._send(
            task,
            keeper,
            lambda: self._client.complete_assets(
                task.task_id, attempt, len(assets), inventory.truncated
            ),
            is_result=True,
        )

    def _send(
        self,
        task: TaskInfo,
        keeper: LeaseKeeper,
        send: Callable[[], object],
        *,
        is_result: bool = False,
    ) -> RunResult | None:
        """One report, repeated while the Core is unavailable. ``None`` once confirmed,
        otherwise how the task ended for this agent.

        Raises:
            _ResultRejected: (``is_result``) the Core refused the result itself.
        """
        for attempt in range(1, REPORT_ATTEMPTS + 1):
            if not keeper.owned():
                return self._after_loss(keeper)
            try:
                send()
            except AgentUnauthorized:
                return self._unauthorized_stop()
            except CoreUnavailable:
                if attempt < REPORT_ATTEMPTS and self._report_retry > 0:
                    # Not interrupted by shutdown: a finished outcome is worth reporting.
                    time.sleep(min(self._report_retry * attempt, 5.0))
                continue
            except CoreError as exc:  # TaskGone, TaskConflict, rejected, protocol
                code = exc.code or type(exc).__name__
                if is_result and (
                    isinstance(exc, CoreRequestRejected)
                    or (isinstance(exc, TaskConflict) and exc.code in RESULT_REFUSALS)
                ):
                    logger.error("Core refused the result of task %s (%s)", task.task_id, code)
                    raise _ResultRejected from None
                logger.warning(
                    "Core refused the report for task %s (%s); not reported", task.task_id, code
                )
                return RunResult.UNREPORTED
            return None
        logger.warning("Task %s outcome could not be reported (Core unavailable)", task.task_id)
        return RunResult.UNREPORTED

    # ------------------------------------------------------------------ loop

    def check_in(self) -> int | None:
        """Check in until it succeeds; returns the heartbeat interval, or ``None`` when
        stopping or unauthorized."""
        while not self.stopping:
            try:
                interval = self._client.check_in().heartbeat_interval_seconds
            except AgentUnauthorized:
                self._unauthorized_stop()
                return None
            except CoreError:
                logger.info("Check-in failed: Core unavailable; retrying")
                self._notify("check_in_failed")
                self._stopping.wait(self._poll)
                continue
            logger.info("Checked in with the Core")
            self._notify("checked_in", float(interval))
            return interval
        return None

    def _heartbeat_loop(self, interval: float) -> None:
        while not self._stopping.wait(interval):
            try:
                self._client.heartbeat()
            except AgentUnauthorized:
                self._unauthorized_stop()
                return
            except CoreError:
                logger.info("Heartbeat failed: Core unavailable")
                self._notify("heartbeat", False)
            else:
                self._notify("heartbeat", True)

    def run_forever(
        self, *, max_tasks: int | None = None, stop_when_idle: bool = False
    ) -> RunResult:
        """Check in, heartbeat in the background, and process tasks until stopped, after
        ``max_tasks`` task attempts, or (``stop_when_idle``) when no task is available
        or the Core cannot be reached."""
        interval = self.check_in()
        if interval is None:
            return self._finished(
                RunResult.UNAUTHORIZED if self._unauthorized else RunResult.STOPPED
            )
        heartbeat = threading.Thread(
            target=self._heartbeat_loop, args=(max(1, interval),), name="heartbeat", daemon=True
        )
        heartbeat.start()
        handled = 0
        result = RunResult.STOPPED
        try:
            while not self.stopping:
                result = self.run_once()
                self._notify("cycle", result)
                if result not in (RunResult.IDLE, RunResult.CORE_UNAVAILABLE, RunResult.STOPPED):
                    handled += 1
                if max_tasks is not None and handled >= max_tasks:
                    break
                if stop_when_idle and result in (RunResult.IDLE, RunResult.CORE_UNAVAILABLE):
                    break
                if result not in (RunResult.COMPLETED, RunResult.FAILED):
                    self._stopping.wait(self._poll)
        finally:
            self._stopping.set()
            heartbeat.join(timeout=5)
        return self._finished(RunResult.UNAUTHORIZED if self._unauthorized else result)

    def _finished(self, result: RunResult) -> RunResult:
        self._notify("state", "unauthorized" if result is RunResult.UNAUTHORIZED else "stopped")
        return result
