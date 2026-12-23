"""Maintenance scheduler (Day 16) with fake services: no database needed."""

import logging
import threading
import time
import uuid
from typing import Any

import pytest

from backend.agent_gateway import maintenance
from backend.agent_gateway.health import HealthPassResult
from backend.agent_gateway.recovery import RecoveredTask, RecoveryOutcome, RecoveryReason
from backend.agent_gateway.recovery import RecoveryResult as Result
from backend.agent_gateway.scheduler import (
    ADVISORY_LOCK_KEY,
    MaintenanceScheduler,
    NoClusterLock,
    PassReport,
    PostgresAdvisoryLock,
)
from backend.common.config import Settings
from backend.orchestrator.errors import ScanPersistenceError
from backend.store.models import TaskStatus

SENTINEL = "zz-tenant-sentinel-5550001234"


@pytest.fixture(autouse=True)
def _enabled_loggers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Alembic's fileConfig (integration fixtures) disables loggers that already exist."""
    for name in ("backend.agent_gateway.scheduler", "backend.agent_gateway.recovery"):
        monkeypatch.setattr(logging.getLogger(name), "disabled", False)


def settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "maintenance_interval_seconds": 5,
        "maintenance_max_backoff_seconds": 60,
        "maintenance_recovery_batch_limit": 2,
        "maintenance_max_batches_per_pass": 3,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def recovered(outcome: RecoveryOutcome = RecoveryOutcome.RETRY_SCHEDULED) -> RecoveredTask:
    return RecoveredTask(
        task_id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        previous_agent_id=SENTINEL,
        from_status=TaskStatus.RUNNING,
        reason=RecoveryReason.LEASE_EXPIRED,
        outcome=outcome,
    )


class FakeHealth:
    def __init__(self, *results: Any) -> None:
        self.results = list(results)
        self.calls = 0

    def evaluate(self, *, tenant_id: uuid.UUID | None = None) -> HealthPassResult:
        self.calls += 1
        result = self.results.pop(0) if self.results else HealthPassResult(1, 0, 0)
        if isinstance(result, BaseException):
            raise result
        return result


class FakeRecovery:
    def __init__(self, *results: Any, on_call: Any = None) -> None:
        self.results = list(results)
        self.calls: list[int] = []
        self.excluded: list[set[uuid.UUID]] = []
        self.on_call = on_call

    def recover(
        self, *, tenant_id: uuid.UUID | None = None, limit: int = 100, exclude: Any = ()
    ) -> Result:
        self.calls.append(limit)
        self.excluded.append(set(exclude))
        if self.on_call is not None:
            self.on_call()
        result = self.results.pop(0) if self.results else Result((), 0)
        if isinstance(result, BaseException):
            raise result
        return result


class FakeLock:
    def __init__(self, *, available: bool = True, error: BaseException | None = None) -> None:
        self.available = available
        self.error = error
        self.held = False
        self.acquired = 0
        self.released = 0

    def acquire(self) -> bool:
        if self.error is not None:
            raise self.error
        if not self.available or self.held:
            return False
        self.held = True
        self.acquired += 1
        return True

    def release(self) -> None:
        self.held = False
        self.released += 1


def scheduler(
    health: Any = None, recovery: Any = None, lock: Any = None, **overrides: Any
) -> MaintenanceScheduler:
    return MaintenanceScheduler(
        lambda: None,  # type: ignore[arg-type, return-value]  # never used with fakes
        settings=settings(**overrides),
        health=health or FakeHealth(),
        recovery=recovery or FakeRecovery(),
        lock=lock or NoClusterLock(),
    )


# --------------------------------------------------------------------------- one pass


def test_a_pass_runs_health_then_recovery() -> None:
    order: list[str] = []
    health = FakeHealth()
    health.evaluate = lambda **_: order.append("health") or HealthPassResult(3, 1, 0)  # type: ignore[method-assign]
    recovery = FakeRecovery(on_call=lambda: order.append("recovery"))
    report = scheduler(health, recovery).run_pass()
    assert order == ["health", "recovery"]
    assert report.ran and report.ok and report.health == HealthPassResult(3, 1, 0)


def test_full_batches_are_drained_up_to_the_cap() -> None:
    full = Result((recovered(), recovered(RecoveryOutcome.RELEASED)), 0)
    recovery = FakeRecovery(full, full, full, full)
    report = scheduler(recovery=recovery).run_pass()
    assert recovery.calls == [2, 2, 2]  # max 3 batches of the batch limit
    assert (report.batches, report.recovered) == (3, 6)
    assert report.outcomes == {"retry_scheduled": 3, "released": 3}


def test_draining_stops_at_the_first_partial_batch() -> None:
    recovery = FakeRecovery(
        Result((recovered(), recovered()), 0), Result((recovered(RecoveryOutcome.EXHAUSTED),), 1)
    )
    report = scheduler(recovery=recovery).run_pass()
    assert (report.batches, report.recovered, report.recovery_skipped) == (2, 3, 1)
    assert report.outcomes == {"retry_scheduled": 2, "exhausted": 1}


def test_isolated_task_failures_are_reported() -> None:
    report = scheduler(recovery=FakeRecovery(Result((), 0, failed=2))).run_pass()
    assert report.ok and report.recovery_failed == 2


def test_failed_tasks_are_excluded_from_later_batches_of_the_pass() -> None:
    poison = uuid.uuid4()
    full = Result((recovered(), recovered()), 0, failed=1, failed_task_ids=(poison,))
    recovery = FakeRecovery(full, Result((), 0))
    report = scheduler(recovery=recovery).run_pass()
    assert recovery.excluded == [set(), {poison}]
    assert report.recovery_failed == 1


def test_health_failure_does_not_skip_recovery() -> None:
    recovery = FakeRecovery(Result((recovered(),), 0))
    report = scheduler(FakeHealth(ScanPersistenceError("db down")), recovery).run_pass()
    assert report.errors == ("health:ScanPersistenceError",)
    assert report.health is None and report.recovered == 1


def test_recovery_failure_is_reported_not_raised() -> None:
    report = scheduler(recovery=FakeRecovery(RuntimeError(SENTINEL))).run_pass()
    assert report.ran and report.errors == ("recovery:RuntimeError",)
    assert SENTINEL not in repr(report)


def test_overlapping_pass_in_the_same_process_is_skipped() -> None:
    entered, release = threading.Event(), threading.Event()

    def block() -> None:
        entered.set()
        release.wait(5)

    sched = scheduler(recovery=FakeRecovery(on_call=block))
    thread = threading.Thread(target=sched.run_pass)
    thread.start()
    assert entered.wait(5)
    assert sched.run_pass() == PassReport(ran=False, skipped_reason="in_progress")
    release.set()
    thread.join(5)
    assert sched.passes == 1


def test_pass_is_skipped_while_another_process_holds_the_lock() -> None:
    health, recovery = FakeHealth(), FakeRecovery()
    report = scheduler(health, recovery, FakeLock(available=False)).run_pass()
    assert report == PassReport(ran=False, skipped_reason="locked_elsewhere")
    assert health.calls == 0 and recovery.calls == []


def test_lock_is_released_after_each_pass_even_on_errors() -> None:
    lock = FakeLock()
    sched = scheduler(FakeHealth(RuntimeError("x")), FakeRecovery(RuntimeError("y")), lock)
    sched.run_pass()
    sched.run_pass()
    assert (lock.acquired, lock.released, lock.held) == (2, 2, False)


def test_lock_acquisition_failure_is_a_failed_pass() -> None:
    report = scheduler(lock=FakeLock(error=ScanPersistenceError("down"))).run_pass()
    assert report == PassReport(ran=False, errors=("lock:ScanPersistenceError",))


def test_stop_request_starts_no_further_batch() -> None:
    full = Result((recovered(), recovered()), 0)
    sched: MaintenanceScheduler

    def stop_after_first() -> None:
        sched.request_stop()

    recovery = FakeRecovery(full, full, on_call=stop_after_first)
    sched = scheduler(recovery=recovery)
    report = sched.run_pass()
    assert recovery.calls == [2] and report.stopped_early


# --------------------------------------------------------------------------- loop


def test_backoff_doubles_per_failed_pass_and_is_capped() -> None:
    sched = scheduler()
    waits = []
    for failures in range(6):
        sched.consecutive_failures = failures
        waits.append(sched.next_wait())
    assert waits == [5, 10, 20, 40, 60, 60]


def test_loop_keeps_running_after_failures_and_resets_backoff() -> None:
    health = FakeHealth(RuntimeError("1"), RuntimeError("2"), HealthPassResult(1, 0, 0))
    sched = scheduler(health)
    waits: list[float] = []

    def fake_wait(timeout: float | None = None) -> bool:
        waits.append(timeout or 0)
        if len(waits) == 3:
            sched.request_stop()
        return sched._stop.is_set()

    sched._stop.wait = fake_wait  # type: ignore[method-assign]
    sched.run_forever()
    assert sched.passes == 3 and health.calls == 3
    assert [round(w) for w in waits] == [10, 20, 5]
    assert sched.consecutive_failures == 0


def test_loop_survives_an_unexpected_crash() -> None:
    sched = scheduler()
    calls = {"n": 0}

    def crash() -> PassReport:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("bug")
        sched.request_stop()
        return PassReport(ran=True)

    sched.run_pass = crash  # type: ignore[method-assign]
    sched._stop.wait = lambda timeout=None: sched._stop.is_set()  # type: ignore[method-assign]
    sched.run_forever()
    assert calls["n"] == 2


def test_start_runs_periodically_and_stop_is_graceful() -> None:
    sched = scheduler()
    sched.interval = 0.05
    sched.start()
    deadline = time.monotonic() + 5
    while sched.passes < 3 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert sched.passes >= 3
    with pytest.raises(RuntimeError):
        sched.start()  # already running
    assert sched.stop(timeout=5)
    passes = sched.passes
    time.sleep(0.2)
    assert sched.passes == passes  # nothing runs after stop


def test_stop_waits_for_a_running_pass_to_finish() -> None:
    entered, release = threading.Event(), threading.Event()
    finished: list[bool] = []

    def block() -> None:
        entered.set()
        release.wait(5)
        finished.append(True)

    sched = scheduler(recovery=FakeRecovery(on_call=block))
    sched.start()
    assert entered.wait(5)
    assert not sched.stop(timeout=0.1)  # still inside the pass
    release.set()
    assert sched.stop(timeout=5) and finished == [True]


def test_logs_are_counts_only(caplog: pytest.LogCaptureFixture) -> None:
    recovery = FakeRecovery(Result((recovered(),), 0), RuntimeError(f"password={SENTINEL}"))
    sched = scheduler(recovery=recovery)
    sched._stop.wait = lambda timeout=None: (
        sched._stop.is_set()
        or (  # type: ignore[method-assign]
            sched.passes >= 2 and (sched.request_stop() or True)
        )
    )
    with caplog.at_level(logging.DEBUG, logger="backend.agent_gateway.scheduler"):
        sched.run_forever()
    text = caplog.text
    assert "recovered=1" in text and "retry_scheduled=1" in text
    assert "Maintenance step recovery failed (RuntimeError)" in text
    assert SENTINEL not in text


# --------------------------------------------------------------------------- settings, CLI


def test_settings_defaults_and_bounds() -> None:
    s = Settings(_env_file=None)
    assert (
        s.maintenance_interval_seconds,
        s.maintenance_recovery_batch_limit,
        s.maintenance_max_batches_per_pass,
        s.maintenance_max_backoff_seconds,
    ) == (30, 100, 10, 300)
    for bad in (
        {"maintenance_interval_seconds": 4},
        {"maintenance_recovery_batch_limit": 1001},
        {"maintenance_max_batches_per_pass": 0},
        {"maintenance_interval_seconds": 120, "maintenance_max_backoff_seconds": 60},
    ):
        with pytest.raises(ValueError):
            Settings(_env_file=None, **bad)


def test_cli_requires_exactly_one_mode() -> None:
    for argv in ([], ["--once", "--loop"]):
        with pytest.raises(SystemExit):
            maintenance.main(argv)


def test_cli_reports_invalid_settings_without_values(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from backend.common import config

    config.get_settings.cache_clear()
    monkeypatch.setenv("MAINTENANCE_INTERVAL_SECONDS", "zz-bad-999")
    try:
        assert maintenance.main(["--loop"]) == 2
    finally:
        config.get_settings.cache_clear()
    out = capsys.readouterr().out
    assert "maintenance_interval_seconds" in out and "zz-bad-999" not in out


def test_cli_loop_runs_the_scheduler_until_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    import backend.store.database as database

    seen: dict[str, Any] = {}

    def fake_run(factory: Any, s: Settings) -> int:
        seen["settings"] = s
        return 0

    monkeypatch.setattr(database, "get_session_factory", lambda: "factory")
    monkeypatch.setattr(maintenance, "run_scheduler", fake_run)
    assert maintenance.main(["--loop"]) == 0
    assert isinstance(seen["settings"], Settings)


def test_advisory_lock_key_is_a_fixed_signed_bigint() -> None:
    assert -(2**63) <= ADVISORY_LOCK_KEY < 2**63
    assert repr(PostgresAdvisoryLock(lambda: None)) == "PostgresAdvisoryLock()"  # type: ignore[arg-type, return-value]


def test_run_scheduler_stops_gracefully_on_a_signal(monkeypatch: pytest.MonkeyPatch) -> None:
    import signal

    events: list[str] = []

    class FakeScheduler:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def request_stop(self) -> None:
            events.append("stop requested")

        def run_forever(self) -> None:
            signal.raise_signal(signal.SIGINT)  # as if Ctrl+C / SIGTERM arrived
            events.append("loop returned")

    previous = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    monkeypatch.setattr(maintenance, "MaintenanceScheduler", FakeScheduler)
    try:
        # Day 17: the start-up database check is injected (it has its own tests).
        assert (
            maintenance.run_scheduler(
                lambda: None,  # type: ignore[arg-type, return-value]
                settings(),
                check_database=lambda sleep: True,
            )
            == 0
        )
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    assert events == ["stop requested", "loop returned"]
