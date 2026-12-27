"""Day 17: maintenance scheduler deployment: start-up database check, status, CLI."""

import json
import logging
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError

import backend.agent_gateway.maintenance as maintenance
import backend.agent_gateway.preflight as preflight
from backend.agent_gateway.preflight import DatabaseNotReady, expected_heads, wait_for_database
from backend.agent_gateway.scheduler import MaintenanceScheduler, PassReport
from backend.agent_gateway.scheduler_status import PASS_ALLOWANCE_SECONDS, SchedulerStatus
from backend.common.config import Settings
from tests.unit.test_maintenance_scheduler import FakeHealth, FakeLock, FakeRecovery

SECRET = "zz-scheduler-deploy-sentinel"  # noqa: S105 - fake sentinel


@pytest.fixture(autouse=True)
def _enabled_loggers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Alembic's fileConfig (integration fixtures) disables loggers that already exist."""
    for name in (
        "backend.agent_gateway.scheduler",
        "backend.agent_gateway.preflight",
        "backend.agent_gateway.maintenance",
    ):
        monkeypatch.setattr(logging.getLogger(name), "disabled", False)


def settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {"database_url": None, "maintenance_interval_seconds": 5}
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[call-arg]


class FakeEngine:
    class dialect:
        name = "postgresql"


class Clock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> bool:
        self.sleeps.append(seconds)
        self.now += seconds
        return False


def flaky(failures: int, heads: frozenset[str]) -> Any:
    calls = {"n": 0}

    def current(engine: Any) -> frozenset[str]:
        calls["n"] += 1
        if calls["n"] <= failures:
            raise OperationalError("SELECT 1", {}, Exception(f"host db-{SECRET}"))
        return heads

    return current


HEAD = frozenset({"4c1e7a90d2f6"})


# --------------------------------------------------------------------------- preflight


def test_the_code_head_is_the_current_migration_head() -> None:
    assert expected_heads() == HEAD


def test_non_postgresql_databases_are_refused() -> None:
    with pytest.raises(DatabaseNotReady) as info:
        wait_for_database(create_engine("sqlite://"), timeout_seconds=5)
    assert info.value.reason == "not_postgresql"


def test_unreachable_database_is_retried_with_growing_delays(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    clock = Clock()
    monkeypatch.setattr(preflight, "current_heads", flaky(4, HEAD))
    with caplog.at_level(logging.WARNING, logger="backend.agent_gateway.preflight"):
        ready = wait_for_database(
            FakeEngine(),  # type: ignore[arg-type]
            timeout_seconds=60,
            sleep=clock.sleep,
            monotonic=clock.monotonic,
            heads=lambda: HEAD,
        )
    assert ready is True and clock.sleeps == [1.0, 2.0, 4.0, 8.0]
    assert "OperationalError" in caplog.text and SECRET not in caplog.text


def test_database_still_unreachable_at_the_deadline() -> None:
    clock = Clock()
    preflight_current = flaky(100, HEAD)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(preflight, "current_heads", preflight_current)
        with pytest.raises(DatabaseNotReady) as info:
            wait_for_database(
                FakeEngine(),  # type: ignore[arg-type]
                timeout_seconds=20,
                sleep=clock.sleep,
                monotonic=clock.monotonic,
                heads=lambda: HEAD,
            )
    assert info.value.reason == "unreachable"
    assert clock.sleeps == [1.0, 2.0, 4.0, 8.0, 5.0] and clock.now == 20.0
    assert SECRET not in str(info.value)


def test_outdated_schema_fails_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = Clock()
    monkeypatch.setattr(preflight, "current_heads", flaky(0, frozenset({"older"})))
    with pytest.raises(DatabaseNotReady) as info:
        wait_for_database(
            FakeEngine(),  # type: ignore[arg-type]
            timeout_seconds=60,
            sleep=clock.sleep,
            monotonic=clock.monotonic,
            heads=lambda: HEAD,
        )
    assert info.value.reason == "schema_outdated" and clock.sleeps == []


def test_a_stop_request_ends_the_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(preflight, "current_heads", flaky(100, HEAD))
    ready = wait_for_database(
        FakeEngine(),  # type: ignore[arg-type]
        timeout_seconds=60,
        sleep=lambda seconds: True,
        heads=lambda: HEAD,
    )
    assert ready is False


def test_startup_settings_are_bounded() -> None:
    assert settings().maintenance_startup_timeout_seconds == 60
    assert settings().log_format == "text" and settings().maintenance_status_file is None
    for bad in ({"maintenance_startup_timeout_seconds": 601}, {"log_format": "xml"}):
        with pytest.raises(ValueError):
            settings(**bad)


# --------------------------------------------------------------------------- status


def read(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text())
    return data


def test_status_tracks_role_successes_and_failures(tmp_path: Path) -> None:
    path = tmp_path / "status.json"
    status = SchedulerStatus(path, interval_seconds=30, startup_timeout_seconds=60)
    assert read(path)["state"] == "starting"
    assert read(path)["stale_after_seconds"] == 60 + 30 + PASS_ALLOWANCE_SECONDS

    status.pass_finished(PassReport(ran=True, recovered=3, recovery_failed=1), 30)
    data = read(path)
    assert data["role"] == "active" and data["passes_run"] == 1 and data["tasks_recovered"] == 3
    assert data["recovery_failed"] == 1 and data["consecutive_failures"] == 0
    assert data["last_success_at"] == data["last_pass_at"]
    assert data["stale_after_seconds"] == 30 + PASS_ALLOWANCE_SECONDS

    status.pass_finished(PassReport(ran=False, skipped_reason="locked_elsewhere"), 30)
    assert read(path)["role"] == "standby" and read(path)["passes_skipped"] == 1

    failed = PassReport(ran=False, errors=("lock:OperationalError",))
    status.pass_finished(failed, 60)
    status.pass_finished(failed, 120)
    data = read(path)
    assert data["role"] == "unknown" and data["consecutive_failures"] == 2
    assert data["last_error"] == "lock:OperationalError"
    assert data["stale_after_seconds"] == 120 + PASS_ALLOWANCE_SECONDS

    status.pass_crashed("KeyError", 240)
    assert read(path)["last_error"] == "pass:KeyError"
    status.startup_failed("unreachable")
    assert read(path)["state"] == "failed" and read(path)["last_error"] == "startup:unreachable"


def test_scheduler_notifies_its_observer_and_survives_a_broken_one(tmp_path: Path) -> None:
    path = tmp_path / "status.json"
    status = SchedulerStatus(path, interval_seconds=5, startup_timeout_seconds=0)
    sched = MaintenanceScheduler(
        lambda: None,  # type: ignore[arg-type, return-value]
        settings=settings(),
        lock=FakeLock(),
        health=FakeHealth(),
        recovery=FakeRecovery(),
        observer=status,
    )
    sched.start()
    try:
        for _ in range(200):
            if path.exists() and read(path).get("passes_run"):
                break
            sched.sleep(0.01)
    finally:
        assert sched.stop(timeout=5)
    data = read(path)
    assert data["state"] == "stopped" and data["passes_run"] >= 1 and data["role"] == "active"

    class Broken:
        def __getattr__(self, name: str) -> Any:
            def fail(*args: Any) -> None:
                raise OSError(SECRET)

            return fail

    broken = MaintenanceScheduler(
        lambda: None,  # type: ignore[arg-type, return-value]
        settings=settings(),
        lock=FakeLock(),
        health=FakeHealth(),
        recovery=FakeRecovery(),
        observer=Broken(),
    )
    broken.start()
    assert broken.stop(timeout=5)
    assert broken.passes >= 1


# --------------------------------------------------------------------------- run_scheduler


def _run(tmp_path: Path, check: Any) -> tuple[int, dict[str, Any]]:
    path = tmp_path / "status.json"
    s = settings(maintenance_status_file=path)
    code = maintenance.run_scheduler(lambda: None, s, check_database=check)  # type: ignore[arg-type, return-value]
    return code, read(path)


@pytest.fixture
def restore_signals() -> Any:
    import signal

    previous = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    yield
    for sig, handler in previous.items():
        signal.signal(sig, handler)


@pytest.mark.usefixtures("restore_signals")
def test_database_not_ready_exits_4_and_marks_the_status_failed(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    for reason in ("unreachable", "schema_outdated"):

        def check(sleep: Any, reason: str = reason) -> bool:
            raise DatabaseNotReady(reason)

        with caplog.at_level(logging.ERROR, logger="backend.agent_gateway.maintenance"):
            code, data = _run(tmp_path, check)
        assert code == 4
        assert data["state"] == "failed" and data["last_error"] == f"startup:{reason}"
        assert f"database {reason}" in caplog.text


@pytest.mark.usefixtures("restore_signals")
def test_non_postgresql_is_a_configuration_error(tmp_path: Path) -> None:
    def check(sleep: Any) -> bool:
        raise DatabaseNotReady("not_postgresql")

    assert _run(tmp_path, check)[0] == 2


@pytest.mark.usefixtures("restore_signals")
def test_stop_during_startup_exits_cleanly(tmp_path: Path) -> None:
    code, data = _run(tmp_path, lambda sleep: False)
    assert code == 0 and data["state"] == "stopped"


# --------------------------------------------------------------------------- CLI


def _cli_env(monkeypatch: pytest.MonkeyPatch, **env: str) -> None:
    """Settings from the environment only: an empty DATABASE_URL overrides any .env."""
    from backend.common import config

    monkeypatch.setenv("DATABASE_URL", "")
    monkeypatch.delenv("MAINTENANCE_STATUS_FILE", raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    config.get_settings.cache_clear()


@pytest.fixture
def fresh_settings() -> Any:
    from backend.common import config

    config.get_settings.cache_clear()
    yield
    config.get_settings.cache_clear()


@pytest.mark.usefixtures("fresh_settings")
def test_cli_health_check(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli_env(monkeypatch)
    assert maintenance.main(["--health-check"]) == 1
    assert "MAINTENANCE_STATUS_FILE is not set" in capsys.readouterr().out

    path = tmp_path / "status.json"
    _cli_env(monkeypatch, MAINTENANCE_STATUS_FILE=str(path))
    assert maintenance.main(["--health-check"]) == 1
    SchedulerStatus(path, interval_seconds=30, startup_timeout_seconds=60).state("running")
    assert maintenance.main(["--health-check"]) == 0
    assert capsys.readouterr().out.splitlines()[-1].startswith("healthy: state running")


@pytest.mark.usefixtures("fresh_settings")
def test_cli_health_check_with_invalid_settings_is_unhealthy(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli_env(monkeypatch, MAINTENANCE_INTERVAL_SECONDS=SECRET)
    assert maintenance.main(["--health-check"]) == 1
    assert SECRET not in capsys.readouterr().out


@pytest.mark.usefixtures("fresh_settings")
def test_cli_without_database_url_is_a_configuration_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from backend.store import database

    def clear() -> None:  # both are lru_cached: earlier tests may have filled them
        database.get_session_factory.cache_clear()
        database.get_engine.cache_clear()

    clear()
    _cli_env(monkeypatch)
    try:
        for mode in ("--loop", "--once"):
            assert maintenance.main([mode]) == 2
            assert "DATABASE_URL is not set" in capsys.readouterr().out
    finally:
        clear()


@pytest.mark.usefixtures("fresh_settings")
def test_cli_loop_unexpected_errors_exit_1_with_the_class_only(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import backend.store.database as database

    def boom(*args: Any, **kwargs: Any) -> int:
        raise KeyError(SECRET)

    _cli_env(monkeypatch)
    monkeypatch.setattr(database, "get_session_factory", lambda: "factory")
    monkeypatch.setattr(maintenance, "run_scheduler", boom)
    with caplog.at_level(logging.ERROR, logger="backend.agent_gateway.maintenance"):
        assert maintenance.main(["--loop"]) == 1
    assert "(KeyError)" in caplog.text and SECRET not in caplog.text
