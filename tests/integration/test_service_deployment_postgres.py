"""Day 17: service start-up, restart and termination against the real PostgreSQL.

The scheduler runs as real ``python -m backend.agent_gateway.maintenance --loop``
processes against the throwaway test database (never the application database). A
helper process holding the cluster advisory lock plays an active replica; killing it
hard plays a crash. Synthetic data only.
"""

# ruff: noqa: F811 - pytest fixtures imported from the agent-channel tests

import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Engine, create_engine, text, update
from sqlalchemy.engine import URL
from sqlalchemy.orm import Session, sessionmaker

from agent.runtime import RunResult
from backend.agent_gateway import LeaseRecoveryService
from backend.agent_gateway.preflight import (
    DatabaseNotReady,
    current_heads,
    expected_heads,
    wait_for_database,
)
from backend.agent_gateway.scheduler import ADVISORY_LOCK_KEY
from backend.store.models import ScanTask
from backend.store.models.enums import TaskStatus
from tests.integration.test_agent_channel_postgres import (  # noqa: F401 - fixtures used by name
    Org,
    app,
    factory,
    org,
    task_row,
)
from tests.integration.test_agent_runtime_postgres import (
    Agent,
    BlockingHandler,
    in_thread,
    registry,
    scan_task_id,
    task_actions,
)

REPO = Path(__file__).resolve().parents[2]
SENTINEL = "zz-deploy-pw-sentinel"
WAIT_SECONDS = 60.0


def read(path: Path) -> dict[str, Any]:
    try:
        data: dict[str, Any] = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    return data


def wait_for(condition: Any, what: str, timeout: float = WAIT_SECONDS) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            pytest.fail(f"timed out waiting for {what}")
        time.sleep(0.1)


def service_env(url: URL, status: Path, **extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("MAINTENANCE_")}
    env.update(
        DATABASE_URL=url.render_as_string(hide_password=False),
        MAINTENANCE_STATUS_FILE=str(status),
        MAINTENANCE_INTERVAL_SECONDS="5",
        MAINTENANCE_STARTUP_TIMEOUT_SECONDS="20",
        LOG_FORMAT="json",
    )
    env.update(extra)
    return env


def start_scheduler(env: dict[str, str]) -> subprocess.Popen[str]:
    """``Popen.pid`` may be a launcher (Windows venvs start the real interpreter as a
    child, which dies with it); the status file records the real process id."""
    return subprocess.Popen(
        [sys.executable, "-m", "backend.agent_gateway.maintenance", "--loop"],
        cwd=REPO,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


LOCK_HOLDER = """
import sys, time
from sqlalchemy import create_engine, text
engine = create_engine(sys.argv[1])
conn = engine.connect()
assert conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": int(sys.argv[2])}).scalar()
conn.commit()
print("locked", flush=True)
time.sleep(600)
"""


@pytest.fixture
def lock_holder(test_db_url: URL) -> Iterator[subprocess.Popen[str]]:
    """Another process holding the maintenance lock (an active replica mid-pass)."""
    proc = subprocess.Popen(  # noqa: S603 - fixed interpreter and inline script
        [
            sys.executable,
            "-c",
            LOCK_HOLDER,
            test_db_url.render_as_string(hide_password=False),
            str(ADVISORY_LOCK_KEY),
        ],
        cwd=REPO,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None and proc.stdout.readline().strip() == "locked"
    yield proc
    proc.kill()
    proc.wait(timeout=10)


def stop(proc: subprocess.Popen[str]) -> tuple[int, str]:
    """Stop gracefully where the platform allows it; returns (exit code, output)."""
    if os.name == "posix":
        proc.send_signal(signal.SIGTERM)
    else:  # Windows has no SIGTERM for child processes: this is a hard kill
        proc.terminate()
    out, err = proc.communicate(timeout=30)
    return proc.returncode, out + err


# --------------------------------------------------------------------------- preflight


def test_preflight_accepts_the_migrated_test_database(engine: Engine) -> None:
    assert current_heads(engine) == expected_heads()
    assert wait_for_database(engine, timeout_seconds=5) is True


def test_preflight_detects_an_outdated_schema(engine: Engine) -> None:
    with pytest.raises(DatabaseNotReady) as info:
        wait_for_database(engine, timeout_seconds=5, heads=lambda: frozenset({"future"}))
    assert info.value.reason == "schema_outdated"


def test_preflight_gives_up_on_an_unreachable_database(test_db_url: URL) -> None:
    dead = create_engine(
        test_db_url.set(port=1, password=SENTINEL), connect_args={"connect_timeout": 1}
    )
    try:
        with pytest.raises(DatabaseNotReady) as info:
            wait_for_database(dead, timeout_seconds=0)
    finally:
        dead.dispose()
    assert info.value.reason == "unreachable" and SENTINEL not in str(info.value)


def test_scheduler_process_exits_4_when_the_database_is_unreachable(
    test_db_url: URL, tmp_path: Path
) -> None:
    status = tmp_path / "status.json"
    env = service_env(
        test_db_url.set(port=1, password=SENTINEL),
        status,
        MAINTENANCE_STARTUP_TIMEOUT_SECONDS="2",
        DB_CONNECT_TIMEOUT="1",
    )
    done = subprocess.run(
        [sys.executable, "-m", "backend.agent_gateway.maintenance", "--loop"],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 4
    data = read(status)
    assert data["state"] == "failed" and data["last_error"] == "startup:unreachable"
    output = done.stdout + done.stderr
    assert SENTINEL not in output and SENTINEL not in status.read_text()
    assert "Traceback" not in output
    messages = [json.loads(line)["message"] for line in done.stderr.splitlines() if line]
    assert "Maintenance scheduler cannot start: database unreachable" in messages
    health = subprocess.run(
        [sys.executable, "-m", "backend.agent_gateway.maintenance", "--health-check"],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert health.returncode == 1 and health.stdout.strip() == "unhealthy: state failed"


# --------------------------------------------------------------------------- restarts


def test_standby_never_duplicates_and_takes_over_after_a_crash(
    test_db_url: URL, tmp_path: Path, lock_holder: subprocess.Popen[str]
) -> None:
    status = tmp_path / "status.json"
    env = service_env(test_db_url, status)
    proc = start_scheduler(env)
    try:
        # While another process holds the lock, this one skips every pass.
        wait_for(lambda: read(status).get("passes_skipped", 0) >= 1, "a skipped pass")
        data = read(status)
        assert data["role"] == "standby" and data["passes_run"] == 0
        assert data["state"] == "running"  # pid: on Windows, the venv launcher's child

        healthy = subprocess.run(
            [sys.executable, "-m", "backend.agent_gateway.maintenance", "--health-check"],
            cwd=REPO,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert healthy.returncode == 0, healthy.stdout

        # The active replica crashes (no unlock): the server releases its lock.
        lock_holder.kill()
        lock_holder.wait(timeout=10)
        wait_for(lambda: read(status).get("passes_run", 0) >= 1, "a pass after the crash")
        data = read(status)
        assert data["role"] == "active" and data["consecutive_failures"] == 0
        assert "last_success_at" in data
    finally:
        code, output = stop(proc)
    if os.name == "posix":  # graceful SIGTERM: clean exit and a final status
        assert code == 0 and read(status)["state"] == "stopped"
    assert "Traceback" not in output


def test_a_killed_scheduler_does_not_block_its_restart(test_db_url: URL, tmp_path: Path) -> None:
    status = tmp_path / "status.json"
    env = service_env(test_db_url, status)
    first = start_scheduler(env)
    try:
        wait_for(lambda: read(status).get("passes_run", 0) >= 1, "the first process's pass")
        first_pid = read(status)["pid"]
    finally:
        first.kill()  # hard kill: no shutdown, no unlock
        first.communicate(timeout=30)
    second = start_scheduler(env)
    try:
        wait_for(
            lambda: (
                read(status).get("pid") not in (None, first_pid)
                and read(status).get("passes_run", 0) >= 1
            ),
            "the restarted process's pass",
        )
        assert read(status)["role"] == "active"
    finally:
        stop(second)


# --------------------------------------------------------------------------- agent restart


def test_restarted_agent_never_re_executes_a_task_it_was_running(
    app: Any, factory: sessionmaker[Session], org: Org
) -> None:
    """A restart keeps the agent's identity (certificate). The task the old process was
    running is not handed out again while its lease is valid; after the lease expires
    and recovery returns it to the pool, the restarted agent runs it exactly once."""
    agent_id, cert = org.agent()
    task_id = scan_task_id(factory, org.scan())
    stuck = BlockingHandler()
    before = Agent(app, cert, registry(stuck), shutdown_grace_seconds=0)
    thread, out = in_thread(before.runtime.run_once)
    assert stuck.started.wait(WAIT_SECONDS)
    before.runtime.request_stop()  # the process goes away without reporting
    thread.join(WAIT_SECONDS)
    assert out == [RunResult.ABANDONED] and stuck.finished.wait(WAIT_SECONDS)
    assert task_row(factory, task_id).status is TaskStatus.RUNNING

    done = BlockingHandler()
    done.release.set()
    after = Agent(app, cert, registry(done))  # same identity, new process
    assert after.runtime.run_once() is RunResult.IDLE
    assert done.runs == 0

    with factory.begin() as s:  # the old process's lease runs out
        s.execute(
            update(ScanTask)
            .where(ScanTask.id == task_id)
            .values(lease_expires_at=ScanTask.claimed_at + text("interval '1 microsecond'"))
        )
    LeaseRecoveryService(factory).recover(tenant_id=org.tenant_id)
    with factory.begin() as s:  # skip the retry back-off for the test
        s.execute(update(ScanTask).where(ScanTask.id == task_id).values(next_retry_at=None))

    assert after.runtime.run_once() is RunResult.COMPLETED
    row = task_row(factory, task_id)
    assert row.status is TaskStatus.COMPLETED and row.assigned_agent_id == str(agent_id)
    assert stuck.runs == 1 and done.runs == 1
    assert task_actions(factory, task_id).count("task.completed") == 1
