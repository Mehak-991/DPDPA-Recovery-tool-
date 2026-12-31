"""Day 17: Scanner Agent deployment: start-up checks, status file, health check, CLI.

Certificates are synthetic and generated in memory (``tests.agent_certs``); key files
are written only to pytest's temporary directory.
"""

import json
import logging
import os
import signal
import stat
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

import agent.runtime.__main__ as cli
from agent.runtime import AgentRuntimeConfig, RunResult, RuntimeConfigurationError
from agent.runtime.bootstrap import startup_checks
from agent.runtime.certificates import check_client_certificate
from agent.runtime.status import AgentStatus, health_check, stale_after
from tests.agent_certs import make_cert
from tests.unit.test_agent_runtime import FakeCore, StubHandler, new_task, runtime

REPO = Path(__file__).resolve().parents[2]
SECRET = "zz-deploy-secret-sentinel"  # noqa: S105 - fake sentinel
NOW = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _enabled_loggers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Alembic's fileConfig (integration fixtures) disables loggers that already exist."""
    for name in ("agent.runtime", "agent.runtime.certificates", "agent.runtime.engine"):
        monkeypatch.setattr(logging.getLogger(name), "disabled", False)


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    for name in list(os.environ):
        if name.startswith("DPDPA_AGENT_") or name == "CREDENTIALS_DIRECTORY":
            monkeypatch.delenv(name)
    return monkeypatch


def write_pki(directory: Path, *, not_after: datetime | None = None) -> dict[str, Path]:
    cert = make_cert(
        not_before=NOW - timedelta(days=1), not_after=not_after or NOW + timedelta(days=365)
    )
    paths = {
        "cert": directory / "client.crt",
        "key": directory / "client.key",
        "ca": directory / "ca.pem",
    }
    paths["cert"].write_text(cert.pem)
    paths["key"].write_text(cert.private_key_pem)
    paths["key"].chmod(0o600)  # the agent refuses a key that others can read
    paths["ca"].write_text(cert.pem)
    return paths


def config_for(paths: dict[str, Path], **extra: Any) -> AgentRuntimeConfig:
    return AgentRuntimeConfig(
        core_url="https://core.example",
        client_cert=paths["cert"],
        client_key=paths["key"],
        ca_bundle=paths["ca"],
        **extra,
    )


# --------------------------------------------------------------------------- config


def test_status_file_and_log_format_settings(tmp_path: Path) -> None:
    env = {
        "DPDPA_AGENT_CORE_URL": "https://core.example",
        "DPDPA_AGENT_CLIENT_CERT": "c",
        "DPDPA_AGENT_CLIENT_KEY": "k",
        "DPDPA_AGENT_CA_BUNDLE": "a",
        "DPDPA_AGENT_STATUS_FILE": str(tmp_path / "status.json"),
        "DPDPA_AGENT_LOG_FORMAT": "JSON",
    }
    cfg = AgentRuntimeConfig.from_env(env)
    assert cfg.status_file == tmp_path / "status.json" and cfg.log_format == "json"
    with pytest.raises(RuntimeConfigurationError, match="LOG_FORMAT"):
        AgentRuntimeConfig.from_env({**env, "DPDPA_AGENT_LOG_FORMAT": f"xml-{SECRET}"})


def test_status_file_directory_must_exist(tmp_path: Path) -> None:
    paths = write_pki(tmp_path)
    cfg = config_for(paths, status_file=tmp_path / f"no-dir-{SECRET}" / "status.json")
    with pytest.raises(RuntimeConfigurationError, match="STATUS_FILE") as info:
        cfg.check_files()
    assert SECRET not in str(info.value)


class FakeStat:
    def __init__(self, modes: dict[str, int]) -> None:
        self.modes = modes

    def __call__(self, path: Path) -> os.stat_result:
        mode = self.modes.get(path.name, 0o600)
        return os.stat_result((stat.S_IFREG | mode, 0, 0, 1, 0, 0, 0, 0, 0, 0))


@pytest.mark.parametrize(
    ("name", "mode", "setting"),
    [
        ("client.key", 0o640, "CLIENT_KEY"),
        ("client.key", 0o604, "CLIENT_KEY"),
        ("client.key", 0o610, "CLIENT_KEY"),
        ("client.crt", 0o664, "CLIENT_CERT"),
        ("ca.pem", 0o646, "CA_BUNDLE"),
        ("sources.json", 0o620, "SOURCES_FILE"),
    ],
)
def test_unsafe_file_permissions_refuse_to_start(
    tmp_path: Path, name: str, mode: int, setting: str
) -> None:
    paths = write_pki(tmp_path)
    cfg = config_for(paths, sources_file=tmp_path / "sources.json")
    with pytest.raises(RuntimeConfigurationError, match=setting) as info:
        cfg.check_permissions(posix=True, stat_file=FakeStat({name: mode}), credentials_dir="")
    assert str(tmp_path) not in str(info.value)


def test_safe_file_permissions_pass(tmp_path: Path) -> None:
    paths = write_pki(tmp_path)
    cfg = config_for(paths, sources_file=tmp_path / "sources.json")
    modes = {"client.key": 0o400, "client.crt": 0o644, "ca.pem": 0o444, "sources.json": 0o640}
    cfg.check_permissions(posix=True, stat_file=FakeStat(modes), credentials_dir="")


def test_systemd_credentials_allow_acl_group_bits_but_not_others(tmp_path: Path) -> None:
    creds = tmp_path / "credentials"
    creds.mkdir()
    paths = write_pki(creds)
    cfg = config_for(paths)
    cfg.check_permissions(
        posix=True, stat_file=FakeStat({"client.key": 0o440}), credentials_dir=str(creds)
    )
    with pytest.raises(RuntimeConfigurationError, match="CLIENT_KEY"):
        cfg.check_permissions(
            posix=True, stat_file=FakeStat({"client.key": 0o444}), credentials_dir=str(creds)
        )
    with pytest.raises(RuntimeConfigurationError, match="CLIENT_KEY"):  # elsewhere: strict
        cfg.check_permissions(
            posix=True, stat_file=FakeStat({"client.key": 0o440}), credentials_dir=str(tmp_path)
        )


def test_permission_checks_do_not_apply_on_windows(tmp_path: Path) -> None:
    cfg = config_for(write_pki(tmp_path))
    cfg.check_permissions(posix=False, stat_file=FakeStat({"client.key": 0o777}))


@pytest.mark.skipif(os.name != "posix", reason="real file modes exist on POSIX only")
def test_real_world_readable_key_is_refused(tmp_path: Path) -> None:  # pragma: no cover
    paths = write_pki(tmp_path)
    paths["key"].chmod(0o644)
    with pytest.raises(RuntimeConfigurationError, match="CLIENT_KEY"):
        config_for(paths).check_permissions()
    paths["key"].chmod(0o600)
    config_for(paths).check_permissions()


# --------------------------------------------------------------------------- certificates


def test_valid_certificate_returns_its_expiry(tmp_path: Path) -> None:
    paths = write_pki(tmp_path, not_after=NOW + timedelta(days=200))
    not_after = check_client_certificate(paths["cert"], now=lambda: NOW)
    assert not_after.replace(microsecond=0) == (NOW + timedelta(days=200)).replace(microsecond=0)


def test_expired_and_future_certificates_are_refused(tmp_path: Path) -> None:
    paths = write_pki(tmp_path, not_after=NOW + timedelta(days=10))
    with pytest.raises(RuntimeConfigurationError, match="expired"):
        check_client_certificate(paths["cert"], now=lambda: NOW + timedelta(days=11))
    with pytest.raises(RuntimeConfigurationError, match="not valid yet"):
        check_client_certificate(paths["cert"], now=lambda: NOW - timedelta(days=2))


def test_certificate_close_to_expiry_warns_with_days_only(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    paths = write_pki(tmp_path, not_after=NOW + timedelta(days=5, hours=1))
    with caplog.at_level(logging.WARNING, logger="agent.runtime.certificates"):
        check_client_certificate(paths["cert"], now=lambda: NOW)
    assert "expires in 5 day(s)" in caplog.text
    assert "synthetic-agent" not in caplog.text and str(tmp_path) not in caplog.text


def test_unreadable_or_bogus_certificates_fail_closed(tmp_path: Path) -> None:
    bogus = tmp_path / f"{SECRET}.crt"
    bogus.write_text(f"-----BEGIN CERTIFICATE-----\n{SECRET}\n-----END CERTIFICATE-----\n")
    for path in (bogus, tmp_path / "missing.crt"):
        with pytest.raises(RuntimeConfigurationError, match="CLIENT_CERT") as info:
            check_client_certificate(path)
        assert SECRET not in str(info.value) and str(tmp_path) not in str(info.value)


def test_startup_checks_cover_files_permissions_and_certificate(tmp_path: Path) -> None:
    paths = write_pki(tmp_path)
    assert startup_checks(config_for(paths)) > datetime.now(UTC)
    paths["cert"].unlink()
    with pytest.raises(RuntimeConfigurationError, match="CLIENT_CERT"):
        startup_checks(config_for(paths))


# --------------------------------------------------------------------------- status file


class Wall:
    def __init__(self) -> None:
        self.now = NOW.timestamp()

    def __call__(self) -> float:
        return self.now


def read(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text())
    return data


def test_status_follows_the_runtime_without_identifiers(tmp_path: Path) -> None:
    path = tmp_path / "status.json"
    status = AgentStatus(path, poll_seconds=0.05, request_timeout_seconds=1)
    core = FakeCore()
    task_id = new_task(core)
    agent = runtime(core, StubHandler(), observer=status)
    assert agent.run_forever(max_tasks=1) is RunResult.COMPLETED
    data = read(path)
    assert data["service"] == "scanner-agent" and data["state"] == "stopped"
    assert data["tasks_completed"] == 1 and data["last_task_result"] == "completed"
    assert data["consecutive_core_failures"] == 0
    assert {"last_check_in_at", "last_cycle_at", "last_task_at", "started_at"} <= set(data)
    assert str(task_id) not in path.read_text()


def test_status_counts_core_failures_and_resets_on_contact(tmp_path: Path) -> None:
    path = tmp_path / "status.json"
    status = AgentStatus(path, poll_seconds=1, request_timeout_seconds=1)
    status.check_in_failed()
    status.check_in_failed()
    status.cycle(RunResult.CORE_UNAVAILABLE)
    assert read(path)["consecutive_core_failures"] == 3
    status.heartbeat(False)
    assert read(path)["consecutive_core_failures"] == 4
    status.heartbeat(True)
    data = read(path)
    assert data["consecutive_core_failures"] == 0 and "last_heartbeat_at" in data
    status.checked_in(60)
    assert read(path)["stale_after_seconds"] == stale_after(1, 60, 1) == 212
    for result in (RunResult.FAILED, RunResult.ABANDONED, RunResult.UNREPORTED, RunResult.RELEASED):
        status.cycle(result)
    data = read(path)
    assert [data[f"tasks_{r}"] for r in ("failed", "abandoned", "unreported", "released")] == [
        1,
        1,
        1,
        1,
    ]


def test_unauthorized_agent_is_unhealthy(tmp_path: Path) -> None:
    path = tmp_path / "status.json"
    core = FakeCore()
    core.always_fail["check-in"] = (401, "unauthorized")
    status = AgentStatus(path, poll_seconds=0.05, request_timeout_seconds=1)
    assert runtime(core, observer=status).run_forever() is RunResult.UNAUTHORIZED
    assert read(path)["state"] == "unauthorized"
    assert health_check(path) == (False, "state unauthorized")


def test_health_check_fails_once_the_certificate_expired(tmp_path: Path) -> None:
    path = tmp_path / "status.json"
    wall = Wall()
    AgentStatus(
        path,
        poll_seconds=10,
        request_timeout_seconds=15,
        client_cert_not_after=NOW + timedelta(seconds=30),
        wall=wall,
    ).state("running")
    assert health_check(path, wall=wall)[0] is True
    wall.now += 31
    assert health_check(path, wall=wall) == (False, "client certificate expired")


def test_a_broken_observer_never_stops_the_runtime() -> None:
    class Broken:
        def __getattr__(self, name: str) -> Any:
            def fail(*args: Any) -> None:
                raise OSError(SECRET)

            return fail

    core = FakeCore()
    new_task(core)
    assert runtime(core, observer=Broken()).run_forever(max_tasks=1) is RunResult.COMPLETED


# --------------------------------------------------------------------------- CLI


def test_cli_health_check_reads_only_the_status_file(
    clean_env: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["--health-check"]) == 1
    assert "DPDPA_AGENT_STATUS_FILE is not set" in capsys.readouterr().out
    path = tmp_path / "status.json"
    clean_env.setenv("DPDPA_AGENT_STATUS_FILE", str(path))
    assert cli.main(["--health-check"]) == 1  # not written yet
    AgentStatus(path, poll_seconds=10, request_timeout_seconds=15).state("running")
    assert cli.main(["--health-check"]) == 0
    assert capsys.readouterr().out.splitlines()[-1].startswith("healthy: state running")
    assert cli.main(["--health-check", "--max-age", "-1"]) == 1


def test_cli_missing_certificates_exit_2_without_paths(
    clean_env: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    clean_env.setenv("DPDPA_AGENT_CORE_URL", "https://core.example")
    for name in ("CLIENT_CERT", "CLIENT_KEY", "CA_BUNDLE"):
        clean_env.setenv(f"DPDPA_AGENT_{name}", str(tmp_path / f"{SECRET}-{name}.pem"))
    with caplog.at_level(logging.ERROR, logger="agent.runtime"):
        assert cli.main([]) == 2
    assert "DPDPA_AGENT_CLIENT_CERT does not name a readable file" in caplog.text
    assert SECRET not in caplog.text


def test_cli_unexpected_errors_exit_1_with_the_class_only(
    clean_env: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def boom(once: bool) -> int:
        raise KeyError(SECRET)

    clean_env.setattr(cli, "_run", boom)
    with caplog.at_level(logging.ERROR, logger="agent.runtime"):
        assert cli.main([]) == 1
    assert "Agent failed unexpectedly (KeyError)" in caplog.text and SECRET not in caplog.text


def test_cli_writes_status_and_stops_gracefully_on_a_signal(
    clean_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    paths = write_pki(tmp_path)
    status_path = tmp_path / "status.json"
    clean_env.setenv("DPDPA_AGENT_CORE_URL", "https://core.example")
    clean_env.setenv("DPDPA_AGENT_CLIENT_CERT", str(paths["cert"]))
    clean_env.setenv("DPDPA_AGENT_CLIENT_KEY", str(paths["key"]))
    clean_env.setenv("DPDPA_AGENT_CA_BUNDLE", str(paths["ca"]))
    clean_env.setenv("DPDPA_AGENT_STATUS_FILE", str(status_path))
    seen: dict[str, Any] = {}

    class FakeRuntime:
        def __init__(self, observer: Any) -> None:
            self.observer = observer
            self.stopped = False

        def request_stop(self) -> None:
            self.stopped = True
            self.observer.state("stopping")

        def run_forever(self, **kwargs: Any) -> RunResult:
            seen["before"] = read(status_path)
            signal.raise_signal(signal.SIGINT)  # as if Ctrl+C / SIGTERM arrived
            seen["stopped"] = self.stopped
            self.observer.state("stopped")
            return RunResult.STOPPED

    def fake_build(config: AgentRuntimeConfig, *, observer: Any, checked: bool) -> FakeRuntime:
        assert checked
        return FakeRuntime(observer)

    clean_env.setattr(cli, "build_runtime", fake_build)
    previous = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    try:
        assert cli.main([]) == 0
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    assert seen["stopped"] is True
    assert seen["before"]["state"] == "starting" and "client_cert_not_after" in seen["before"]
    assert read(status_path)["state"] == "stopped"


def test_agent_process_exits_2_on_invalid_configuration() -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("DPDPA_AGENT_")}
    env["DPDPA_AGENT_CORE_URL"] = f"http://user:{SECRET}@core.example"
    env["DPDPA_AGENT_LOG_FORMAT"] = "json"
    for name in ("CLIENT_CERT", "CLIENT_KEY", "CA_BUNDLE"):
        env[f"DPDPA_AGENT_{name}"] = "unused.pem"
    done = subprocess.run(
        [sys.executable, "-m", "agent.runtime", "--once"],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 2
    lines = [json.loads(line) for line in done.stderr.splitlines() if line.strip()]
    assert (
        lines and lines[-1]["level"] == "ERROR" and "DPDPA_AGENT_CORE_URL" in lines[-1]["message"]
    )
    assert SECRET not in done.stderr + done.stdout and "Traceback" not in done.stderr
