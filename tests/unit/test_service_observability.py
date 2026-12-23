"""Day 17: safe logs, the status file and the health check (agent and Core copies)."""

import json
import logging
import os
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

import agent.runtime.observability as agent_obs
import backend.common.observability as core_obs

SENTINEL = "zz-observability-secret-sentinel"
MODULES = pytest.mark.parametrize("obs", [agent_obs, core_obs], ids=["agent", "core"])


def _code(module: ModuleType) -> str:
    source = Path(str(module.__file__)).read_text(encoding="utf-8")
    _, _, code = source.partition('"""\n\nimport contextlib')
    assert code, "module layout changed"
    return code


def test_agent_and_core_copies_are_identical_below_the_docstring() -> None:
    assert _code(agent_obs) == _code(core_obs)


def _record(message: str, *args: object, exc: BaseException | None = None) -> logging.LogRecord:
    exc_info = (type(exc), exc, exc.__traceback__) if exc is not None else None
    return logging.LogRecord("svc.test", logging.ERROR, __file__, 1, message, args, exc_info)


def _raised() -> BaseException:
    try:
        raise RuntimeError(f"connect failed for postgres://app:{SENTINEL}@db.internal/x")
    except RuntimeError as exc:
        return exc


@MODULES
def test_json_lines_carry_fixed_fields_and_no_traceback(obs: ModuleType) -> None:
    line = obs.JsonLogFormatter("unit").format(_record("Pass failed (%s)", "X", exc=_raised()))
    entry = json.loads(line)
    assert set(entry) == {"ts", "level", "logger", "service", "message", "exc_type"}
    assert entry["message"] == "Pass failed (X)" and entry["exc_type"] == "RuntimeError"
    assert entry["service"] == "unit" and entry["level"] == "ERROR"
    assert SENTINEL not in line and "Traceback" not in line and "\n" not in line


@MODULES
def test_text_lines_keep_only_the_exception_class(obs: ModuleType) -> None:
    record = _record("Pass failed", exc=_raised())
    record.stack_info = f"stack with {SENTINEL}"
    line = obs.SafeTextFormatter().format(record)
    assert line.endswith("Pass failed [exception RuntimeError]")
    assert SENTINEL not in line and "Traceback" not in line
    assert record.exc_info is not None  # the record is left intact for other handlers


@MODULES
def test_unknown_log_format_is_rejected(obs: ModuleType) -> None:
    with pytest.raises(ValueError):
        obs.build_formatter("xml", service="unit")


@MODULES
def test_configure_logging_leaves_an_existing_setup_alone(obs: ModuleType) -> None:
    root = logging.getLogger()
    before = list(root.handlers)
    assert before  # pytest's capture handlers
    obs.configure_logging("json", service="unit", level="nonsense")
    assert root.handlers == before


@MODULES
def test_status_file_is_written_atomically_with_mode_0600(obs: ModuleType, tmp_path: Path) -> None:
    path = tmp_path / "status.json"
    status = obs.StatusFile(path, service="unit", stale_after_seconds=60, wall=lambda: 1000.0)
    status.update({"state": "running"}, increment={"passes": 2})
    status.update(increment={"passes": 1})
    data = json.loads(path.read_text())
    assert data["state"] == "running" and data["passes"] == 3
    assert data["service"] == "unit" and data["pid"] == os.getpid()
    assert data["updated_at"] == "1970-01-01T00:16:40+00:00"
    assert data["stale_after_seconds"] == 60
    assert [p.name for p in tmp_path.iterdir()] == ["status.json"]  # no temp files left
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600


@MODULES
def test_status_write_failures_are_logged_once_and_never_raise(
    obs: ModuleType, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    log = logging.getLogger("svc.status-test")
    status = obs.StatusFile(
        tmp_path / "missing-dir" / "status.json", service="unit", stale_after_seconds=60, log=log
    )
    with caplog.at_level(logging.INFO, logger="svc.status-test"):
        status.update({"state": "running"})
        status.update({"state": "running"})
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1 and "FileNotFoundError" in warnings[0].getMessage()
    assert "missing-dir" not in caplog.text


def _write(path: Path, **fields: Any) -> Path:
    data: dict[str, Any] = {
        "updated_at": "1970-01-01T00:16:40+00:00",
        "stale_after_seconds": 60,
        "state": "running",
    }
    data.update(fields)
    path.write_text(json.dumps(data))
    return path


@MODULES
def test_health_check_outcomes(obs: ModuleType, tmp_path: Path) -> None:
    path = tmp_path / "status.json"
    assert obs.check_status(path, wall=lambda: 1000.0)[0] is False  # no file
    _write(path)
    assert obs.check_status(path, wall=lambda: 1030.0) == (True, "state running, updated 30s ago")
    healthy, reason = obs.check_status(path, wall=lambda: 1061.0)
    assert not healthy and reason.startswith("stale: last update 61s ago (limit 60s)")
    assert obs.check_status(path, wall=lambda: 1061.0, max_age=120)[0] is True
    for state in ("stopped", "failed", "unauthorized"):
        _write(path, state=state)
        assert obs.check_status(path, wall=lambda: 1001.0) == (False, f"state {state}")
    for state in ("starting", "stopping"):
        _write(path, state=state)
        assert obs.check_status(path, wall=lambda: 1001.0)[0] is True
    _write(path)
    assert obs.check_status(path, wall=lambda: 1001.0, extra=lambda d, n: "custom")[1] == "custom"


@MODULES
def test_health_check_rejects_damaged_status_files(obs: ModuleType, tmp_path: Path) -> None:
    path = tmp_path / "status.json"
    for content in ("not json", "{}", '{"updated_at": "never", "stale_after_seconds": 1}', "[]"):
        path.write_text(content)
        assert obs.check_status(path) == (False, "status file invalid")
    path.write_bytes(b" " * (obs.MAX_STATUS_BYTES + 1))
    assert obs.check_status(path) == (False, "status file invalid")
