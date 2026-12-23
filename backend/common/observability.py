"""Operational visibility for a long-running Core service: safe logs and a status file.

Standard library only. **Mirror** of ``agent/runtime/observability.py``: the Core and
the agent never import each other's code (separate trust zones and images), so each
keeps a copy, and ``tests/unit/test_service_observability.py`` fails if the code below
this docstring differs.

* **Logs.** :func:`configure_logging` installs one stderr handler with either a plain
  text or a JSON-lines formatter. Both drop exception tracebacks and stack traces and
  keep only the exception class name, because tracebacks can carry local values (paths,
  hosts, SQL). Messages themselves are already sanitized by the code that logs them.
* **Status file.** :class:`StatusFile` keeps a small JSON document (timestamps, states
  and counts only: no identifiers, names, hosts or messages) and rewrites it
  atomically with mode 0600 on every update. A failed write is logged once and never
  stops the service.
* **Health check.** :func:`check_status` reads that file for ``--health-check``: healthy
  when it was updated within its own ``stale_after_seconds`` (or ``max_age``) and the
  state is not a terminal one. Exit 0 healthy, 1 unhealthy (the Docker convention).
"""

import contextlib
import json
import logging
import os
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

LOG_FORMATS: Final = ("text", "json")
TEXT_FORMAT: Final = "%(asctime)s %(levelname)s %(name)s %(message)s"
MAX_STATUS_BYTES: Final = 64 * 1024
UNHEALTHY_STATES: Final = frozenset({"stopped", "failed", "unauthorized"})
STATUS_FORMAT_VERSION: Final = 1


def utc_iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, UTC).isoformat(timespec="seconds")


def _exception_type(record: logging.LogRecord) -> str | None:
    exc = record.exc_info
    if exc and exc[0] is not None:
        return exc[0].__name__
    return None


class SafeTextFormatter(logging.Formatter):
    """``asctime level logger message``; an exception becomes ``[exception Class]``."""

    def __init__(self) -> None:
        super().__init__(TEXT_FORMAT)

    def format(self, record: logging.LogRecord) -> str:
        saved = record.exc_info, record.exc_text, record.stack_info
        record.exc_info = record.exc_text = record.stack_info = None
        try:
            line = super().format(record)
        finally:
            record.exc_info, record.exc_text, record.stack_info = saved
        exc_type = _exception_type(record)
        return f"{line} [exception {exc_type}]" if exc_type else line


class JsonLogFormatter(logging.Formatter):
    """One JSON object per line: ``ts level logger service message`` (+ ``exc_type``)."""

    def __init__(self, service: str) -> None:
        super().__init__()
        self.service = service

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "service": self.service,
            "message": record.getMessage(),
        }
        exc_type = _exception_type(record)
        if exc_type:
            entry["exc_type"] = exc_type
        return json.dumps(entry, ensure_ascii=True, separators=(",", ":"))


def build_formatter(log_format: str, *, service: str) -> logging.Formatter:
    if log_format == "json":
        return JsonLogFormatter(service)
    if log_format == "text":
        return SafeTextFormatter()
    raise ValueError("log format must be 'text' or 'json'")


def configure_logging(log_format: str, *, service: str, level: str = "INFO") -> None:
    """Install the service's log handler on the root logger.

    Like :func:`logging.basicConfig`, this does nothing when the root logger already has
    handlers (for example under a test runner). An unknown ``level`` falls back to INFO
    with a warning.
    """
    handler = logging.StreamHandler()
    handler.setFormatter(build_formatter(log_format, service=service))
    known = isinstance(logging.getLevelNamesMapping().get(level.upper()), int)
    logging.basicConfig(level=level.upper() if known else logging.INFO, handlers=[handler])
    if not known:
        logging.getLogger(__name__).warning("Unknown log level; using INFO")


def write_status_atomically(path: Path, data: Mapping[str, Any]) -> None:
    """Replace ``path`` with ``data`` as JSON: temp file (0600) in the same directory,
    fsync, then rename. Readers see the old or the new document, never a partial one."""
    payload = json.dumps(data, sort_keys=True, ensure_ascii=True).encode("ascii")
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".status-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


class StatusFile:
    """A thread-safe status document, rewritten on every update.

    Callers pass only timestamps, states and counts. ``updated_at`` and ``pid`` are
    maintained here; ``stale_after_seconds`` tells the health check how long the
    service expects to go between updates.
    """

    def __init__(
        self,
        path: Path,
        *,
        service: str,
        stale_after_seconds: float,
        wall: Callable[[], float] = time.time,
        log: logging.Logger | None = None,
    ) -> None:
        self.path = path
        self._wall = wall
        self._log = log or logging.getLogger(__name__)
        self._lock = threading.Lock()
        self._failing = False
        now = wall()
        self._data: dict[str, Any] = {
            "format": STATUS_FORMAT_VERSION,
            "service": service,
            "pid": os.getpid(),
            "started_at": utc_iso(now),
            "updated_at": utc_iso(now),
            "state": "starting",
            "stale_after_seconds": int(stale_after_seconds),
        }

    def __repr__(self) -> str:
        return "StatusFile()"

    def now_iso(self) -> str:
        return utc_iso(self._wall())

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._data)

    def update(
        self,
        fields: Mapping[str, Any] | None = None,
        *,
        increment: Mapping[str, int] | None = None,
    ) -> None:
        with self._lock:
            if fields:
                self._data.update(fields)
            for name, step in (increment or {}).items():
                self._data[name] = int(self._data.get(name, 0)) + step
            self._data["updated_at"] = utc_iso(self._wall())
            if "stale_after_seconds" in self._data:
                self._data["stale_after_seconds"] = int(self._data["stale_after_seconds"])
            snapshot = dict(self._data)
            try:
                write_status_atomically(self.path, snapshot)
            except OSError as exc:
                if not self._failing:
                    self._log.warning("Status file could not be written (%s)", type(exc).__name__)
                self._failing = True
                return
            if self._failing:
                self._log.info("Status file is writable again")
            self._failing = False


def check_status(
    path: Path,
    *,
    max_age: float | None = None,
    wall: Callable[[], float] = time.time,
    extra: Callable[[Mapping[str, Any], float], str | None] | None = None,
) -> tuple[bool, str]:
    """``(healthy, reason)`` for the status file at ``path``. ``reason`` is safe to print.

    ``extra`` may add a service-specific check: it gets the document and the current
    time and returns a reason to fail, or ``None``.
    """
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_STATUS_BYTES + 1)
    except FileNotFoundError:
        return False, "no status file (service not started, or status disabled)"
    except OSError as exc:
        return False, f"status file unreadable ({type(exc).__name__})"
    try:
        if len(raw) > MAX_STATUS_BYTES:
            raise ValueError("too large")
        data = json.loads(raw)
        updated = datetime.fromisoformat(data["updated_at"]).timestamp()
        limit = float(max_age if max_age is not None else data["stale_after_seconds"])
        state = str(data.get("state", "unknown"))
    except (ValueError, TypeError, KeyError, AttributeError):
        return False, "status file invalid"
    now = wall()
    age = max(0.0, now - updated)
    if age > limit:
        return False, f"stale: last update {int(age)}s ago (limit {int(limit)}s), state {state}"
    if state in UNHEALTHY_STATES:
        return False, f"state {state}"
    if extra is not None:
        problem = extra(data, now)
        if problem is not None:
            return False, problem
    return True, f"state {state}, updated {int(age)}s ago"
