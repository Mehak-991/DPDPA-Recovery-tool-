"""Database probe behind ``/health`` and ``/ready`` (Day 19).

Both endpoints are unauthenticated, so the probe is cheap to call and says little:

* **Bounded load.** One probe runs at a time and its result is reused for
  ``PROBE_TTL_SECONDS``; callers cannot turn health checks into database load.
* **Bounded time.** It uses its own unpooled engine with short timeouts
  (:func:`backend.store.database.build_probe_engine`).
* **Safe output.** Responses hold fixed keywords. Logs hold the exception class name
  only, and only when the state changes.
"""

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from typing import Final, Literal

from sqlalchemy import Engine, text
from sqlalchemy.exc import ProgrammingError, SQLAlchemyError

from backend.agent_gateway.preflight import expected_heads, login_is_restricted
from backend.common.config import get_settings
from backend.store.database import DatabaseNotConfiguredError, build_probe_engine

logger = logging.getLogger(__name__)

PROBE_TTL_SECONDS: Final = 2.0


@dataclass(frozen=True, slots=True)
class DatabaseStatus:
    database: Literal["ok", "unavailable", "unsafe_login"]
    """``unsafe_login`` (production only): the login owns the tables or can rewrite the
    audit log, so the database's own protections do not apply to it (Day 25)."""
    schema: Literal["ok", "outdated", "unknown"]
    """``outdated``: not at this code's Alembic revision (older, newer or unreadable)."""

    @property
    def reachable(self) -> bool:
        return self.database != "unavailable"

    @property
    def ready(self) -> bool:
        return self.database == "ok" and self.schema == "ok"


UNAVAILABLE: Final = DatabaseStatus("unavailable", "unknown")


class DatabaseProbe:
    def __init__(
        self,
        engine_factory: Callable[[], Engine],
        *,
        heads: Callable[[], frozenset[str]] = expected_heads,
        ttl_seconds: float = PROBE_TTL_SECONDS,
        monotonic: Callable[[], float] = time.monotonic,
        restricted_login: bool = False,
    ) -> None:
        self._restricted_login = restricted_login
        self._engine_factory = engine_factory
        self._heads = heads
        self._ttl = ttl_seconds
        self._monotonic = monotonic
        self._lock = threading.Lock()
        self._engine: Engine | None = None
        self._expected: frozenset[str] | None = None
        self._last: tuple[float, DatabaseStatus] | None = None

    def check(self) -> DatabaseStatus:
        """The current state, at most ``ttl_seconds`` plus one probe old."""
        last = self._last
        if last is not None and self._monotonic() - last[0] < self._ttl:
            return last[1]
        # While another request probes, answer with the previous result instead of
        # queueing: a hanging database must not tie up the server's worker threads.
        if not self._lock.acquire(blocking=last is None):
            assert last is not None  # noqa: S101 - blocking acquire always succeeds
            return last[1]
        try:
            last = self._last
            if last is not None and self._monotonic() - last[0] < self._ttl:
                return last[1]  # another request finished a probe while this one waited
            status, cause = self._probe()
            if last is None or last[1] != status:
                self._log(status, cause)
            self._last = (self._monotonic(), status)
            return status
        finally:
            self._lock.release()

    def _probe(self) -> tuple[DatabaseStatus, str | None]:
        try:
            if self._engine is None:
                self._engine = self._engine_factory()
            if self._expected is None:
                self._expected = self._heads()
            with self._engine.connect() as conn:
                conn.execute(text("SELECT 1"))
                try:
                    rows = conn.execute(text("SELECT version_num FROM alembic_version"))
                    current = frozenset(rows.scalars())
                except ProgrammingError as exc:  # no such table, or no SELECT privilege
                    return DatabaseStatus("ok", "outdated"), type(exc.orig).__name__
                schema: Literal["ok", "outdated"] = (
                    "ok" if current == self._expected else "outdated"
                )
                if self._restricted_login and schema == "ok" and not login_is_restricted(conn):
                    return DatabaseStatus("unsafe_login", schema), None
        except (SQLAlchemyError, DatabaseNotConfiguredError) as exc:
            return UNAVAILABLE, type(exc).__name__
        return DatabaseStatus("ok", schema), None

    @staticmethod
    def _log(status: DatabaseStatus, cause: str | None) -> None:
        level = logging.INFO if status.ready else logging.WARNING
        suffix = f" ({cause})" if cause else ""
        logger.log(
            level, "Database probe: database=%s schema=%s%s", status.database, status.schema, suffix
        )


@lru_cache
def get_database_probe() -> DatabaseProbe:
    return DatabaseProbe(
        lambda: build_probe_engine(get_settings()),
        restricted_login=get_settings().is_production,
    )
