"""Start-up check of the maintenance scheduler's database (Day 17).

``python -m backend.agent_gateway.maintenance --loop`` calls :func:`wait_for_database`
before its first pass:

* **PostgreSQL only.** The cluster-wide advisory lock needs PostgreSQL; on any other
  database the scheduler would run without cross-process exclusion, so it refuses to
  start (``not_postgresql``, a configuration error).
* **Reachable.** Connection failures are retried with a growing delay (1, 2, 4 ... up to
  10 seconds) until ``MAINTENANCE_STARTUP_TIMEOUT_SECONDS``, then ``unreachable``.
* **Migrated.** The database's Alembic revision must equal the code's head revision;
  otherwise ``schema_outdated`` at once (waiting would not fix it).

Only exception class names are logged; the URL, host and messages never are.
"""

import logging
import time
from collections.abc import Callable
from pathlib import Path
from typing import Final

from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Engine
from sqlalchemy.exc import SQLAlchemyError

import backend.store

logger = logging.getLogger(__name__)

REASONS: Final = ("not_postgresql", "unreachable", "schema_outdated")
MAX_RETRY_DELAY_SECONDS: Final = 10.0
MIGRATIONS_DIR: Final = Path(backend.store.__file__).resolve().parent / "migrations"


def _sleep(seconds: float) -> bool:
    time.sleep(seconds)
    return False


class DatabaseNotReady(Exception):
    """The database cannot be used yet. ``reason`` is one of :data:`REASONS`."""

    def __init__(self, reason: str) -> None:
        if reason not in REASONS:
            raise ValueError("unknown reason")
        super().__init__(f"database not ready ({reason})")
        self.reason = reason


def expected_heads() -> frozenset[str]:
    """The head revision(s) of the migrations shipped with this code."""
    return frozenset(ScriptDirectory(str(MIGRATIONS_DIR)).get_heads())


def current_heads(engine: Engine) -> frozenset[str]:
    with engine.connect() as conn:
        return frozenset(MigrationContext.configure(conn).get_current_heads())


def wait_for_database(
    engine: Engine,
    *,
    timeout_seconds: float,
    sleep: Callable[[float], bool] | None = None,
    monotonic: Callable[[], float] = time.monotonic,
    heads: Callable[[], frozenset[str]] = expected_heads,
) -> bool:
    """Return ``True`` when the database is ready, ``False`` if ``sleep`` reported a stop
    request while waiting; raise :class:`DatabaseNotReady` otherwise.

    ``sleep(seconds)`` waits and returns ``True`` if the caller wants to stop.
    """
    sleep = sleep or _sleep
    if engine.dialect.name != "postgresql":
        raise DatabaseNotReady("not_postgresql")
    deadline = monotonic() + timeout_seconds
    delay = 1.0
    while True:
        try:
            current = current_heads(engine)
            break
        except SQLAlchemyError as exc:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise DatabaseNotReady("unreachable") from None
            wait = min(delay, remaining)
            logger.warning(
                "Database not reachable at start-up (%s); retrying in %.0fs",
                type(exc).__name__,
                wait,
            )
            if sleep(wait):
                return False
            delay = min(delay * 2, MAX_RETRY_DELAY_SECONDS)
    if current != heads():
        raise DatabaseNotReady("schema_outdated")
    logger.info("Database ready (PostgreSQL, schema at head)")
    return True
