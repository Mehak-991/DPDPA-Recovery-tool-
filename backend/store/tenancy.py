"""Tenant context of a database transaction (Day 25, row-level security).

Every tenant table has a row-level security policy that compares the row's tenant with the
setting ``app.tenant_id`` of the current transaction. :func:`begin` sets it. Without it a
query sees no tenant rows at all and cannot insert any, so a forgotten filter or a
forgotten context fails closed instead of returning another tenant's data.

* The setting is **local to the transaction**: it cannot leak to the next user of a pooled
  connection.
* Two questions have to be answered before a tenant is known. Each has a small database
  function that runs with the table owner's rights and returns only identifiers:
  :func:`tenant_of_certificate` (agent authentication) and :func:`tenant_directory` (the
  maintenance scheduler and the admin command line). See docs/database.md for which login
  may call which.

What this does not do: the application chooses the tenant, so a compromised application
process can choose any. Row-level security protects against missing filters, not against
someone who already controls the process. The table owner and superusers are not subject to
the policies; the application must not connect as either.
"""

import logging
import uuid
from collections.abc import Callable, Iterable
from contextlib import AbstractContextManager
from typing import Final

from sqlalchemy import text
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

TENANT_SETTING: Final = "app.tenant_id"


def begin(
    session: Session, tenant_id: uuid.UUID | None, *, lock_timeout_ms: int | None = None
) -> None:
    """Bind the session's current transaction to ``tenant_id``.

    ``None`` means no tenant: only the two lookup functions below work then.
    """
    if session.get_bind().dialect.name != "postgresql":
        return
    settings = {TENANT_SETTING: "" if tenant_id is None else str(tenant_id)}
    if lock_timeout_ms is not None:
        settings["lock_timeout"] = f"{int(lock_timeout_ms)}ms"
    calls = ", ".join(f"set_config(:n{i}, :v{i}, true)" for i in range(len(settings)))
    values: dict[str, str] = {}
    for i, (name, value) in enumerate(settings.items()):
        values[f"n{i}"], values[f"v{i}"] = name, value
    session.execute(text(f"SELECT {calls}"), values)


def tenant_of_certificate(session: Session, fingerprint_sha256: str) -> uuid.UUID | None:
    """The tenant of the agent registered with this certificate, whatever its status."""
    found: uuid.UUID | None = session.scalar(
        text("SELECT public.agent_tenant(:fingerprint)"), {"fingerprint": fingerprint_sha256}
    )
    return found


def tenant_directory(session: Session) -> list[tuple[uuid.UUID, str]]:
    """Id and name of every tenant, ordered by name."""
    rows = session.execute(text("SELECT id, name FROM public.tenant_directory() ORDER BY name"))
    return [(row[0], row[1]) for row in rows]


def tenant_ids(
    transaction: Callable[[uuid.UUID | None], AbstractContextManager[Session]],
) -> list[uuid.UUID]:
    """Every tenant's id, read in a transaction of its own."""
    with transaction(None) as session:
        return [tenant_id for tenant_id, _ in tenant_directory(session)]


def for_each_tenant(tenants: Iterable[uuid.UUID], work: Callable[[uuid.UUID], None]) -> None:
    """Run ``work`` for every tenant. A failing tenant does not stop the others; the first
    error is raised at the end, so the pass is still reported as failed."""
    first: Exception | None = None
    for tenant_id in tenants:
        try:
            work(tenant_id)
        except Exception as exc:
            logger.warning(
                "Maintenance of one tenant failed (%s); continuing with the others",
                type(exc).__name__,
            )
            first = first or exc
    if first is not None:
        raise first
