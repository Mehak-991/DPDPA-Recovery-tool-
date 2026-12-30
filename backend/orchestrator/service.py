"""Scan lifecycle service: create, start, complete, fail, cancel and query scans.

Core-side only. It manages ``scans`` rows and their audit trail. It never connects to
a client data source, never imports Scanner Agent connectors and never handles sampled
content. Execution happens in the agent, and the agent reports outcomes back.

Transactions and concurrency:

* **Session factory.** The service receives a session factory (dependency injection;
  no global session). Each operation runs in **one transaction** that commits on
  success and rolls back on any error, so a status change and its audit event are
  written together or not at all.
* **Row locks.** State transitions re-read the scan with ``SELECT ... FOR UPDATE``. Two
  competing requests are serialised. The second one sees the first one's result and
  is validated against it, so two conflicting terminal states can never both be
  committed.
* **Lock timeout.** On PostgreSQL a ``lock_timeout`` bounds the wait on a locked scan. A
  timeout becomes :class:`ScanPersistenceError` (retryable), never a partial update.
* **Safe errors.** Database errors are wrapped in :class:`ScanPersistenceError` without
  the driver message (no SQL, parameters, hosts or users).

Scans are always addressed with ``(scan_id, tenant_id)``. A scan of another tenant is
reported as not found, so tenants cannot probe each other's scan ids.
"""

import re
import uuid
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from backend.orchestrator.errors import (
    DataSourceNotFoundError,
    InvalidScanConfigurationError,
    OrchestratorError,
    ScanNotFoundError,
    ScanPersistenceError,
    SourceBusyError,
    TenantSourceMismatchError,
)
from backend.orchestrator.pagination import DEFAULT_PAGE_SIZE, Page, check_page
from backend.orchestrator.progress import InMemoryProgressStore, ScanProgress
from backend.orchestrator.state_machine import INITIAL_STATE, ScanEvent, plan_transition
from backend.store import tenancy
from backend.store.models import AuditLog, DataSource, Scan, ScanStatus, Tenant
from backend.store.models.enums import FailureCategory  # re-exported (moved from here)

# Source types the Scanner Agent can scan (must match agent.connectors.registry; a test
# enforces it). The Core does not import agent code: the trust zones stay separate.
SUPPORTED_SOURCE_TYPES: Final = frozenset({"postgresql", "mysql", "s3"})

AUDIT_RESOURCE_TYPE: Final = "scan"
AUDIT_ACTIONS: Final[dict[ScanEvent | str, str]] = {
    "create": "scan.created",
    ScanEvent.START: "scan.started",
    ScanEvent.COMPLETE: "scan.completed",
    ScanEvent.FAIL: "scan.failed",
    ScanEvent.CANCEL: "scan.cancelled",
}
DEFAULT_LOCK_TIMEOUT_MS: Final = 5000
_ONE_OPEN_SCAN: Final = "uq_scans_source_id_open"

_ACTOR_RE: Final = re.compile(r"[A-Za-z0-9_.:@+-]{1,255}", re.ASCII)
_DETAIL_CODE_RE: Final = re.compile(r"[A-Za-z0-9_.:-]{1,64}", re.ASCII)


@dataclass(frozen=True, slots=True)
class ScanStatusView:
    """Safe status snapshot: identifiers, status, timestamps, failure category, progress.

    It contains no data-source name, owner, region, vault reference or credentials.
    """

    scan_id: uuid.UUID
    tenant_id: uuid.UUID
    source_id: uuid.UUID
    source_type: str
    status: ScanStatus
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    failure_category: FailureCategory | None = None
    changed: bool = True
    """False when the call was an idempotent repeat (nothing written)."""
    progress: ScanProgress | None = None

    @property
    def is_terminal(self) -> bool:
        return self.status in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED)


SessionFactory = Callable[[], Session]


def _require_uuid(name: str, value: object) -> uuid.UUID:
    if not isinstance(value, uuid.UUID):
        raise InvalidScanConfigurationError(f"{name} must be a UUID")
    return value


def _require_actor(actor: object) -> str:
    if not isinstance(actor, str) or not _ACTOR_RE.fullmatch(actor):
        raise InvalidScanConfigurationError(
            "actor must be 1-255 characters of letters, digits and . _ : @ + -"
        )
    return actor


class ScanLifecycleService:
    def __init__(
        self,
        session_factory: SessionFactory,
        *,
        progress_store: InMemoryProgressStore | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        lock_timeout_ms: int = DEFAULT_LOCK_TIMEOUT_MS,
    ) -> None:
        self._session_factory = session_factory
        self.progress_store = progress_store
        self._clock = clock
        self._lock_timeout_ms = lock_timeout_ms

    # ------------------------------------------------------------------ plumbing

    @contextmanager
    def _transaction(self, tenant_id: uuid.UUID | None) -> Iterator[Session]:
        """One transaction that sees only ``tenant_id``'s rows (``None``: no rows)."""
        session = self._session_factory()
        try:
            with session.begin():
                tenancy.begin(session, tenant_id, lock_timeout_ms=self._lock_timeout_ms)
                yield session
        except OrchestratorError:
            raise  # domain error: the transaction was rolled back
        except SQLAlchemyError as exc:
            cause = type(getattr(exc, "orig", None) or exc).__name__
            raise ScanPersistenceError(
                "Scan operation could not be persisted; nothing was committed",
                cause_type=cause,
            ) from None
        finally:
            session.close()

    def _now(self) -> datetime:
        now = self._clock()
        return now if now.tzinfo else now.replace(tzinfo=UTC)

    @staticmethod
    def _load(session: Session, scan_id: uuid.UUID, tenant_id: uuid.UUID, *, lock: bool) -> Scan:
        stmt = select(Scan).where(Scan.id == scan_id, Scan.tenant_id == tenant_id)
        if lock:
            stmt = stmt.with_for_update()
        scan = session.scalars(stmt).one_or_none()
        if scan is None:
            raise ScanNotFoundError(f"Scan {scan_id} not found")
        return scan

    @staticmethod
    def _audit(
        session: Session,
        scan: Scan,
        action: str,
        actor: str,
        metadata: dict[str, Any],
    ) -> None:
        """Append one audit event in the current transaction (metadata: ids/enums only)."""
        session.add(
            AuditLog(
                tenant_id=scan.tenant_id,
                actor=actor,
                action=action,
                resource_type=AUDIT_RESOURCE_TYPE,
                resource_id=str(scan.id),
                event_metadata=metadata,
            )
        )

    def _failure_category(self, session: Session, scan: Scan) -> FailureCategory | None:
        if scan.status is not ScanStatus.FAILED:
            return None
        meta = session.scalars(
            select(AuditLog.event_metadata)
            .where(
                AuditLog.resource_type == AUDIT_RESOURCE_TYPE,
                AuditLog.resource_id == str(scan.id),
                AuditLog.action == AUDIT_ACTIONS[ScanEvent.FAIL],
            )
            .order_by(AuditLog.timestamp.desc())
            .limit(1)
        ).one_or_none()
        value = (meta or {}).get("failure_category")
        if isinstance(value, str) and value in FailureCategory._value2member_map_:
            return FailureCategory(value)
        return None

    def _view(
        self,
        session: Session,
        scan: Scan,
        *,
        changed: bool = True,
        failure_category: FailureCategory | None = None,
    ) -> ScanStatusView:
        source_type = session.scalars(
            select(DataSource.type).where(DataSource.id == scan.source_id)
        ).one()
        return ScanStatusView(
            scan_id=scan.id,
            tenant_id=scan.tenant_id,
            source_id=scan.source_id,
            source_type=source_type,
            status=scan.status,
            created_at=scan.created_at,
            started_at=scan.started_at,
            completed_at=scan.completed_at,
            failure_category=failure_category or self._failure_category(session, scan),
            changed=changed,
            progress=self.progress_store.get(scan.id) if self.progress_store else None,
        )

    # ------------------------------------------------------------------ operations

    def create_scan(
        self, *, tenant_id: uuid.UUID, source_id: uuid.UUID, actor: str
    ) -> ScanStatusView:
        """Create a ``pending`` scan for a data source owned by ``tenant_id``.

        Raises:
            InvalidScanConfigurationError: unknown tenant or source, unsupported source
                type, invalid actor.
            TenantSourceMismatchError: the source belongs to another tenant. With
                row-level security such a source is not visible at all, so it is unknown.
            SourceBusyError: the source already has a pending or running scan.
        """
        tenant_id = _require_uuid("tenant_id", tenant_id)
        source_id = _require_uuid("source_id", source_id)
        actor = _require_actor(actor)
        with self._transaction(tenant_id) as session:
            scan = self._create_in(session, tenant_id=tenant_id, source_id=source_id, actor=actor)
            return self._view(session, scan)

    # Session-aware internals. They run inside a caller-owned transaction and never
    # commit, so a coordinator can combine them with task changes atomically
    # (``backend.orchestrator.coordinator``). Inputs must already be validated.

    @staticmethod
    def _require_source(session: Session, tenant_id: uuid.UUID, source_id: uuid.UUID) -> str:
        """Check that the source exists, belongs to ``tenant_id`` and is supported.

        Returns its normalised source type.
        """
        source = session.get(DataSource, source_id)
        if source is None:
            raise DataSourceNotFoundError(f"Data source {source_id} not found")
        if source.tenant_id != tenant_id:
            raise TenantSourceMismatchError(
                f"Data source {source_id} does not belong to tenant {tenant_id}"
            )
        source_type = source.type.strip().lower()
        if source_type not in SUPPORTED_SOURCE_TYPES:
            raise InvalidScanConfigurationError(
                f"Data source type is not supported by the Scanner Agent "
                f"(supported: {', '.join(sorted(SUPPORTED_SOURCE_TYPES))})"
            )
        return source_type

    def _create_in(
        self, session: Session, *, tenant_id: uuid.UUID, source_id: uuid.UUID, actor: str
    ) -> Scan:
        """Insert a ``pending`` scan and its ``scan.created`` audit event (no commit)."""
        if session.get(Tenant, tenant_id) is None:
            raise InvalidScanConfigurationError(f"Tenant {tenant_id} not found")
        source_type = self._require_source(session, tenant_id, source_id)
        scan = Scan(id=uuid.uuid4(), tenant_id=tenant_id, source_id=source_id, status=INITIAL_STATE)
        session.add(scan)
        try:
            session.flush()
        except IntegrityError as exc:  # the index decides, also when two requests race
            diag = getattr(exc.orig, "diag", None)
            if getattr(diag, "constraint_name", None) == _ONE_OPEN_SCAN:
                raise SourceBusyError(
                    "This data source already has a pending or running scan"
                ) from None
            raise
        session.refresh(scan)  # server-side created_at
        self._audit(
            session,
            scan,
            AUDIT_ACTIONS["create"],
            actor,
            {
                "source_id": str(source_id),
                "source_type": source_type,
                "to_status": scan.status.value,
            },
        )
        return scan

    def _apply_transition(
        self,
        session: Session,
        scan: Scan,
        event: ScanEvent,
        actor: str,
        *,
        failure_category: FailureCategory | None = None,
        detail_code: str | None = None,
    ) -> bool:
        """Apply ``event`` to a scan locked by the caller, with its audit event (no
        commit). Returns ``False`` for an idempotent repeat (nothing written).

        Raises the state machine's :class:`InvalidStateTransitionError` subclasses.
        """
        transition = plan_transition(scan.status, event)
        if not transition.changed:  # idempotent repeat: no write, no audit
            return False

        now = self._now()
        if transition.target is ScanStatus.RUNNING:
            scan.started_at = max(now, scan.created_at)
        else:  # terminal: completed_at is the time the scan reached its final state
            floor = scan.started_at or scan.created_at
            scan.completed_at = max(now, floor)
        scan.status = transition.target

        metadata: dict[str, Any] = {
            "source_id": str(scan.source_id),
            "from_status": transition.current.value,
            "to_status": transition.target.value,
        }
        if failure_category is not None:
            metadata["failure_category"] = failure_category.value
        if detail_code is not None:
            metadata["detail_code"] = detail_code
        if transition.target is ScanStatus.COMPLETED:
            source = session.get(DataSource, scan.source_id)
            if source is not None:
                source.last_scan_at = scan.completed_at
        self._audit(session, scan, AUDIT_ACTIONS[event], actor, metadata)
        session.flush()
        return True

    def _transition(
        self,
        event: ScanEvent,
        scan_id: uuid.UUID,
        tenant_id: uuid.UUID,
        actor: str,
        *,
        failure_category: FailureCategory | None = None,
        detail_code: str | None = None,
    ) -> ScanStatusView:
        scan_id = _require_uuid("scan_id", scan_id)
        tenant_id = _require_uuid("tenant_id", tenant_id)
        actor = _require_actor(actor)
        with self._transaction(tenant_id) as session:
            scan = self._load(session, scan_id, tenant_id, lock=True)
            changed = self._apply_transition(
                session,
                scan,
                event,
                actor,
                failure_category=failure_category,
                detail_code=detail_code,
            )
            if not changed:
                return self._view(session, scan, changed=False)
            return self._view(session, scan, failure_category=failure_category)

    def start_scan(self, scan_id: uuid.UUID, *, tenant_id: uuid.UUID, actor: str) -> ScanStatusView:
        """``pending → running``; sets ``started_at``. A duplicate start raises
        :class:`ScanAlreadyRunningError`."""
        return self._transition(ScanEvent.START, scan_id, tenant_id, actor)

    def complete_scan(
        self, scan_id: uuid.UUID, *, tenant_id: uuid.UUID, actor: str
    ) -> ScanStatusView:
        """``running → completed``; sets ``completed_at`` (>= ``started_at``) and the
        source's ``last_scan_at``. Repeating it is idempotent."""
        return self._transition(ScanEvent.COMPLETE, scan_id, tenant_id, actor)

    def fail_scan(
        self,
        scan_id: uuid.UUID,
        *,
        tenant_id: uuid.UUID,
        actor: str,
        category: FailureCategory | str,
        detail_code: str | None = None,
    ) -> ScanStatusView:
        """``running → failed`` with a safe, enumerated ``category``.

        ``detail_code`` is an optional normalised code (e.g. ``libpq:authentication_failed``
        or ``1045``: ``[A-Za-z0-9_.:-]{1,64}``). Free text and raw error messages are
        rejected, so nothing sensitive can be stored.
        """
        try:
            failure = FailureCategory(category)
        except ValueError:
            raise InvalidScanConfigurationError(
                f"category must be one of: {', '.join(c.value for c in FailureCategory)}"
            ) from None
        if detail_code is not None and (
            not isinstance(detail_code, str) or not _DETAIL_CODE_RE.fullmatch(detail_code)
        ):
            raise InvalidScanConfigurationError(
                "detail_code must be 1-64 characters of letters, digits and . _ : -"
            )
        return self._transition(
            ScanEvent.FAIL,
            scan_id,
            tenant_id,
            actor,
            failure_category=failure,
            detail_code=detail_code,
        )

    def cancel_scan(
        self, scan_id: uuid.UUID, *, tenant_id: uuid.UUID, actor: str
    ) -> ScanStatusView:
        """``pending|running → cancelled``; repeating it is idempotent. Completed or
        failed scans cannot be cancelled."""
        return self._transition(ScanEvent.CANCEL, scan_id, tenant_id, actor)

    def list_scans(
        self,
        *,
        tenant_id: uuid.UUID,
        statuses: Iterable[ScanStatus] | None = None,
        source_id: uuid.UUID | None = None,
        limit: int = DEFAULT_PAGE_SIZE,
        offset: int = 0,
    ) -> Page[ScanStatusView]:
        """Scans of ``tenant_id``, newest first (``created_at DESC, id DESC``: stable).

        Optional filters: any of ``statuses`` and one ``source_id``.

        Raises:
            InvalidScanConfigurationError: bad ids or status values.
            InvalidPageError: ``limit`` 1-100 / ``offset`` 0-10000 violated.
        """
        tenant_id = _require_uuid("tenant_id", tenant_id)
        if source_id is not None:
            source_id = _require_uuid("source_id", source_id)
        try:
            wanted = [ScanStatus(s) for s in statuses] if statuses is not None else None
        except ValueError:
            raise InvalidScanConfigurationError(
                "statuses contains an unknown scan status"
            ) from None
        limit, offset = check_page(limit, offset)
        conditions = [Scan.tenant_id == tenant_id]
        if wanted is not None:
            conditions.append(Scan.status.in_(wanted))
        if source_id is not None:
            conditions.append(Scan.source_id == source_id)
        with self._transaction(tenant_id) as session:
            total = session.scalar(select(func.count()).select_from(Scan).where(*conditions))
            scans = session.scalars(
                select(Scan)
                .where(*conditions)
                .order_by(Scan.created_at.desc(), Scan.id.desc())
                .limit(limit)
                .offset(offset)
            ).all()
            return Page(
                items=[self._view(session, scan, changed=False) for scan in scans],
                total=int(total or 0),
                limit=limit,
                offset=offset,
            )

    def get_scan_status(self, scan_id: uuid.UUID, *, tenant_id: uuid.UUID) -> ScanStatusView:
        """Current status and safe metadata (and latest progress, if a store is set)."""
        scan_id = _require_uuid("scan_id", scan_id)
        tenant_id = _require_uuid("tenant_id", tenant_id)
        with self._transaction(tenant_id) as session:
            scan = self._load(session, scan_id, tenant_id, lock=False)
            return self._view(session, scan, changed=False)
