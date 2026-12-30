"""Scan lifecycle service against live PostgreSQL (discovery_test). SYNTHETIC data only.

The service commits real transactions (that is what it is responsible for), so every
test creates its own tenant and data source with unique names in the throwaway test
database.
"""

import threading
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session, sessionmaker

from backend.orchestrator import (
    CancellationNotPermittedError,
    DataSourceNotFoundError,
    FailureCategory,
    InMemoryProgressStore,
    InvalidScanConfigurationError,
    InvalidStateTransitionError,
    ProgressTracker,
    ScanAlreadyCompletedError,
    ScanAlreadyRunningError,
    ScanLifecycleService,
    ScanNotFoundError,
    ScanPersistenceError,
    ScanStage,
    TenantSourceMismatchError,
)
from backend.orchestrator import service as service_mod
from backend.store.models import AuditLog, DataSource, Scan, ScanStatus, Tenant

ACTOR = "user:ops-admin"
SENTINEL_VAULT_REF = "vault://zz-sentinel-secret-path"
SENTINEL_OWNER = "zz.sentinel.owner@example.com"
SENTINEL_NAME = "crm-db-zz-sentinel-name"


# With row-level security (Day 25) another tenant's source is not visible, so it is reported
# as unknown. The mismatch check remains for a login the policies do not apply to.
FOREIGN_SOURCE = (DataSourceNotFoundError, TenantSourceMismatchError)


@pytest.fixture(scope="module")
def factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


@pytest.fixture
def service(factory: sessionmaker[Session]) -> ScanLifecycleService:
    return ScanLifecycleService(factory, progress_store=InMemoryProgressStore())


def make_source(
    factory: sessionmaker[Session], source_type: str = "postgresql"
) -> tuple[uuid.UUID, uuid.UUID]:
    suffix = uuid.uuid4().hex[:8]
    with factory.begin() as s:
        tenant = Tenant(id=uuid.uuid4(), name=f"Example Org {suffix}")
        source = DataSource(
            id=uuid.uuid4(),
            tenant=tenant,
            name=f"{SENTINEL_NAME}-{suffix}",
            type=source_type,
            owner_email=SENTINEL_OWNER,
            vault_ref=SENTINEL_VAULT_REF,
        )
        s.add_all([tenant, source])
    return tenant.id, source.id


def audits(factory: sessionmaker[Session], scan_id: uuid.UUID) -> list[AuditLog]:
    with factory() as s:
        return list(
            s.scalars(
                select(AuditLog)
                .where(AuditLog.resource_type == "scan", AuditLog.resource_id == str(scan_id))
                .order_by(AuditLog.timestamp, AuditLog.action)
            )
        )


def db_scan(factory: sessionmaker[Session], scan_id: uuid.UUID) -> Scan:
    with factory() as s:
        return s.get_one(Scan, scan_id)


# --------------------------------------------------------------------------- lifecycle


def test_create_scan(service: ScanLifecycleService, factory: sessionmaker[Session]) -> None:
    tenant_id, source_id = make_source(factory)
    view = service.create_scan(tenant_id=tenant_id, source_id=source_id, actor=ACTOR)
    assert view.status is ScanStatus.PENDING and view.changed
    assert (view.tenant_id, view.source_id, view.source_type) == (
        tenant_id,
        source_id,
        "postgresql",
    )
    assert view.created_at.tzinfo is not None and view.started_at is None
    stored = db_scan(factory, view.scan_id)
    assert stored.status is ScanStatus.PENDING and stored.tenant_id == tenant_id


def test_create_scan_with_invalid_source(
    service: ScanLifecycleService, factory: sessionmaker[Session]
) -> None:
    tenant_id, _ = make_source(factory)
    with pytest.raises(InvalidScanConfigurationError, match=r"Data source .* not found"):
        service.create_scan(tenant_id=tenant_id, source_id=uuid.uuid4(), actor=ACTOR)
    with pytest.raises(InvalidScanConfigurationError, match=r"Tenant .* not found"):
        service.create_scan(tenant_id=uuid.uuid4(), source_id=uuid.uuid4(), actor=ACTOR)
    _, oracle_source = make_source(factory, source_type="oracle")
    with factory() as s:
        oracle_tenant = s.get_one(DataSource, oracle_source).tenant_id
    with pytest.raises(InvalidScanConfigurationError, match="not supported"):
        service.create_scan(tenant_id=oracle_tenant, source_id=oracle_source, actor=ACTOR)
    with pytest.raises(InvalidScanConfigurationError, match="actor"):
        service.create_scan(tenant_id=tenant_id, source_id=uuid.uuid4(), actor="bad actor; drop")


def test_tenant_source_mismatch(
    service: ScanLifecycleService, factory: sessionmaker[Session]
) -> None:
    tenant_a, _ = make_source(factory)
    _, source_b = make_source(factory)
    with pytest.raises(FOREIGN_SOURCE):
        service.create_scan(tenant_id=tenant_a, source_id=source_b, actor=ACTOR)
    with factory() as s:
        assert s.scalars(select(Scan).where(Scan.source_id == source_b)).first() is None


def new_scan(
    service: ScanLifecycleService, factory: sessionmaker[Session]
) -> tuple[uuid.UUID, uuid.UUID]:
    tenant_id, source_id = make_source(factory)
    return service.create_scan(
        tenant_id=tenant_id, source_id=source_id, actor=ACTOR
    ).scan_id, tenant_id


def test_start_and_duplicate_start(
    service: ScanLifecycleService, factory: sessionmaker[Session]
) -> None:
    scan_id, tenant_id = new_scan(service, factory)
    view = service.start_scan(scan_id, tenant_id=tenant_id, actor=ACTOR)
    assert view.status is ScanStatus.RUNNING and view.started_at is not None
    with pytest.raises(ScanAlreadyRunningError):
        service.start_scan(scan_id, tenant_id=tenant_id, actor=ACTOR)
    assert [a.action for a in audits(factory, scan_id)] == ["scan.created", "scan.started"]


def test_complete_scan(service: ScanLifecycleService, factory: sessionmaker[Session]) -> None:
    scan_id, tenant_id = new_scan(service, factory)
    service.start_scan(scan_id, tenant_id=tenant_id, actor=ACTOR)
    view = service.complete_scan(scan_id, tenant_id=tenant_id, actor=ACTOR)
    assert view.status is ScanStatus.COMPLETED and view.completed_at is not None
    assert view.started_at is not None and view.completed_at >= view.started_at
    with factory() as s:
        assert s.get_one(DataSource, view.source_id).last_scan_at == view.completed_at
    again = service.complete_scan(scan_id, tenant_id=tenant_id, actor=ACTOR)  # idempotent
    assert again.changed is False and again.completed_at == view.completed_at
    with pytest.raises(ScanAlreadyCompletedError):
        service.start_scan(scan_id, tenant_id=tenant_id, actor=ACTOR)
    with pytest.raises(ScanAlreadyCompletedError):
        service.cancel_scan(scan_id, tenant_id=tenant_id, actor=ACTOR)
    actions = [a.action for a in audits(factory, scan_id)]
    assert actions.count("scan.completed") == 1


def test_fail_scan(service: ScanLifecycleService, factory: sessionmaker[Session]) -> None:
    scan_id, tenant_id = new_scan(service, factory)
    with pytest.raises(InvalidStateTransitionError):  # pending scans cannot fail
        service.fail_scan(scan_id, tenant_id=tenant_id, actor=ACTOR, category="connection")
    service.start_scan(scan_id, tenant_id=tenant_id, actor=ACTOR)
    view = service.fail_scan(
        scan_id,
        tenant_id=tenant_id,
        actor=ACTOR,
        category=FailureCategory.AUTHENTICATION,
        detail_code="libpq:authentication_failed",
    )
    assert view.status is ScanStatus.FAILED
    assert view.failure_category is FailureCategory.AUTHENTICATION
    reloaded = service.get_scan_status(scan_id, tenant_id=tenant_id)
    assert reloaded.failure_category is FailureCategory.AUTHENTICATION
    with pytest.raises(CancellationNotPermittedError):
        service.cancel_scan(scan_id, tenant_id=tenant_id, actor=ACTOR)
    with pytest.raises(InvalidStateTransitionError):  # never restarted implicitly
        service.start_scan(scan_id, tenant_id=tenant_id, actor=ACTOR)


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"category": "password authentication failed for user app"}, "category"),
        ({"category": "connection", "detail_code": "FATAL: role app pw=hunter2"}, "detail_code"),
    ],
)
def test_fail_scan_rejects_free_text(
    service: ScanLifecycleService,
    factory: sessionmaker[Session],
    kwargs: dict[str, Any],
    message: str,
) -> None:
    scan_id, tenant_id = new_scan(service, factory)
    service.start_scan(scan_id, tenant_id=tenant_id, actor=ACTOR)
    with pytest.raises(InvalidScanConfigurationError, match=message):
        service.fail_scan(scan_id, tenant_id=tenant_id, actor=ACTOR, **kwargs)
    assert db_scan(factory, scan_id).status is ScanStatus.RUNNING


def test_cancellation(service: ScanLifecycleService, factory: sessionmaker[Session]) -> None:
    pending_id, tenant_a = new_scan(service, factory)
    view = service.cancel_scan(pending_id, tenant_id=tenant_a, actor=ACTOR)
    assert view.status is ScanStatus.CANCELLED and view.started_at is None
    assert view.completed_at is not None
    repeat = service.cancel_scan(pending_id, tenant_id=tenant_a, actor=ACTOR)
    assert repeat.changed is False and repeat.completed_at == view.completed_at
    running_id, tenant_b = new_scan(service, factory)
    service.start_scan(running_id, tenant_id=tenant_b, actor=ACTOR)
    cancelled = service.cancel_scan(running_id, tenant_id=tenant_b, actor=ACTOR)
    assert cancelled.started_at is not None and cancelled.completed_at is not None
    assert cancelled.completed_at >= cancelled.started_at
    assert [a.action for a in audits(factory, pending_id)].count("scan.cancelled") == 1


def test_missing_scan_and_other_tenant(
    service: ScanLifecycleService, factory: sessionmaker[Session]
) -> None:
    scan_id, _ = new_scan(service, factory)
    other_tenant, _ = make_source(factory)
    for call in (
        lambda: service.get_scan_status(uuid.uuid4(), tenant_id=other_tenant),
        lambda: service.get_scan_status(scan_id, tenant_id=other_tenant),  # exists, other tenant
        lambda: service.start_scan(scan_id, tenant_id=other_tenant, actor=ACTOR),
    ):
        with pytest.raises(ScanNotFoundError):
            call()


def test_timestamps_consistent_even_with_skewed_clock(factory: sessionmaker[Session]) -> None:
    past = datetime(2000, 1, 1, tzinfo=UTC)
    skewed = ScanLifecycleService(factory, clock=lambda: past)
    tenant_id, source_id = make_source(factory)
    view = skewed.create_scan(tenant_id=tenant_id, source_id=source_id, actor=ACTOR)
    started = skewed.start_scan(view.scan_id, tenant_id=tenant_id, actor=ACTOR)
    assert started.started_at == started.created_at  # floored at creation time
    done = skewed.complete_scan(view.scan_id, tenant_id=tenant_id, actor=ACTOR)
    assert done.completed_at == done.started_at  # never earlier than started_at
    with factory() as s:
        violating = s.execute(
            text("SELECT count(*) FROM scans WHERE completed_at < started_at")
        ).scalar_one()
    assert violating == 0


def test_status_includes_progress(
    service: ScanLifecycleService, factory: sessionmaker[Session]
) -> None:
    scan_id, tenant_id = new_scan(service, factory)
    service.start_scan(scan_id, tenant_id=tenant_id, actor=ACTOR)
    assert service.progress_store is not None
    tracker = ProgressTracker(scan_id, service.progress_store)
    tracker.update(stage=ScanStage.PROCESSING_ASSETS, total_assets=4, assets_processed=1)
    view = service.get_scan_status(scan_id, tenant_id=tenant_id)
    assert view.progress is not None and view.progress.percentage == 25.0


# --------------------------------------------------------------------------- audit


def test_lifecycle_events_audited_safely(
    service: ScanLifecycleService, factory: sessionmaker[Session]
) -> None:
    scan_id, tenant_id = new_scan(service, factory)
    service.start_scan(scan_id, tenant_id=tenant_id, actor=ACTOR)
    service.fail_scan(
        scan_id, tenant_id=tenant_id, actor=ACTOR, category="sampling", detail_code="1045"
    )
    events = audits(factory, scan_id)
    assert [e.action for e in events] == ["scan.created", "scan.started", "scan.failed"]
    for e in events:
        assert e.tenant_id == tenant_id and e.actor == ACTOR and e.resource_type == "scan"
        assert set(e.event_metadata) <= {
            "source_id",
            "source_type",
            "from_status",
            "to_status",
            "failure_category",
            "detail_code",
        }
        rendered = repr(e) + str(e.event_metadata)
        for secret in (SENTINEL_VAULT_REF, SENTINEL_OWNER, SENTINEL_NAME):
            assert secret not in rendered
    assert events[-1].event_metadata["failure_category"] == "sampling"
    view = service.get_scan_status(scan_id, tenant_id=tenant_id)
    for secret in (SENTINEL_VAULT_REF, SENTINEL_OWNER, SENTINEL_NAME):
        assert secret not in repr(view)


def test_audit_failure_rolls_back_the_transition(
    service: ScanLifecycleService, factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_id, tenant_id = new_scan(service, factory)
    original = service_mod.ScanLifecycleService._audit

    def broken_audit(
        session: Session, scan: Scan, action: str, actor: str, metadata: dict[str, Any]
    ) -> None:
        original(session, scan, action, "x" * 300, metadata)  # violates VARCHAR(255)

    monkeypatch.setattr(service_mod.ScanLifecycleService, "_audit", staticmethod(broken_audit))
    with pytest.raises(ScanPersistenceError) as exc_info:
        service.start_scan(scan_id, tenant_id=tenant_id, actor=ACTOR)
    err = exc_info.value
    assert "INSERT" not in str(err) and "audit_log" not in str(err) and "xxxx" not in str(err)
    assert err.__cause__ is None and err.cause_type
    stored = db_scan(factory, scan_id)
    assert stored.status is ScanStatus.PENDING and stored.started_at is None  # rolled back
    assert [a.action for a in audits(factory, scan_id)] == ["scan.created"]


def test_append_only_audit_protection_intact(
    factory: sessionmaker[Session], service: ScanLifecycleService
) -> None:
    from backend.store.models import AuditLogImmutableError

    scan_id, _ = new_scan(service, factory)
    with factory() as s:
        event = s.scalars(select(AuditLog).where(AuditLog.resource_id == str(scan_id))).one()
        event.action = "tampered"
        with pytest.raises(AuditLogImmutableError):
            s.flush()


# --------------------------------------------------------------------------- concurrency


def run_concurrently(*calls: Callable[[], Any]) -> list[Any]:
    barrier = threading.Barrier(len(calls))
    results: list[Any] = [None] * len(calls)

    def worker(i: int, call: Callable[[], Any]) -> None:
        barrier.wait()
        try:
            results[i] = call()
        except Exception as exc:  # collected for assertions
            results[i] = exc

    threads = [threading.Thread(target=worker, args=(i, c)) for i, c in enumerate(calls)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    return results


@pytest.mark.parametrize("round_", range(10))
def test_concurrent_complete_and_cancel_yield_one_terminal_state(
    service: ScanLifecycleService, factory: sessionmaker[Session], round_: int
) -> None:
    scan_id, tenant_id = new_scan(service, factory)
    service.start_scan(scan_id, tenant_id=tenant_id, actor=ACTOR)
    results = run_concurrently(
        lambda: service.complete_scan(scan_id, tenant_id=tenant_id, actor=ACTOR),
        lambda: service.cancel_scan(scan_id, tenant_id=tenant_id, actor=ACTOR),
    )
    winners = [r for r in results if not isinstance(r, Exception)]
    losers = [r for r in results if isinstance(r, Exception)]
    assert len(winners) == 1 and len(losers) == 1
    assert isinstance(losers[0], InvalidStateTransitionError)
    final = db_scan(factory, scan_id)
    assert final.status is winners[0].status
    terminal = [
        a.action
        for a in audits(factory, scan_id)
        if a.action in ("scan.completed", "scan.cancelled")
    ]
    assert len(terminal) == 1


def test_concurrent_duplicate_start(
    service: ScanLifecycleService, factory: sessionmaker[Session]
) -> None:
    scan_id, tenant_id = new_scan(service, factory)
    results = run_concurrently(
        *(lambda: service.start_scan(scan_id, tenant_id=tenant_id, actor=ACTOR) for _ in range(4))
    )
    assert sum(not isinstance(r, Exception) for r in results) == 1
    assert all(isinstance(r, ScanAlreadyRunningError) for r in results if isinstance(r, Exception))
    assert [a.action for a in audits(factory, scan_id)].count("scan.started") == 1


def test_transition_waits_for_row_lock(
    service: ScanLifecycleService, factory: sessionmaker[Session]
) -> None:
    """Deterministic: a competing transaction holds FOR UPDATE; cancel must wait for it."""
    scan_id, tenant_id = new_scan(service, factory)
    service.start_scan(scan_id, tenant_id=tenant_id, actor=ACTOR)
    holder = factory()
    holder.begin()
    locked = holder.scalars(select(Scan).where(Scan.id == scan_id).with_for_update()).one()
    outcome: list[Any] = []
    thread = threading.Thread(
        target=lambda: outcome.append(
            _capture(lambda: service.cancel_scan(scan_id, tenant_id=tenant_id, actor=ACTOR))
        )
    )
    thread.start()
    thread.join(timeout=1.0)
    assert thread.is_alive(), "cancel did not wait for the row lock"
    locked.status = ScanStatus.COMPLETED
    locked.completed_at = datetime.now(UTC) + timedelta(seconds=1)
    holder.commit()
    holder.close()
    thread.join(timeout=10)
    assert isinstance(outcome[0], ScanAlreadyCompletedError)  # saw the committed state
    assert db_scan(factory, scan_id).status is ScanStatus.COMPLETED


def test_lock_timeout_is_a_safe_persistence_error(factory: sessionmaker[Session]) -> None:
    impatient = ScanLifecycleService(factory, lock_timeout_ms=200)
    tenant_id, source_id = make_source(factory)
    scan_id = impatient.create_scan(tenant_id=tenant_id, source_id=source_id, actor=ACTOR).scan_id
    holder = factory()
    holder.begin()
    holder.scalars(select(Scan).where(Scan.id == scan_id).with_for_update()).one()
    try:
        with pytest.raises(ScanPersistenceError) as exc_info:
            impatient.start_scan(scan_id, tenant_id=tenant_id, actor=ACTOR)
    finally:
        holder.rollback()
        holder.close()
    assert exc_info.value.cause_type == "LockNotAvailable"
    assert db_scan(factory, scan_id).status is ScanStatus.PENDING
    assert [a.action for a in audits(factory, scan_id)] == ["scan.created"]


def _capture(call: Callable[[], Any]) -> Any:
    try:
        return call()
    except Exception as exc:
        return exc
