"""Day 20: asset ingestion, scan settlement and the assets endpoint, on live PostgreSQL.

Agents call the real FastAPI application through the trusted-proxy boundary. SYNTHETIC
data only.
"""

# ruff: noqa: F811 - pytest fixtures imported from the agent-channel tests

import json
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session, sessionmaker

from backend.agent_gateway import LeaseRecoveryService, ingestion
from backend.agent_gateway.maintenance import run_maintenance_pass
from backend.agent_gateway.scheduler import MaintenanceScheduler, NoClusterLock
from backend.common.config import Settings
from backend.orchestrator.settlement import ScanSettlementService, Settlement
from backend.store.models import (
    AuditLog,
    DataAsset,
    DataSource,
    DiscoveryStaging,
    Scan,
    ScanTask,
)
from backend.store.models.enums import ScanStatus, TaskStatus
from tests.agent_certs import TestCert
from tests.integration.test_agent_channel_postgres import (  # noqa: F401 - fixtures by name
    SENTINEL,
    Org,
    app,
    bearer,
    factory,
    org,
    other,
    post,
    proxy,
    public,
    run_concurrently,
    task_row,
)

Factory = sessionmaker[Session]
PII = "zz.asha.verma@example.test"
READ = "assets:read"


@dataclass
class Running:
    """A ``discover_assets`` task this agent has claimed and started."""

    client: TestClient
    cert: TestCert
    agent_id: uuid.UUID
    task_id: uuid.UUID
    scan_id: uuid.UUID
    attempt: int = 1

    def send(self, *paths: str, attempt: int | None = None) -> Any:
        assets = [{"path": p, "asset_type": "table", "size_bytes": len(p)} for p in paths]
        return self.raw({"attempt": attempt or self.attempt, "assets": assets})

    def raw(self, body: Any) -> Any:
        return post(self.client, self.cert, f"/tasks/{self.task_id}/assets", body)

    def complete(self, count: int, *, truncated: bool = False, attempt: int | None = None) -> Any:
        body = {
            "attempt": attempt or self.attempt,
            "asset_count": count,
            "truncated": truncated,
        }
        return post(self.client, self.cert, f"/tasks/{self.task_id}/assets/complete", body)

    def fail(self, category: str, code: str = "57014") -> Any:
        body = {"status": "failed", "failure_category": category, "failure_code": code}
        return post(self.client, self.cert, f"/tasks/{self.task_id}/status", body)


def claim(client: TestClient, agent: tuple[uuid.UUID, TestCert]) -> Running:
    task = post(client, agent[1], "/tasks/claim-next").json()["task"]
    assert task is not None
    started = post(client, agent[1], f"/tasks/{task['id']}/start")
    assert started.status_code == 200, started.text
    attempt = started.json()["task"]["attempt_count"]
    return Running(
        client, agent[1], agent[0], uuid.UUID(task["id"]), uuid.UUID(task["scan_id"]), attempt
    )


def begin(client: TestClient, org: Org, agent: Any = None) -> Running:
    org.scan()
    return claim(client, agent or org.agent())


def assets(factory: Factory, source_id: uuid.UUID) -> dict[str, DataAsset]:
    with factory() as s:
        return {a.path: a for a in s.scalars(select(DataAsset).filter_by(source_id=source_id))}


def staged(factory: Factory, task_id: uuid.UUID) -> int:
    with factory() as s:
        return (
            s.scalar(select(func.count()).select_from(DiscoveryStaging).filter_by(task_id=task_id))
            or 0
        )


def scan_row(factory: Factory, scan_id: uuid.UUID) -> Scan:
    with factory() as s:
        scan = s.get(Scan, scan_id)
        assert scan is not None
        return scan


def events(factory: Factory, tenant_id: uuid.UUID, action: str) -> list[AuditLog]:
    with factory() as s:
        return list(s.scalars(select(AuditLog).filter_by(tenant_id=tenant_id, action=action)))


def error(response: Any) -> tuple[int, str]:
    return response.status_code, response.json()["error"]["code"]


# --------------------------------------------------------------------------- acceptance


def test_upload_and_complete_records_the_inventory(
    proxy: TestClient, factory: Factory, org: Org
) -> None:
    run = begin(proxy, org)
    assert run.send("public.customers", "public.orders").json() == {"received": 2, "staged": 2}
    assert run.send("public.~0123456789abcdef").json() == {"received": 1, "staged": 3}
    assert assets(factory, org.source_id) == {}  # nothing before the confirmation

    response = run.complete(3)
    assert response.status_code == 200 and response.json()["changed"] is True
    assert response.json()["task"]["status"] == "completed"

    rows = assets(factory, org.source_id)
    assert set(rows) == {"public.customers", "public.orders", "public.~0123456789abcdef"}
    task = task_row(factory, run.task_id)
    for row in rows.values():
        assert row.tenant_id == org.tenant_id and row.last_scan_id == run.scan_id
        assert row.last_seen_at == task.started_at and row.missing_since is None
        assert row.size_bytes == len(row.path)
    assert len({r.id for r in rows.values()}) == 3
    assert (task.result_asset_count, task.result_truncated) == (3, False)
    assert staged(factory, run.task_id) == 0

    scan = scan_row(factory, run.scan_id)
    assert scan.status is ScanStatus.COMPLETED
    with factory() as s:
        source = s.get(DataSource, org.source_id)
        assert source is not None and source.last_scan_at == scan.completed_at
    (event,) = events(factory, org.tenant_id, "inventory.recorded")
    assert event.actor == f"agent:{run.agent_id}"
    assert event.resource_id == str(org.source_id)
    assert {k: event.event_metadata[k] for k in ("assets", "new", "missing", "truncated")} == {
        "assets": 3, "new": 3, "missing": 0, "truncated": False,
    }  # fmt: skip
    assert len(events(factory, org.tenant_id, "scan.completed")) == 1


def test_names_never_reach_audit_or_logs(
    proxy: TestClient, factory: Factory, org: Org, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    run = begin(proxy, org)
    run.send("public.zzmarkername")
    rejected = run.raw({"attempt": 1, "assets": [{"path": PII, "asset_type": "table"}]})
    assert rejected.status_code == 422 and PII not in rejected.text
    assert run.complete(1).status_code == 200
    with factory() as s:
        audit = json.dumps(
            [[a.action, a.actor, a.event_metadata] for a in s.scalars(select(AuditLog))]
        )
        paths = list(s.scalars(select(DataAsset.path))) + list(
            s.scalars(select(DiscoveryStaging.path))
        )
    for text in (audit, caplog.text):
        assert "zzmarkername" not in text and PII not in text
    assert PII not in paths


def test_repeated_and_reordered_requests_change_nothing(
    proxy: TestClient, factory: Factory, org: Org
) -> None:
    run = begin(proxy, org)
    assert run.send("a.t2", "a.t3").status_code == 200
    assert run.send("a.t0", "a.t1").status_code == 200
    assert run.send("a.t3", "a.t2").json() == {"received": 2, "staged": 4}
    assert run.complete(4).json()["changed"] is True
    before = assets(factory, org.source_id)
    again = run.complete(4)
    assert again.status_code == 200 and again.json()["changed"] is False
    for response in (run.complete(3), run.complete(4, truncated=True), run.complete(4, attempt=2)):
        assert error(response) == (409, "invalid_task_transition")
    assert error(run.send("a.t9")) == (409, "invalid_task_transition")
    after = assets(factory, org.source_id)
    assert {p: (r.id, r.updated_at) for p, r in after.items()} == {
        p: (r.id, r.updated_at) for p, r in before.items()
    }
    assert len(events(factory, org.tenant_id, "inventory.recorded")) == 1


def test_concurrent_identical_requests(proxy: TestClient, factory: Factory, org: Org) -> None:
    run = begin(proxy, org)
    paths = [f"a.t{i}" for i in range(50)]
    sent = run_concurrently(lambda: run.send(*paths), lambda: run.send(*reversed(paths)))
    assert [r.status_code for r in sent] == [200, 200]
    done = run_concurrently(*[lambda: run.complete(50)] * 3)
    assert [r.status_code for r in done] == [200, 200, 200]
    assert sorted(r.json()["changed"] for r in done) == [False, False, True]
    assert len(assets(factory, org.source_id)) == 50
    assert len(events(factory, org.tenant_id, "scan.completed")) == 1


def test_wrong_count_changes_nothing(proxy: TestClient, factory: Factory, org: Org) -> None:
    run = begin(proxy, org)
    run.send("a.t1", "a.t2")
    assert error(run.complete(3)) == (409, "asset_count_mismatch")
    assert assets(factory, org.source_id) == {} and staged(factory, run.task_id) == 2
    assert task_row(factory, run.task_id).status is TaskStatus.RUNNING
    assert run.complete(2).status_code == 200


def test_asset_limit_rolls_the_batch_back(
    proxy: TestClient, factory: Factory, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ingestion, "MAX_TASK_ASSETS", 3)
    run = begin(proxy, org)
    assert run.send("a.t1", "a.t2").status_code == 200
    assert error(run.send("a.t3", "a.t4")) == (409, "asset_limit_exceeded")
    assert staged(factory, run.task_id) == 2


def test_failing_audit_write_rolls_everything_back(
    proxy: TestClient, factory: Factory, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = begin(proxy, org)
    run.send("a.t1")
    with monkeypatch.context() as m:  # longer than the column: the database refuses it
        m.setattr(ingestion, "ACTION_INVENTORY_RECORDED", "x" * 200)
        assert error(run.complete(1)) == (503, "service_unavailable")
    assert assets(factory, org.source_id) == {} and staged(factory, run.task_id) == 1
    assert task_row(factory, run.task_id).status is TaskStatus.RUNNING
    assert scan_row(factory, run.scan_id).status is ScanStatus.RUNNING
    assert run.complete(1).status_code == 200  # the agent's retry succeeds


# --------------------------------------------------------------------------- who may write


def test_other_agents_and_tenants_cannot_touch_the_task(
    proxy: TestClient, factory: Factory, org: Org, other: Org
) -> None:
    run = begin(proxy, org)
    run.send("a.t1")
    for stranger in (org.agent(), other.agent()):
        intruder = Running(proxy, stranger[1], stranger[0], run.task_id, run.scan_id)
        assert error(intruder.send("a.evil")) == (404, "task_not_found")
        assert error(intruder.complete(1)) == (404, "task_not_found")
    assert staged(factory, run.task_id) == 1
    assert assets(factory, org.source_id) == {} == assets(factory, other.source_id)


def test_revoked_agent_and_missing_certificate_are_refused(
    proxy: TestClient, public: TestClient, factory: Factory, org: Org
) -> None:
    run = begin(proxy, org)
    direct = Running(public, run.cert, run.agent_id, run.task_id, run.scan_id)
    assert direct.send("a.t1").status_code == 401
    url = f"/api/v1/agent/tasks/{run.task_id}/assets"
    body = {"attempt": 1, "assets": [{"path": "a.b", "asset_type": "table"}]}
    human = proxy.post(url, json=body, headers=bearer(org.tenant_id, "tasks:write"))
    assert human.status_code == 401  # an operator's token is not an agent identity
    org.registry.revoke_agent(
        run.agent_id, tenant_id=org.tenant_id, actor="user:ap", reason="key_compromise"
    )
    assert run.send("a.t1").status_code == 401
    assert run.complete(0).status_code == 401
    assert staged(factory, run.task_id) == 0


def test_expired_lease_and_old_attempts_are_refused(
    proxy: TestClient, factory: Factory, org: Org
) -> None:
    run = begin(proxy, org)
    assert error(run.send("a.t1", attempt=2)) == (409, "stale_attempt")
    assert error(run.complete(0, attempt=2)) == (409, "stale_attempt")
    with factory.begin() as s:
        s.execute(
            update(ScanTask)
            .where(ScanTask.id == run.task_id)
            .values(
                started_at=datetime.now(UTC) - timedelta(minutes=5),
                claimed_at=datetime.now(UTC) - timedelta(minutes=5),
                created_at=datetime.now(UTC) - timedelta(minutes=6),
                lease_expires_at=datetime.now(UTC) - timedelta(seconds=1),
            )
        )
    assert error(run.send("a.t1")) == (409, "task_lease_expired")
    assert error(run.complete(0)) == (409, "task_lease_expired")
    assert staged(factory, run.task_id) == 0


def test_only_running_discovery_tasks_of_supported_sources(
    proxy: TestClient, factory: Factory, org: Org
) -> None:
    agent = org.agent()
    run = begin(proxy, org, agent)
    with factory.begin() as s:
        s.execute(update(DataSource).where(DataSource.id == org.source_id).values(type="s3"))
    assert error(run.send("a.t1")) == (409, "results_not_accepted")
    assert error(run.complete(0)) == (409, "results_not_accepted")
    with factory.begin() as s:
        s.execute(
            update(DataSource).where(DataSource.id == org.source_id).values(type="postgresql")
        )
    assert run.complete(0).status_code == 200

    scan_id = org.scan()
    first = post(proxy, agent[1], "/tasks/claim-next").json()["task"]
    waiting = Running(proxy, agent[1], agent[0], uuid.UUID(first["id"]), scan_id)
    assert error(waiting.send("a.t1")) == (409, "invalid_task_transition")  # not started
    sample_id = org.task(scan_id, priority=100)
    sampling = claim(proxy, agent)
    assert sampling.task_id == sample_id
    assert error(sampling.send("a.t1")) == (409, "results_not_accepted")


def test_cancelled_scan_refuses_results(proxy: TestClient, factory: Factory, org: Org) -> None:
    run = begin(proxy, org)
    run.send("a.t1")
    org.coord.cancel_scan(run.scan_id, tenant_id=org.tenant_id, actor="user:ops")
    assert run.send("a.t2").status_code in (404, 409)
    assert run.complete(1).status_code in (404, 409)
    assert assets(factory, org.source_id) == {}
    ScanSettlementService(factory).settle(tenant_id=org.tenant_id)
    assert staged(factory, run.task_id) == 0  # abandoned uploads are removed


@pytest.mark.parametrize("_round", range(5))
def test_completion_racing_cancellation_is_all_or_nothing(
    proxy: TestClient, factory: Factory, org: Org, _round: int
) -> None:
    run = begin(proxy, org)
    run.send("a.t1")
    completed, _ = run_concurrently(
        lambda: run.complete(1),
        lambda: org.coord.cancel_scan(run.scan_id, tenant_id=org.tenant_id, actor="user:ops"),
    )
    status = scan_row(factory, run.scan_id).status
    if completed.status_code == 200:
        assert status is ScanStatus.COMPLETED and len(assets(factory, org.source_id)) == 1
    else:
        assert status is ScanStatus.CANCELLED and assets(factory, org.source_id) == {}
    assert len(events(factory, org.tenant_id, "inventory.recorded")) == int(
        completed.status_code == 200
    )


def test_huge_body_is_refused_before_authentication(public: TestClient) -> None:
    response = public.post(f"/api/v1/agent/tasks/{uuid.uuid4()}/assets", content=b"x" * 1_100_000)
    assert error(response) == (413, "payload_too_large")


# --------------------------------------------------------------------------- inventory over time


def rescan(client: TestClient, org: Org, agent: Any, *paths: str, truncated: bool = False) -> None:
    run = begin(client, org, agent)
    if paths:
        assert run.send(*paths).status_code == 200
    assert run.complete(len(paths), truncated=truncated).status_code == 200


def test_missing_assets_are_marked_and_come_back(
    proxy: TestClient, factory: Factory, org: Org
) -> None:
    agent = org.agent()

    def missing() -> set[str]:
        return {p for p, a in assets(factory, org.source_id).items() if a.missing_since}

    rescan(proxy, org, agent, "a.t1", "a.t2", "a.t3")
    first_ids = {p: a.id for p, a in assets(factory, org.source_id).items()}
    rescan(proxy, org, agent, "a.t1", truncated=True)
    assert missing() == set()  # a partial list proves nothing
    rescan(proxy, org, agent)
    assert missing() == set()  # neither does an empty one
    rescan(proxy, org, agent, "a.t1", "a.t2")
    assert missing() == {"a.t3"}
    since = assets(factory, org.source_id)["a.t3"].missing_since
    rescan(proxy, org, agent, "a.t1", "a.t2")
    assert assets(factory, org.source_id)["a.t3"].missing_since == since
    rescan(proxy, org, agent, "a.t1", "a.t2", "a.t3")
    assert missing() == set()
    assert {p: a.id for p, a in assets(factory, org.source_id).items()} == first_ids


def test_a_removed_table_keeps_its_identity_and_is_listed_only_on_request(
    proxy: TestClient, public: TestClient, factory: Factory, org: Org, other: Org
) -> None:
    """The pilot's sequence: a table appears in the second scan and is gone in the third."""

    def listed(**params: Any) -> dict[str, Any]:
        response = public.get(
            f"/api/v1/data-sources/{org.source_id}/assets",
            params=params,
            headers=bearer(org.tenant_id, READ),
        )
        assert response.status_code == 200
        return {item["path"]: item for item in response.json()["items"]}

    agent = org.agent()
    rescan(proxy, other, other.agent(), "a.customers", "a.invoices")  # same names, other tenant
    rescan(proxy, org, agent, "a.customers", "a.orders")
    first = listed()
    rescan(proxy, org, agent, "a.customers", "a.orders", "a.invoices")
    second = listed()
    assert set(second) - set(first) == {"a.invoices"}
    rescan(proxy, org, agent, "a.customers", "a.orders")

    assert set(listed()) == {"a.customers", "a.orders"}
    third = listed(include_missing=True)
    assert set(third) == set(second)
    invoices = third["a.invoices"]
    assert invoices["missing_since"] is not None
    assert invoices == {**second["a.invoices"], "missing_since": invoices["missing_since"]}
    for path in first:
        assert third[path]["missing_since"] is None
        for field in ("id", "asset_type", "first_recorded_at"):
            assert third[path][field] == first[path][field]

    counts = sorted(
        (e.event_metadata["assets"], e.event_metadata["new"], e.event_metadata["missing"])
        for e in events(factory, org.tenant_id, "inventory.recorded")
    )
    assert counts == [(2, 0, 1), (2, 2, 0), (3, 1, 0)]
    assert not any(a.missing_since for a in assets(factory, other.source_id).values())


@pytest.mark.parametrize("ending", ["failed", "cancelled", "crashed"])
def test_an_unfinished_scan_changes_nothing_in_the_inventory(
    proxy: TestClient, factory: Factory, org: Org, ending: str
) -> None:
    def inventory() -> dict[str, tuple[Any, ...]]:
        return {
            path: (a.id, a.created_at, a.last_seen_at, a.last_scan_id, a.missing_since)
            for path, a in assets(factory, org.source_id).items()
        }

    agent = org.agent()
    rescan(proxy, org, agent, "a.t1", "a.t2")
    before = inventory()
    run = begin(proxy, org, agent)
    assert run.send("a.t1", "a.new").status_code == 200  # a.t2 was not listed (yet)
    if ending == "failed":
        assert run.fail("timeout").status_code == 200
    elif ending == "cancelled":
        org.coord.cancel_scan(run.scan_id, tenant_id=org.tenant_id, actor="user:ops")
    else:
        later = datetime.now(UTC) + timedelta(minutes=30)
        LeaseRecoveryService(factory, clock=lambda: later).recover(tenant_id=org.tenant_id)
    ScanSettlementService(factory).settle(tenant_id=org.tenant_id)
    assert scan_row(factory, run.scan_id).status is not ScanStatus.COMPLETED
    assert inventory() == before


def test_discovery_limited_to_schemas_marks_nothing_missing(
    proxy: TestClient, factory: Factory, org: Org
) -> None:
    agent = org.agent()
    rescan(proxy, org, agent, "a.t1", "b.t1")
    scan_id = org.scan()
    limited = org.task(
        scan_id, task_type="discover_assets", parameters={"schemas": ["a"]}, priority=100
    )
    run = claim(proxy, agent)
    assert run.task_id == limited
    run.send("a.t1")
    assert run.complete(1).status_code == 200
    assert not any(a.missing_since for a in assets(factory, org.source_id).values())
    assert scan_row(factory, scan_id).status is ScanStatus.RUNNING  # its other task is open


def test_older_overlapping_discovery_does_not_overwrite_newer_results(
    proxy: TestClient, factory: Factory, org: Org
) -> None:
    # Two scans of one source cannot overlap (Day 25); two discoveries of one scan can.
    scan_id = org.scan()
    org.task(scan_id, task_type="discover_assets")
    older, newer = claim(proxy, org.agent()), claim(proxy, org.agent())
    older.send("a.old", "a.both")
    newer.raw(
        {"attempt": 1, "assets": [
            {"path": "a.both", "asset_type": "table", "size_bytes": 999},
            {"path": "a.new", "asset_type": "table"},
        ]}
    )  # fmt: skip
    assert newer.complete(2).status_code == 200
    assert older.complete(2).status_code == 200
    rows = assets(factory, org.source_id)
    assert set(rows) == {"a.old", "a.both", "a.new"}
    assert rows["a.both"].size_bytes == 999 and rows["a.both"].last_scan_id == newer.scan_id
    assert rows["a.new"].missing_since is None  # the older discovery could not know it


@pytest.mark.parametrize("_round", range(3))
def test_two_tasks_of_one_scan_finishing_together(
    proxy: TestClient, factory: Factory, org: Org, _round: int
) -> None:
    scan_id = org.scan()
    org.task(scan_id, task_type="discover_assets", parameters={"schemas": ["b"]})
    one, two = claim(proxy, org.agent()), claim(proxy, org.agent())
    one.send("a.t1")
    two.send("b.t1")
    results = run_concurrently(lambda: one.complete(1), lambda: two.complete(1))
    assert [r.status_code for r in results] == [200, 200]
    assert scan_row(factory, scan_id).status is ScanStatus.COMPLETED


def test_crash_during_upload_then_retry_by_another_agent(
    proxy: TestClient, factory: Factory, org: Org
) -> None:
    crashed = begin(proxy, org)
    crashed.send("a.t1", "a.ghost")
    later = datetime.now(UTC) + timedelta(minutes=30)
    LeaseRecoveryService(factory, clock=lambda: later).recover(tenant_id=org.tenant_id)
    with factory.begin() as s:  # skip the retry delay
        s.execute(update(ScanTask).filter_by(id=crashed.task_id).values(next_retry_at=None))
    retry = claim(proxy, org.agent())
    assert (retry.task_id, retry.attempt) == (crashed.task_id, 2)
    assert crashed.send("a.t2").status_code == 404  # the task is no longer its own
    retry.send("a.t1")
    assert staged(factory, retry.task_id) == 1  # the first attempt's rows are gone
    assert retry.complete(1).status_code == 200
    assert set(assets(factory, org.source_id)) == {"a.t1"}
    assert scan_row(factory, retry.scan_id).status is ScanStatus.COMPLETED


# --------------------------------------------------------------------------- settlement


def settle(factory: Factory, org: Org, at: datetime | None = None) -> dict[str, int]:
    service = (
        ScanSettlementService(factory, clock=lambda: at) if at else ScanSettlementService(factory)
    )
    result = service.settle(tenant_id=org.tenant_id)
    assert result.failed == 0
    return dict(result.outcomes)


def make_claimable(factory: Factory, task_id: uuid.UUID) -> None:
    with factory.begin() as s:
        s.execute(update(ScanTask).filter_by(id=task_id).values(next_retry_at=None))


def test_temporary_failures_are_retried_then_the_scan_fails(
    proxy: TestClient, factory: Factory, org: Org
) -> None:
    agent = org.agent()
    run = begin(proxy, org, agent)
    for attempt in (1, 2, 3):
        assert run.attempt == attempt
        assert settle(factory, org) == {}  # still running: nothing to do
        assert run.fail("timeout").status_code == 200
        if attempt == 3:
            break
        assert settle(factory, org) == {"retry_scheduled": 1}
        row = task_row(factory, run.task_id)
        assert row.status is TaskStatus.PENDING and row.next_retry_at is not None
        assert timedelta(0) < row.next_retry_at - datetime.now(UTC) <= timedelta(minutes=attempt)
        assert post(proxy, agent[1], "/tasks/claim-next").json()["task"] is None  # not yet
        assert settle(factory, org) == {}
        make_claimable(factory, run.task_id)
        run = claim(proxy, agent)
    assert settle(factory, org) == {"failed": 1}
    assert scan_row(factory, run.scan_id).status is ScanStatus.FAILED
    (event,) = events(factory, org.tenant_id, "scan.failed")
    assert event.actor == "system:scan-settlement"
    assert event.event_metadata["failure_category"] == "timeout"
    assert event.event_metadata["detail_code"] == "57014"
    retries = events(factory, org.tenant_id, "task.retry_scheduled")
    assert len(retries) == 2
    assert all(e.event_metadata["cause"] == "automatic_retry" for e in retries)
    assert settle(factory, org) == {}
    assert assets(factory, org.source_id) == {}


def test_permanent_failure_closes_the_scan_at_once(
    proxy: TestClient, factory: Factory, org: Org
) -> None:
    run = begin(proxy, org)
    run.send("a.t1")
    assert run.fail("authentication").json()["task"]["status"] == "failed"  # contract unchanged
    assert scan_row(factory, run.scan_id).status is ScanStatus.RUNNING
    assert settle(factory, org) == {"failed": 1}
    assert scan_row(factory, run.scan_id).status is ScanStatus.FAILED
    assert task_row(factory, run.task_id).attempt_count == 1
    assert staged(factory, run.task_id) == 0


def test_discovery_completed_without_a_result_is_not_success(
    proxy: TestClient, factory: Factory, org: Org
) -> None:
    run = begin(proxy, org)
    done = post(proxy, run.cert, f"/tasks/{run.task_id}/status", {"status": "completed"})
    assert done.status_code == 200
    assert settle(factory, org) == {"failed": 1}
    (event,) = events(factory, org.tenant_id, "scan.failed")
    assert event.event_metadata["detail_code"] == "results_missing"


def test_cancelled_task_cancels_the_scan(factory: Factory, org: Org) -> None:
    scan_id = org.scan()
    with factory() as s:
        task_id = s.scalars(select(ScanTask.id).filter_by(scan_id=scan_id)).one()
    org.coord.tasks.cancel_task(task_id, tenant_id=org.tenant_id, actor="user:ops")
    assert settle(factory, org) == {"cancelled": 1}
    assert scan_row(factory, scan_id).status is ScanStatus.CANCELLED


def test_scans_with_other_open_work_are_left_alone(
    proxy: TestClient, factory: Factory, org: Org
) -> None:
    run = begin(proxy, org)
    org.task(run.scan_id)
    pending_scan = org.scan(start=False)
    run.send("a.t1")
    assert run.complete(1).status_code == 200
    assert settle(factory, org) == {}
    assert scan_row(factory, run.scan_id).status is ScanStatus.RUNNING
    assert scan_row(factory, pending_scan).status is ScanStatus.PENDING


def test_one_failing_scan_does_not_stop_the_others(
    proxy: TestClient,
    factory: Factory,
    org: Org,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    runs = [begin(proxy, org) for _ in range(3)]
    for run in runs:
        assert run.fail("configuration").status_code == 200
    original = ScanSettlementService.settle_in

    def flaky(self: Any, session: Session, scan: Scan, actor: str) -> Settlement | None:
        outcome = original(self, session, scan, actor)
        if scan.id == runs[0].scan_id:
            raise RuntimeError(f"boom {SENTINEL}")
        return outcome

    with monkeypatch.context() as m:
        m.setattr(ScanSettlementService, "settle_in", flaky)
        result = ScanSettlementService(factory).settle(tenant_id=org.tenant_id)
    assert (dict(result.outcomes), result.failed) == ({"failed": 2}, 1)
    assert scan_row(factory, runs[0].scan_id).status is ScanStatus.RUNNING  # rolled back
    assert SENTINEL not in caplog.text
    assert settle(factory, org) == {"failed": 1}


def test_concurrent_settlement_happens_once(proxy: TestClient, factory: Factory, org: Org) -> None:
    runs = [begin(proxy, org) for _ in range(4)]
    for i, run in enumerate(runs):
        run.fail("configuration" if i % 2 else "timeout")
    results = run_concurrently(
        *[lambda: ScanSettlementService(factory).settle(tenant_id=org.tenant_id)] * 3
    )
    assert all(not isinstance(r, Exception) and r.failed == 0 for r in results), results
    settle(factory, org)
    assert len(events(factory, org.tenant_id, "scan.failed")) == 2
    for i, run in enumerate(runs):
        row = task_row(factory, run.task_id)
        assert row.status is (TaskStatus.FAILED if i % 2 else TaskStatus.PENDING)


def test_settlement_stays_inside_the_requested_tenant(
    proxy: TestClient, factory: Factory, org: Org, other: Org
) -> None:
    mine, theirs = begin(proxy, org), begin(proxy, other)
    mine.fail("configuration")
    theirs.fail("configuration")
    assert settle(factory, org) == {"failed": 1}
    assert scan_row(factory, theirs.scan_id).status is ScanStatus.RUNNING


def test_scheduler_and_single_pass_settle_scans(
    proxy: TestClient, factory: Factory, org: Org
) -> None:
    config = Settings(_env_file=None)
    run = begin(proxy, org)
    run.fail("configuration")
    result = run_maintenance_pass(factory, settings=config, tenant_id=org.tenant_id)
    assert dict(result.settlement.outcomes) == {"failed": 1}

    # An agent that vanished on the last attempt: recovery and settlement in one pass.
    run = begin(proxy, org)
    with factory.begin() as s:
        s.execute(update(ScanTask).filter_by(id=run.task_id).values(attempt_count=3))
    later = datetime.now(UTC) + timedelta(minutes=30)
    report = MaintenanceScheduler(
        factory, settings=config, clock=lambda: later, lock=NoClusterLock()
    ).run_pass()
    assert report.ok and report.settlements.get("failed", 0) >= 1
    assert scan_row(factory, run.scan_id).status is ScanStatus.FAILED


# --------------------------------------------------------------------------- reading


Read = Callable[..., Any]


@pytest.fixture
def read(public: TestClient, org: Org) -> Read:
    def call(source_id: Any = None, scope: str = READ, tenant: Any = None, **params: Any) -> Any:
        return public.get(
            f"/api/v1/data-sources/{source_id or org.source_id}/assets",
            params=params,
            headers=bearer(tenant or org.tenant_id, scope),
        )

    return call


def test_reading_the_inventory(proxy: TestClient, org: Org, read: Read) -> None:
    empty = read().json()
    assert empty == {
        "items": [], "total": 0, "limit": 100, "next_after": None, "latest_inventory": None,
    }  # fmt: skip
    agent = org.agent()
    rescan(proxy, org, agent, *[f"a.t{i}" for i in range(5)])
    rescan(proxy, org, agent, *[f"a.t{i}" for i in range(4)])

    seen: list[str] = []
    after = None
    for expected in (2, 2):
        page = read(limit=2, **({"after": after} if after else {})).json()
        assert page["total"] == 4 and len(page["items"]) == expected
        seen += [a["path"] for a in page["items"]]
        after = page["next_after"]
    assert seen == ["a.t0", "a.t1", "a.t2", "a.t3"] and after is None
    everything = read(include_missing=True).json()
    assert everything["total"] == 5
    assert [a["path"] for a in everything["items"] if a["missing_since"]] == ["a.t4"]
    latest = everything["latest_inventory"]
    assert (latest["asset_count"], latest["truncated"]) == (4, False)
    assert set(everything["items"][0]) == {
        "id", "path", "asset_type", "size_bytes", "source_modified_at", "first_recorded_at",
        "last_seen_at", "missing_since",
    }  # fmt: skip


def test_reading_requires_scope_and_stays_inside_the_tenant(
    proxy: TestClient, public: TestClient, org: Org, other: Org, read: Read
) -> None:
    rescan(proxy, org, org.agent(), "a.t1")
    assert public.get(f"/api/v1/data-sources/{org.source_id}/assets").status_code == 401
    everything_else = (
        "scans:read scans:write tasks:read tasks:write agents:read agents:write agents:approve"
    )
    assert error(read(scope=everything_else))[0] == 403
    foreign, unknown = read(tenant=other.tenant_id), read(source_id=uuid.uuid4())
    assert error(foreign) == error(unknown) == (404, "data_source_not_found")
    assert foreign.json()["error"]["message"] == unknown.json()["error"]["message"]
    assert read().json()["total"] == 1
    for bad in ({"limit": 0}, {"limit": 501}, {"after": "x' OR 1=1"}, {"after": PII}):
        response = read(**bad)
        assert response.status_code == 422 and PII not in response.text
    assert (
        public.post(
            f"/api/v1/data-sources/{org.source_id}/assets", headers=bearer(org.tenant_id, READ)
        ).status_code
        == 405
    )
