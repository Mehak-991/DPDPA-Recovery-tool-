"""Day 25 unit tests: the query rate limit, the read-only account rule and views.
No network. SYNTHETIC data only."""

import json
import threading
import uuid
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, text

from agent.connectors.account import mysql_can_write, mysql_grants_allow_writes, mysql_roles
from agent.connectors.contract import AssetKind, AssetRef, ConnectionState
from agent.connectors.database import _CONNECTION_MESSAGES, WRITE_ACCESS
from agent.connectors.errors import ErrorCategory, make_error
from agent.connectors.throttle import DEFAULT_QUERIES_PER_SECOND, QueryThrottle
from agent.runtime import CredentialUnavailableError, DatabaseMaterial, DiscoverAssetsHandler
from agent.runtime.credentials import LocalSourceMaterialProvider
from agent.runtime.discover import DiscoveredAsset, DiscoveryResult, _failure
from backend.agent_gateway.ingestion import INVENTORY_ASSET_TYPES
from backend.api.v1.agent_channel import AssetBatchRequest
from backend.orchestrator.settlement import PERMANENT_FAILURES
from backend.store.models import FailureCategory

# --------------------------------------------------------------------------- rate limit


class Clock:
    def __init__(self) -> None:
        self.now = 100.0
        self.waits: list[float] = []

    def sleep(self, seconds: float) -> None:
        self.waits.append(round(seconds, 6))
        self.now += seconds

    def throttle(self, rate: float) -> QueryThrottle:
        return QueryThrottle(rate, monotonic=lambda: self.now, sleep=self.sleep)


def test_statements_are_spaced_evenly_without_bursts() -> None:
    clock = Clock()
    throttle = clock.throttle(5)
    for _ in range(4):
        throttle.acquire()
    assert clock.waits == [0.2, 0.2, 0.2]  # the first one does not wait
    clock.now += 60  # a pause does not save up a burst
    for _ in range(3):
        throttle.acquire()
    assert clock.waits[3:] == [0.2, 0.2]


def test_slow_statements_do_not_wait_again() -> None:
    clock = Clock()
    throttle = clock.throttle(5)
    throttle.acquire()
    clock.now += 0.15  # the statement itself took this long
    throttle.acquire()
    clock.now += 3
    throttle.acquire()
    assert clock.waits == [0.05]


def test_threads_share_one_limit() -> None:
    waits: list[float] = []
    throttle = QueryThrottle(10, monotonic=lambda: 0.0, sleep=waits.append)
    threads = [threading.Thread(target=throttle.acquire) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(round(w, 6) for w in waits) == [round(i / 10, 6) for i in range(1, 20)]


@pytest.mark.parametrize("rate", [0, -1, 0.01, 101, float("nan"), float("inf"), True, "5", None])
def test_invalid_rates_are_refused(rate: Any) -> None:
    with pytest.raises(ValueError, match="queries_per_second"):
        QueryThrottle(rate)


def test_every_statement_of_an_engine_waits() -> None:
    clock = Clock()
    engine = create_engine("sqlite://")
    clock.throttle(2).attach(engine)
    with engine.connect() as conn:
        for _ in range(3):
            conn.execute(text("SELECT 1"))
        conn.exec_driver_sql("SELECT 2")
    assert clock.waits == [0.5, 0.5, 0.5]


def test_tasks_of_one_source_share_the_limit() -> None:
    handler = DiscoverAssetsHandler(None)  # type: ignore[arg-type]
    source, other = uuid.uuid4(), uuid.uuid4()
    first = handler._throttle(source, 5.0)
    assert handler._throttle(source, 5.0) is first
    assert handler._throttle(other, 5.0) is not first
    assert handler._throttle(source, 2.0).queries_per_second == 2.0  # definition changed


def database_material(path: Path, **extra: Any) -> DatabaseMaterial:
    source = uuid.uuid4()
    definition = {
        "type": "postgresql", "host": "db.test", "port": 5432, "database": "crm",
        "username": "reader", "password_env": "DPDPA_SRC_TEST_PASSWORD", **extra,
    }  # fmt: skip
    file = path / "sources.json"
    file.write_text(json.dumps({"sources": {str(source): definition}}), encoding="utf-8")
    provider = LocalSourceMaterialProvider(file, env={"DPDPA_SRC_TEST_PASSWORD": "x"})
    material = provider.resolve(source, "postgresql")
    assert isinstance(material, DatabaseMaterial)
    return material


def test_rate_comes_from_the_source_definition(tmp_path: Path) -> None:
    assert DEFAULT_QUERIES_PER_SECOND == 5
    assert database_material(tmp_path).max_queries_per_second == 5
    assert database_material(tmp_path, max_queries_per_second=0.5).max_queries_per_second == 0.5


@pytest.mark.parametrize("rate", [0, 1000, True, "5", None])
def test_invalid_rate_in_the_definition_is_refused(tmp_path: Path, rate: Any) -> None:
    with pytest.raises(CredentialUnavailableError) as exc_info:
        database_material(tmp_path, max_queries_per_second=rate)
    assert exc_info.value.reason == "invalid_definition"


# --------------------------------------------------------------------------- read-only account


@pytest.mark.parametrize(
    "grants",
    [
        ["GRANT USAGE ON *.* TO `r`@`%`", "GRANT SELECT, SHOW VIEW ON `crm`.* TO `r`@`%`"],
        ["GRANT SELECT, PROCESS, SHOW DATABASES ON *.* TO `r`@`%` WITH GRANT OPTION"],
        ["GRANT REFERENCES ON `crm`.* TO `r`@`%`"],  # the pilot runbook's reader account
        ["GRANT SELECT (`id`, `insert, update`) ON `crm`.`t` TO `r`@`%`"],
        ["GRANT USAGE ON *.* TO `r`@`%`", "GRANT `readers`@`%` TO `r`@`%`"],
        ["GRANT SELECT ON *.* TO `r`@`%`", "REVOKE SELECT ON `hr`.* FROM `r`@`%`"],
    ],
)
def test_mysql_read_only_grants_are_accepted(grants: list[str]) -> None:
    assert not mysql_grants_allow_writes(grants)


@pytest.mark.parametrize(
    "grant",
    [
        "GRANT ALL PRIVILEGES ON `crm`.* TO `r`@`%`",
        "GRANT SELECT, INSERT ON `crm`.* TO `r`@`%`",
        "GRANT SELECT, UPDATE (`email`) ON `crm`.`t` TO `r`@`%`",
        "GRANT SELECT, DELETE ON `crm`.`t` TO `r`@`%`",
        "GRANT SELECT, DROP ON *.* TO `r`@`%`",
        "GRANT SELECT, FILE ON *.* TO `r`@`%`",
        "GRANT SELECT, EXECUTE ON `crm`.* TO `r`@`%`",
        "GRANT SYSTEM_VARIABLES_ADMIN ON *.* TO `r`@`%`",
        "GRANT PROXY ON ``@`` TO `r`@`%`",
        "something new",
    ],
)
def test_mysql_other_grants_count_as_write_access(grant: str) -> None:
    assert mysql_grants_allow_writes(["GRANT USAGE ON *.* TO `r`@`%`", grant])


def test_mysql_roles_are_recognised() -> None:
    grants = ["GRANT SELECT ON *.* TO `r`@`%`", "GRANT `a`@`%`,`b``c`@`%` TO `r`@`%`"]
    assert mysql_roles(grants) == ["`a`@`%`,`b``c`@`%`"]


@pytest.mark.parametrize(("role_right", "expected"), [("SELECT", False), ("SELECT, INSERT", True)])
def test_mysql_rights_of_inactive_roles_count(role_right: str, expected: bool) -> None:
    sent: list[str] = []

    class Connection:
        def execute(self, statement: Any) -> list[tuple[str]]:
            return [("GRANT USAGE ON *.* TO `r`@`%`",), ("GRANT `a`@`%`,`b`@`%` TO `r`@`%`",)]

        def exec_driver_sql(self, statement: str) -> list[tuple[str]]:
            sent.append(statement % ())  # what PyMySQL does with every statement
            return [(f"GRANT {role_right} ON `crm`.* TO `r`@`%`",)]

    assert mysql_can_write(Connection()) is expected  # type: ignore[arg-type]
    assert sent == ["SHOW GRANTS FOR CURRENT_USER() USING `a`@`%`,`b`@`%`"]


def test_write_access_is_a_permanent_named_failure() -> None:
    error = make_error(
        ErrorCategory.AUTHORIZATION, "x", source_type="postgresql", cause_code=WRITE_ACCESS
    )
    failure = _failure(error)
    assert (failure.category, failure.code) == ("authorization", "write_access")
    assert FailureCategory(failure.category) in PERMANENT_FAILURES
    assert "read-only" in _CONNECTION_MESSAGES[ConnectionState.WRITE_ACCESS]


# --------------------------------------------------------------------------- views


def test_views_reach_the_core_with_their_own_type() -> None:
    view = AssetRef("postgresql", "public.v", AssetKind.VIEW, "v", container="public")
    result = DiscoveryResult("postgresql", (DiscoveredAsset.of(view),), False)
    (upload,) = DiscoverAssetsHandler(None)._inventory(result).assets  # type: ignore[arg-type]
    assert (upload.path, upload.asset_type) == ("public.v", "view")
    body = {"attempt": 1, "assets": [{"path": upload.path, "asset_type": upload.asset_type}]}
    assert AssetBatchRequest.model_validate(body).assets[0].asset_type in INVENTORY_ASSET_TYPES


@pytest.mark.parametrize("kind", ["object", "file", "collection", "VIEW", "materialized_view"])
def test_other_asset_types_are_still_refused(kind: str) -> None:
    with pytest.raises(ValidationError):
        AssetBatchRequest.model_validate(
            {"attempt": 1, "assets": [{"path": "a.b", "asset_type": kind}]}
        )
