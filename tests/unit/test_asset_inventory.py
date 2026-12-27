"""Day 20 unit tests: safe asset names, the agent's upload, scan settlement rules, the body
size limit and the admin command line. No network, no database. SYNTHETIC data only."""

import json
import logging
import os
import re
import stat
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from pydantic import ValidationError

from agent.classifier.validators import luhn_check_digit, verhoeff_check_digit
from agent.connectors.contract import AssetKind, AssetRef
from agent.connectors.registry import ConnectorRegistry
from agent.runtime import (
    AgentRuntime,
    CoreClient,
    DatabaseMaterial,
    DiscoverAssetsHandler,
    RunResult,
    TaskFailure,
    TaskHandlerRegistry,
)
from agent.runtime.asset_names import KEY_FILE, AssetNamer, has_personal_identifier, is_safe
from agent.runtime.bootstrap import PILOT_SOURCE_TYPES, build_handlers
from agent.runtime.config import AgentRuntimeConfig
from agent.runtime.core_client import ASSET_BATCH_SIZE, AssetUpload
from agent.runtime.handlers import Inventory, TaskContext, TaskOutcome
from backend.admin import __main__ as admin_cli
from backend.admin.provisioning import ProvisioningError, _label, _vault_ref
from backend.agent_gateway.ingestion import INVENTORY_SOURCE_TYPES, MAX_BATCH_ASSETS
from backend.agent_gateway.scheduler import MaintenanceScheduler, NoClusterLock
from backend.api.errors import install_error_handling
from backend.api.limits import BodySizeLimitMiddleware
from backend.api.v1.agent_channel import AssetBatchRequest, CompleteAssetsRequest
from backend.orchestrator.settlement import (
    PERMANENT_FAILURES,
    Settlement,
    SettlementResult,
    decide,
    is_retryable,
    retry_delay,
)
from backend.store.asset_repository import ASSET_PATH_RE
from backend.store.models import FailureCategory, ScanTask, TaskStatus, TaskType
from backend.store.models.discovery_staging import MAX_ASSET_PATH_LENGTH
from tests.agent_runtime_fakes import NETWORK, FakeCore, task_json

MOBILE = "9876543210"
AADHAAR = "73918264051" + verhoeff_check_digit("73918264051")
CARD = "453201511283036" + luhn_check_digit("453201511283036")
PAN = "ZQXPA7391K"

# --------------------------------------------------------------------------- names


@pytest.mark.parametrize(
    "name",
    [
        "customers",
        "Order Items",
        "tbl_2026",
        "events_20261227",
        "backup_20261227103000",
        "log_202612271030",
        "a$b-c",
        "x" * 64,
        "HDFC0001234",  # a bank branch code (IFSC) is not personal data
        "2026_12_27",
    ],
)
def test_ordinary_names_are_sent_unchanged(name: str) -> None:
    assert is_safe(name)
    assert AssetNamer(None).path("public", name) == f"public.{name}"


@pytest.mark.parametrize(
    "name",
    [
        f"visits_{MOBILE}",
        f"visits{MOBILE}x",
        f"v_{MOBILE[:5]}_{MOBILE[5:]}",
        f"91{MOBILE}",
        f"kyc_{AADHAAR}",
        f"kyc{AADHAAR[:4]}_{AADHAAR[4:8]}_{AADHAAR[8:]}x",
        f"card_{CARD}",
        f"card-{CARD[:4]}-{CARD[4:8]}-{CARD[8:12]}-{CARD[12:]}",
        f"tax_{PAN}",
        f"tax{PAN.lower()}docs",
        f"27{PAN}1Z5",
        "account_123456789012",
        "asha@example.test",
        "a.b",
        "ग्राहक",
        "with\nnewline",
        "quote'name",
        " leading",
        "trailing ",
        "x" * 65,
        "",
        "~0123456789abcdef",  # must not be able to imitate a reference
    ],
)
def test_risky_or_unusual_names_become_opaque(name: str, tmp_path: Path) -> None:
    path = AssetNamer(tmp_path).path("public", name)
    assert re.fullmatch(r"public\.~[0-9a-f]{16}", path)
    assert ASSET_PATH_RE.fullmatch(path)


def test_references_are_stable_per_agent_and_keyed(tmp_path: Path) -> None:
    name = f"visits_{MOBILE}"
    first = AssetNamer(tmp_path / "a").path("public", name)
    assert AssetNamer(tmp_path / "a").path("public", name) == first  # after a restart
    assert AssetNamer(tmp_path / "b").path("public", name) != first  # another key
    assert AssetNamer(tmp_path / "a").path("other", name).split(".")[1] != first.split(".")[1]
    key = tmp_path / "a" / KEY_FILE
    assert len(key.read_bytes()) == 32
    assert [p.name for p in key.parent.iterdir()] == [KEY_FILE]  # no temporary file left
    if os.name == "posix":
        assert stat.S_IMODE(key.stat().st_mode) == 0o600


def test_risky_schema_name_is_replaced_too(tmp_path: Path) -> None:
    left, right = AssetNamer(tmp_path).path(f"t_{MOBILE}", "orders").split(".")
    assert left.startswith("~") and right == "orders"


def test_risky_name_without_a_usable_key_fails_closed(tmp_path: Path) -> None:
    for namer, code in (
        (AssetNamer(None), "state_dir_required"),
        (AssetNamer(tmp_path), "state_dir_unusable"),
    ):
        if code == "state_dir_unusable":
            (tmp_path / KEY_FILE).write_bytes(b"short")
        with pytest.raises(TaskFailure) as err:
            namer.path("public", f"visits_{MOBILE}")
        assert (err.value.category, err.value.code) == ("configuration", code)
        assert MOBILE not in str(err.value)


def test_every_agent_path_is_accepted_by_the_core(tmp_path: Path) -> None:
    namer = AssetNamer(tmp_path)
    chars = ["a", "Z", "0", "_", "$", "-", " ", ".", "~", "é", "\n", "'", "/"]
    names = [a + b + c for a in chars for b in chars for c in chars] + ["y" * n for n in (63, 64)]
    for name in names:
        path = namer.path(name, name)
        assert ASSET_PATH_RE.fullmatch(path) and len(path) <= MAX_ASSET_PATH_LENGTH
        AssetBatchRequest.model_validate(
            {"attempt": 1, "assets": [{"path": path, "asset_type": "table"}]}
        )


@pytest.mark.parametrize(
    "path", ["a", "a.b.c", ".b", "a.", "a.b\n", "a.b'", "é.b", "a.~123", "a. b", "a.b ", "s3://x.y"]
)
def test_core_rejects_other_path_shapes(path: str) -> None:
    assert not ASSET_PATH_RE.fullmatch(path)
    with pytest.raises(ValidationError):
        AssetBatchRequest.model_validate(
            {"attempt": 1, "assets": [{"path": path, "asset_type": "table"}]}
        )


def test_agent_and_core_limits_agree() -> None:
    assert ASSET_BATCH_SIZE == MAX_BATCH_ASSETS
    assert PILOT_SOURCE_TYPES == INVENTORY_SOURCE_TYPES


@pytest.mark.parametrize(
    "extra", ["tenant_id", "source_id", "agent_id", "rows", "sample", "columns", "etag"]
)
def test_requests_have_no_place_for_identities_or_content(extra: str) -> None:
    asset = {"path": "a.b", "asset_type": "table"}
    with pytest.raises(ValidationError):
        AssetBatchRequest.model_validate({"attempt": 1, "assets": [{**asset, extra: "x"}]})
    with pytest.raises(ValidationError):
        AssetBatchRequest.model_validate({"attempt": 1, "assets": [asset], extra: "x"})
    with pytest.raises(ValidationError):
        CompleteAssetsRequest.model_validate(
            {"attempt": 1, "asset_count": 0, "truncated": False, extra: "x"}
        )


# --------------------------------------------------------------------------- agent upload


def inventory(count: int, *, truncated: bool = False) -> Inventory:
    return Inventory(
        tuple(AssetUpload(f"public.t{i}", "table", size_bytes=i) for i in range(count)), truncated
    )


class InventoryHandler:
    task_type = "discover_assets"

    def __init__(self, result: Inventory) -> None:
        self.result = result

    def validate(self, parameters: Any) -> Any:
        return dict(parameters)

    def run(self, context: TaskContext, parameters: Any) -> TaskOutcome:
        return TaskOutcome(summary={"assets": len(self.result.assets)}, inventory=self.result)


def agent_for(core: FakeCore, result: Inventory) -> AgentRuntime:
    registry = TaskHandlerRegistry()
    registry.register(InventoryHandler(result))
    return AgentRuntime(CoreClient(core), registry, lease_seconds=60, report_retry_seconds=0)


def offer(core: FakeCore, **kwargs: Any) -> str:
    task_id = uuid.uuid4()
    core.offer(task_json(task_id, **kwargs))
    return str(task_id)


@pytest.mark.parametrize(("count", "batches"), [(0, 0), (1, 1), (500, 1), (501, 2), (1200, 3)])
def test_inventory_is_uploaded_in_batches_then_confirmed(count: int, batches: int) -> None:
    core = FakeCore()
    task_id = offer(core, attempt_count=1)
    agent = agent_for(core, inventory(count, truncated=count == 501))
    assert agent.run_once() is RunResult.COMPLETED
    assert core.actions(task_id) == ["start", "lease", *["assets"] * batches, "assets/complete"]
    assert core.bodies("assets/complete") == [
        {"attempt": 2, "asset_count": count, "truncated": count == 501}
    ]  # the attempt comes from the answer to start, not from the claim
    assert len(core.staged.get((task_id, 2), {})) == count
    assert agent.last_outcome is not None


def test_lost_answers_are_repeated_without_duplicates() -> None:
    core = FakeCore()
    task_id = offer(core)
    core.fail("assets", NETWORK, 503)
    core.fail("assets/complete", NETWORK)
    assert agent_for(core, inventory(3)).run_once() is RunResult.COMPLETED
    assert core.actions(task_id).count("assets") == 3
    assert len(core.staged[(task_id, 1)]) == 3


def test_core_down_during_upload_is_never_success() -> None:
    core = FakeCore()
    offer(core)
    core.always_fail["assets"] = NETWORK
    agent = agent_for(core, inventory(3))
    assert agent.run_once() is RunResult.UNREPORTED
    assert "assets/complete" not in core.actions() and agent.last_outcome is None


@pytest.mark.parametrize(
    ("action", "answer"),
    [
        ("assets", (422, "validation_error")),
        ("assets", (413, "payload_too_large")),
        ("assets", (409, "results_not_accepted")),
        ("assets/complete", (409, "asset_count_mismatch")),
    ],
)
def test_refused_result_is_reported_as_a_failure(action: str, answer: tuple[int, str]) -> None:
    core = FakeCore()
    offer(core)
    core.fail(action, answer)
    assert agent_for(core, inventory(3)).run_once() is RunResult.FAILED
    assert core.bodies("status") == [
        {
            "status": "failed",
            "failure_category": "internal",
            "failure_code": "results_rejected",
        }
    ]


@pytest.mark.parametrize(
    "answer", [(404, "task_not_found"), (409, "task_lease_expired"), (409, "stale_attempt")]
)
def test_lost_task_during_upload_is_not_reported(answer: tuple[int, str]) -> None:
    core = FakeCore()
    offer(core)
    core.fail("assets", answer)
    assert agent_for(core, inventory(3)).run_once() is RunResult.UNREPORTED
    assert "status" not in core.actions()


def test_agent_revoked_during_upload_stops() -> None:
    core = FakeCore()
    offer(core)
    core.fail("assets", (401, "agent_unauthenticated"))
    agent = agent_for(core, inventory(3))
    assert agent.run_once() is RunResult.UNAUTHORIZED
    assert agent.stopping


def test_inventory_reprs_hide_names() -> None:
    result = inventory(2)
    outcome = TaskOutcome(summary={"assets": 2}, inventory=result)
    assert "public" not in repr(outcome) + repr(result) + repr(result.assets[0])


# --------------------------------------------------------------------------- discovery handler


class FakeEngine:
    def dispose(self) -> None:
        return None


class FakeConnector:
    source_type = "postgresql"
    names: tuple[tuple[str, str], ...] = ()

    def __init__(self, config: Any, *, engine: Any) -> None:
        self.config = config

    def list_assets(self, *, limit: int | None = None) -> list[AssetRef]:
        return [
            AssetRef("postgresql", f"{s}.{t}", AssetKind.TABLE, t, container=s, etag="zz-etag")
            for s, t in self.names
        ][:limit]


class Materials:
    def resolve(self, source_id: uuid.UUID, source_type: str) -> DatabaseMaterial:
        return DatabaseMaterial(source_type, "db.test", 5432, "crm", "reader", "zz-secret")


class FakeConnectors(ConnectorRegistry):
    def is_registered(self, source_type: str) -> bool:
        return source_type == "postgresql"

    def create(self, source_type: str, config: Any, **dependencies: Any) -> Any:
        return FakeConnector(config, **dependencies)


@pytest.fixture
def connectors() -> Iterator[ConnectorRegistry]:
    yield FakeConnectors()
    FakeConnector.names = ()


def discover(
    connectors: ConnectorRegistry, state: Path | None, caplog: Any, **kwargs: Any
) -> tuple[RunResult, FakeCore]:
    handler = DiscoverAssetsHandler(
        Materials(),  # type: ignore[arg-type]
        connectors=connectors,
        state_dir=state,
        engine_factory=lambda _m: FakeEngine(),  # type: ignore[arg-type,return-value]
        **kwargs,
    )
    registry = TaskHandlerRegistry()
    registry.register(handler)
    core = FakeCore()
    offer(core)
    caplog.set_level(logging.DEBUG)
    agent = AgentRuntime(CoreClient(core), registry, lease_seconds=60, report_retry_seconds=0)
    return agent.run_once(), core


def test_only_safe_metadata_leaves_the_agent(
    connectors: ConnectorRegistry, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    FakeConnector.names = (("public", "orders"), ("public", f"v_{MOBILE}"), ("a.b", "c.d"))
    result, core = discover(connectors, tmp_path, caplog)
    assert result is RunResult.COMPLETED
    (batch,) = core.bodies("assets")
    paths = [a["path"] for a in batch["assets"]]
    assert paths[0] == "public.orders"
    assert re.fullmatch(r"public\.~[0-9a-f]{16}", paths[1])
    assert re.fullmatch(r"~[0-9a-f]{16}\.~[0-9a-f]{16}", paths[2])
    assert all(set(a) == {"path", "asset_type"} for a in batch["assets"])
    sent = json.dumps(core.calls)
    for secret in (MOBILE, "zz-etag", "zz-secret", "db.test", "reader"):
        assert secret not in sent and secret not in caplog.text


def test_truncation_is_reported(
    connectors: ConnectorRegistry, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    FakeConnector.names = tuple(("public", f"t{i}") for i in range(5))
    _, core = discover(connectors, tmp_path, caplog, max_assets=3)
    assert core.bodies("assets/complete") == [{"attempt": 1, "asset_count": 3, "truncated": True}]


def test_risky_name_without_state_dir_fails_the_task(
    connectors: ConnectorRegistry, caplog: pytest.LogCaptureFixture
) -> None:
    FakeConnector.names = (("public", f"v_{MOBILE}"),)
    result, core = discover(connectors, None, caplog)
    assert result is RunResult.FAILED and "assets" not in core.actions()
    assert core.bodies("status")[0]["failure_code"] == "state_dir_required"
    assert MOBILE not in caplog.text


def test_s3_is_refused_before_any_credentials_are_resolved(tmp_path: Path) -> None:
    class Untouched:
        def resolve(self, source_id: uuid.UUID, source_type: str) -> Any:
            raise AssertionError("S3 must be refused before credentials are resolved")

    config = AgentRuntimeConfig("https://core.test", tmp_path, tmp_path, tmp_path)
    registry = build_handlers(config, Untouched())  # type: ignore[arg-type]
    core = FakeCore()
    offer(core, source_type="s3")
    agent = AgentRuntime(CoreClient(core), registry, lease_seconds=60, report_retry_seconds=0)
    assert agent.run_once() is RunResult.FAILED
    assert core.bodies("status") == [
        {
            "status": "failed",
            "failure_category": "unsupported_operation",
            "failure_code": "source_type_not_enabled",
        }
    ]


# --------------------------------------------------------------------------- settlement rules


def task(status: TaskStatus, **kwargs: Any) -> ScanTask:
    kwargs.setdefault("task_type", TaskType.DISCOVER_ASSETS)
    kwargs.setdefault("attempt_count", 1)
    kwargs.setdefault("max_attempts", 3)
    return ScanTask(id=uuid.uuid4(), status=status, **kwargs)


def failed(category: FailureCategory = FailureCategory.TIMEOUT, **kwargs: Any) -> ScanTask:
    return task(TaskStatus.FAILED, failure_category=category, failure_code="57014", **kwargs)


def done(**kwargs: Any) -> ScanTask:
    kwargs.setdefault("result_asset_count", 0)
    return task(TaskStatus.COMPLETED, **kwargs)


def test_settlement_decisions() -> None:
    assert decide([]) is None
    for status in (TaskStatus.PENDING, TaskStatus.CLAIMED, TaskStatus.RUNNING):
        assert decide([done(), failed(FailureCategory.CONFIGURATION), task(status)]) is None

    def outcome(*tasks: ScanTask) -> Settlement:
        decision = decide(tasks)
        assert decision is not None
        return decision.outcome

    assert outcome(done()) is Settlement.COMPLETED
    assert outcome(done(), task(TaskStatus.CANCELLED)) is Settlement.CANCELLED
    assert outcome(done(), failed()) is Settlement.RETRY_SCHEDULED
    # A final failure wins: retrying the other task could not save the scan.
    assert outcome(failed(), failed(FailureCategory.NOT_FOUND)) is Settlement.FAILED
    assert outcome(failed(attempt_count=3), task(TaskStatus.CANCELLED)) is Settlement.FAILED

    exhausted = decide([failed(attempt_count=3)])
    assert exhausted is not None
    assert (exhausted.category, exhausted.code) == (FailureCategory.TIMEOUT, "57014")
    missing = decide([done(result_asset_count=None)])
    assert missing is not None
    assert (missing.outcome, missing.category, missing.code) == (
        Settlement.FAILED,
        FailureCategory.AGENT_ERROR,
        "results_missing",
    )
    assert outcome(done(task_type=TaskType.SAMPLE_DATA, result_asset_count=None), done()) is (
        Settlement.COMPLETED
    )


@pytest.mark.parametrize("category", list(FailureCategory))
def test_only_temporary_failures_are_retryable(category: FailureCategory) -> None:
    assert is_retryable(failed(category)) is (category not in PERMANENT_FAILURES)
    assert not is_retryable(failed(category, attempt_count=3))


def test_retry_delay_doubles_and_is_capped() -> None:
    minutes = [retry_delay(n) / timedelta(minutes=1) for n in range(1, 11)]
    assert minutes == [1, 2, 4, 8, 15, 15, 15, 15, 15, 15]


# --------------------------------------------------------------------------- scheduler step


class FakeStep:
    def __init__(self, result: Any) -> None:
        self.result = result
        self.calls = 0

    def _run(self, **_kwargs: Any) -> Any:
        self.calls += 1
        if isinstance(self.result, Exception):
            raise self.result
        return self.result

    evaluate = recover = settle = _run


def scheduler(health: FakeStep, recovery: FakeStep, settlement: FakeStep) -> MaintenanceScheduler:
    return MaintenanceScheduler(
        lambda: None,  # type: ignore[arg-type,return-value]
        lock=NoClusterLock(),
        health=health,  # type: ignore[arg-type]
        recovery=recovery,  # type: ignore[arg-type]
        settlement=settlement,  # type: ignore[arg-type]
    )


def test_settlement_runs_even_when_the_other_steps_fail() -> None:
    settle = FakeStep(SettlementResult({"completed": 2, "retry_scheduled": 1}, skipped=1, failed=1))
    report = scheduler(FakeStep(ValueError("x")), FakeStep(KeyError("y")), settle).run_pass()
    assert report.errors == ("health:ValueError", "recovery:KeyError")
    assert report.settlements == {"completed": 2, "retry_scheduled": 1}
    assert (report.settlement_skipped, report.settlement_failed) == (1, 1)
    assert report.changed


def test_settlement_failure_is_isolated_and_sanitized(caplog: pytest.LogCaptureFixture) -> None:
    broken = FakeStep(RuntimeError(f"row {MOBILE}"))
    loop = scheduler(FakeStep(None), FakeStep(KeyError("y")), broken)
    report = loop.run_pass()
    assert "settlement:RuntimeError" in report.errors and not report.ok
    assert MOBILE not in repr(report) + caplog.text


# --------------------------------------------------------------------------- body limit


@pytest.fixture
def limited() -> TestClient:
    app = FastAPI()
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=100)
    install_error_handling(app)

    @app.post("/echo")
    async def echo(request: Request) -> dict[str, int]:
        return {"size": len(await request.body())}

    @app.post("/model")
    def model(body: dict[str, Any]) -> dict[str, int]:
        return {"keys": len(body)}

    return TestClient(app, raise_server_exceptions=False)


@pytest.mark.parametrize("path", ["/echo", "/model", "/unknown"])
@pytest.mark.parametrize("streamed", [False, True])
def test_oversized_bodies_are_refused(limited: TestClient, path: str, streamed: bool) -> None:
    body = b'{"a": "' + b"x" * 200 + b'"}'

    def chunks() -> Iterator[bytes]:  # no Content-Length
        for i in range(0, len(body), 30):
            yield body[i : i + 30]

    response = limited.post(
        path,
        content=chunks() if streamed else body,
        headers={"Content-Type": "application/json"},
    )
    if path == "/unknown" and streamed:
        assert response.status_code == 404  # answered without reading the body
        return
    assert response.status_code == 413
    error = response.json()["error"]
    assert error["code"] == "payload_too_large"
    assert error["request_id"] == response.headers["X-Request-ID"]


def test_bodies_up_to_the_limit_pass(limited: TestClient) -> None:
    assert limited.post("/echo", content=b"x" * 100).json() == {"size": 100}


# --------------------------------------------------------------------------- admin CLI


@pytest.mark.parametrize(
    "argv",
    [
        ["tenant", "create", "--name", "x", "--password", "zz-secret"],
        ["tenant", "zz-secret"],
        ["zz-secret"],
        ["source", "add", "--tenant", "zz-secret"],
        ["source", "list", "--ten", "zz-secret"],  # abbreviations are not accepted
        ["tenant", "create", "--name"],
        [],
    ],
)
def test_cli_usage_errors_never_repeat_input(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as err:
        admin_cli.main(argv)
    assert err.value.code == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("error: ") and "zz-secret" not in captured.err + captured.out


@pytest.mark.parametrize(
    "value",
    [
        "S3cret-Passw0rd",
        "postgresql://u:p@h/db",
        "postgresql+psycopg:u",
        "mysql:x",
        "https://vault/x",
        "vault://user:pw/x",
        "vault:kv/crm?x=1",
        "vault:kv/crm reader",
        "vault:?",
        "",
    ],
)
def test_vault_ref_refuses_secrets_and_connection_strings(value: str) -> None:
    with pytest.raises(ProvisioningError) as err:
        _vault_ref(value)
    assert err.value.code == "invalid_vault_ref"
    assert value == "" or value not in str(err.value)


@pytest.mark.parametrize(
    "value", ["vault:kv/crm#reader", "vault://secret/crm", "aws-sm:arn:aws:x:1:secret:crm", None]
)
def test_vault_ref_accepts_references(value: str | None) -> None:
    assert _vault_ref(value) == value


@pytest.mark.parametrize("value", ["", "  ", "a\nb", "x" * 201, "mysql://h", "asha@example.test"])
def test_names_are_validated(value: str) -> None:
    with pytest.raises(ProvisioningError):
        _label("tenant", value)


def test_actor_does_not_come_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    before = admin_cli.os_actor()
    for name in ("USER", "USERNAME", "LOGNAME", "LNAME"):
        monkeypatch.setenv(name, "someone-else")
    assert admin_cli.os_actor() == before
    assert re.fullmatch(r"cli:[A-Za-z0-9_.-]{1,100}", before) and "someone" not in before


def test_personal_identifier_check_handles_long_input() -> None:
    started = datetime.now(UTC)
    has_personal_identifier("a1_" * 20_000)
    assert datetime.now(UTC) - started < timedelta(seconds=5)
