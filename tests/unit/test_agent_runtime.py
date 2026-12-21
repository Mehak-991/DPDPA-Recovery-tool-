"""Scanner Agent runtime unit tests (Day 15): engine, leases, Core client, handlers,
configuration, credentials and discovery. No network, no database: the Core is the
in-memory ``FakeCore``; S3 is a botocore Stubber. SYNTHETIC data only.
"""

import json
import logging
import os
import re
import threading
import time
import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import Any, ClassVar

import pytest
from botocore.stub import Stubber

from agent.runtime import (
    AgentRuntime,
    AgentRuntimeConfig,
    CoreClient,
    CredentialUnavailableError,
    DatabaseMaterial,
    DiscoverAssetsHandler,
    DiscoveryResult,
    LocalSourceMaterialProvider,
    RunResult,
    RuntimeConfigurationError,
    S3Material,
    TaskFailure,
    TaskHandlerRegistry,
    UnconfiguredSourceMaterialProvider,
)
from agent.runtime.core_client import (
    AgentUnauthorized,
    CoreProtocolError,
    CoreUnavailable,
    TaskConflict,
    TaskGone,
)
from agent.runtime.errors import FAILURE_CATEGORIES
from agent.runtime.handlers import (
    CancelToken,
    DuplicateHandlerError,
    TaskContext,
    TaskOutcome,
    UnsupportedTaskTypeError,
)
from agent.runtime.lease import LeaseKeeper
from agent.runtime.transport import HttpResponse
from tests.agent_runtime_fakes import NETWORK, FakeCore, task_json
from tests.unit.s3_stubs import BUCKET, obj, raw_client

REPO = Path(__file__).resolve().parents[2]
SECRET = "zz-Secret-Pw-5550001234"  # noqa: S105 - fake sentinel
SENTINEL = "zz-pii-sentinel-9876543210"


# --------------------------------------------------------------------------- helpers


class StubHandler:
    """A controllable handler: succeeds, fails, raises or blocks until cancelled."""

    task_type: ClassVar[str] = "discover_assets"

    def __init__(self, behaviour: str = "ok", *, delay: float = 0.0) -> None:
        self.behaviour = behaviour
        self.delay = delay
        self.runs = 0
        self.started = threading.Event()

    def validate(self, parameters: Mapping[str, Any]) -> Mapping[str, Any]:
        if "bad" in parameters:
            raise TaskFailure("configuration", "invalid_parameters")
        return dict(parameters)

    def run(self, context: TaskContext, parameters: Mapping[str, Any]) -> TaskOutcome:
        self.runs += 1
        self.started.set()
        deadline = time.monotonic() + self.delay
        while time.monotonic() < deadline:
            context.check()
            time.sleep(0.02)
        if self.behaviour == "fail":
            raise TaskFailure("connection", "08006")
        if self.behaviour == "crash":
            raise RuntimeError(f"password={SECRET} row={SENTINEL}")
        if self.behaviour == "block":
            while True:
                context.check()
                time.sleep(0.02)
        return TaskOutcome(summary={"assets": 2})


def runtime(core: FakeCore, handler: Any = None, **kwargs: Any) -> AgentRuntime:
    registry = TaskHandlerRegistry()
    registry.register(handler or StubHandler())
    kwargs.setdefault("lease_seconds", 60)
    kwargs.setdefault("poll_seconds", 0.05)
    kwargs.setdefault("report_retry_seconds", 0)
    return AgentRuntime(CoreClient(core), registry, **kwargs)


def new_task(core: FakeCore, **kwargs: Any) -> uuid.UUID:
    task_id = uuid.uuid4()
    core.offer(task_json(task_id, **kwargs))
    return task_id


# --------------------------------------------------------------------------- lifecycle


def test_happy_path_claims_starts_renews_runs_and_reports() -> None:
    core = FakeCore()
    handler = StubHandler()
    task_id = new_task(core)
    agent = runtime(core, handler)
    assert agent.run_once() is RunResult.COMPLETED
    assert core.actions() == ["claim-next", "start", "lease", "status"]
    assert core.bodies("claim-next") == [{"task_types": ["discover_assets"]}]
    assert core.bodies("lease") == [{"duration_seconds": 60}]
    assert core.bodies("status") == [{"status": "completed"}]
    assert handler.runs == 1 and agent.last_outcome is not None
    assert core.tasks[str(task_id)]["status"] == "completed"


def test_idle_when_nothing_to_claim() -> None:
    core = FakeCore()
    assert runtime(core).run_once() is RunResult.IDLE
    assert core.actions() == ["claim-next"]


def test_only_registered_task_types_are_claimed_and_others_are_released() -> None:
    core = FakeCore()
    handler = StubHandler()
    task_id = new_task(core, task_type="sample_data")  # e.g. reserved by an operator
    assert runtime(core, handler).run_once() is RunResult.RELEASED
    assert core.actions(task_id) == ["release"] and handler.runs == 0


@pytest.mark.parametrize(
    ("failure", "expected"),
    [((409, "invalid_task_transition"), RunResult.RELEASED),
     ((409, "task_lease_expired"), RunResult.RELEASED),
     ((404, "task_not_found"), RunResult.RELEASED)],
)  # fmt: skip
def test_nothing_executes_when_start_is_refused(failure: Any, expected: RunResult) -> None:
    core = FakeCore()
    handler = StubHandler()
    task_id = new_task(core)
    core.fail("start", failure)
    assert runtime(core, handler).run_once() is expected
    assert handler.runs == 0
    assert "status" not in core.actions(task_id) and "lease" not in core.actions(task_id)


def test_unconfirmed_start_never_executes() -> None:
    core = FakeCore()
    handler = StubHandler()
    new_task(core)
    core.fail("start", NETWORK)
    assert runtime(core, handler).run_once() is RunResult.ABANDONED
    assert handler.runs == 0 and "status" not in core.actions()


def test_lease_must_be_confirmed_before_execution() -> None:
    core = FakeCore()
    handler = StubHandler()
    new_task(core)
    core.fail("lease", (409, "task_lease_expired"))
    assert runtime(core, handler).run_once() is RunResult.ABANDONED
    assert handler.runs == 0 and "status" not in core.actions()


def test_invalid_parameters_are_reported_as_configuration_failure() -> None:
    core = FakeCore()
    task_id = new_task(core, parameters={"bad": 1})
    assert runtime(core).run_once() is RunResult.FAILED
    assert core.bodies("status") == [
        {"status": "failed", "failure_category": "configuration",
         "failure_code": "invalid_parameters"}
    ]  # fmt: skip
    assert core.tasks[str(task_id)]["status"] == "failed"


def test_handler_failure_uses_predefined_category_and_code() -> None:
    core = FakeCore()
    new_task(core)
    assert runtime(core, StubHandler("fail")).run_once() is RunResult.FAILED
    assert core.bodies("status") == [
        {"status": "failed", "failure_category": "connection", "failure_code": "08006"}
    ]


def test_unexpected_handler_errors_never_leak(caplog: pytest.LogCaptureFixture) -> None:
    core = FakeCore()
    new_task(core)
    with caplog.at_level(logging.DEBUG):
        assert runtime(core, StubHandler("crash")).run_once() is RunResult.FAILED
    assert core.bodies("status") == [
        {"status": "failed", "failure_category": "agent_error", "failure_code": "handler_error"}
    ]
    sent = json.dumps(core.calls)
    for text in (sent, caplog.text):
        assert SECRET not in text and SENTINEL not in text


def test_lease_loss_during_execution_abandons_without_reporting() -> None:
    core = FakeCore()
    handler = StubHandler("block")
    task_id = new_task(core)
    core.fail("lease", None)  # first (confirming) extension succeeds
    core.always_fail["lease"] = (404, "task_not_found")  # e.g. recovered by the Core
    agent = runtime(core, handler, lease_seconds=1)
    assert agent.run_once() is RunResult.ABANDONED
    assert "status" not in core.actions(task_id)


def test_scan_cancellation_stops_the_task() -> None:
    core = FakeCore()
    task_id = new_task(core)
    core.fail("lease", None)
    core.always_fail["lease"] = (409, "invalid_task_transition")  # cancelled with its scan
    assert runtime(core, StubHandler("block"), lease_seconds=1).run_once() is RunResult.ABANDONED
    assert "status" not in core.actions(task_id)


def test_network_outage_past_the_deadline_never_assumes_ownership() -> None:
    core = FakeCore()
    task_id = new_task(core)
    core.fail("lease", None)
    core.always_fail["lease"] = NETWORK
    started = time.monotonic()
    assert runtime(core, StubHandler("block"), lease_seconds=1).run_once() is RunResult.ABANDONED
    assert time.monotonic() - started < 3  # gave up at the local deadline, not later
    assert "status" not in core.actions(task_id)


def test_brief_outage_inside_the_lease_is_tolerated() -> None:
    core = FakeCore()
    new_task(core)
    core.fail("lease", None, NETWORK)  # confirm, then one failed renewal
    agent = runtime(core, StubHandler(delay=1.2), lease_seconds=3)
    assert agent.run_once() is RunResult.COMPLETED
    assert core.actions().count("lease") >= 2


def test_report_failure_is_never_success() -> None:
    core = FakeCore()
    new_task(core)
    core.always_fail["status"] = NETWORK
    agent = runtime(core)
    assert agent.run_once() is RunResult.UNREPORTED
    assert agent.last_outcome is None  # no success recorded
    assert core.actions().count("status") == 3


@pytest.mark.parametrize("code", ["task_lease_expired", "invalid_task_transition"])
def test_report_refused_by_core_is_unreported(code: str) -> None:
    core = FakeCore()
    new_task(core)
    core.fail("status", (409, code))
    assert runtime(core).run_once() is RunResult.UNREPORTED


def test_transient_report_failure_is_retried() -> None:
    core = FakeCore()
    new_task(core)
    core.fail("status", NETWORK, (503, "service_unavailable"))
    assert runtime(core).run_once() is RunResult.COMPLETED
    assert core.actions().count("status") == 3


@pytest.mark.parametrize("action", ["claim-next", "start", "lease", "status"])
def test_revoked_agent_stops_immediately(action: str) -> None:
    core = FakeCore()
    handler = StubHandler()
    new_task(core)
    core.fail(action, (401, "agent_unauthenticated"))
    agent = runtime(core, handler)
    assert agent.run_once() is RunResult.UNAUTHORIZED
    assert agent.stopping
    if action in ("claim-next", "start", "lease"):
        assert handler.runs == 0
    assert agent.run_once() is RunResult.STOPPED


def test_shutdown_before_start_releases_the_claim() -> None:
    core = FakeCore()
    handler = StubHandler()
    task_id = new_task(core)
    agent = runtime(core, handler)
    original = core.request

    def stop_after_claim(method: str, path: str, body: bytes | None) -> HttpResponse:
        response = original(method, path, body)
        if path.endswith("claim-next"):
            agent.request_stop()
        return response

    core.request = stop_after_claim  # type: ignore[method-assign]
    assert agent.run_once() is RunResult.RELEASED
    assert core.actions(task_id) == ["release"] and handler.runs == 0


def test_shutdown_grace_lets_a_short_task_finish() -> None:
    core = FakeCore()
    handler = StubHandler(delay=0.5)
    new_task(core)
    agent = runtime(core, handler, shutdown_grace_seconds=10)
    threading.Timer(0.1, agent.request_stop).start()
    assert agent.run_once() is RunResult.COMPLETED


def test_shutdown_grace_exceeded_abandons_unreported() -> None:
    core = FakeCore()
    handler = StubHandler("block")
    task_id = new_task(core)
    agent = runtime(core, handler, shutdown_grace_seconds=0.2)
    threading.Timer(0.1, agent.request_stop).start()
    assert agent.run_once() is RunResult.ABANDONED
    assert "status" not in core.actions(task_id)


def test_run_forever_checks_in_heartbeats_and_stops() -> None:
    core = FakeCore()
    new_task(core)
    agent = runtime(core, StubHandler(delay=1.3))
    assert agent.run_forever(max_tasks=1) is RunResult.COMPLETED
    actions = core.actions()
    assert actions[0] == "check-in" and "heartbeat" in actions


def test_run_forever_stops_when_check_in_is_rejected() -> None:
    core = FakeCore()
    core.fail("check-in", (401, "agent_unauthenticated"))
    assert runtime(core).run_forever() is RunResult.UNAUTHORIZED
    assert core.actions() == ["check-in"]


def test_run_forever_can_stop_when_idle() -> None:
    core = FakeCore()
    assert runtime(core).run_forever(max_tasks=1, stop_when_idle=True) is RunResult.IDLE
    assert core.actions() == ["check-in", "claim-next"]


def test_run_forever_stop_when_idle_also_stops_when_core_is_unavailable() -> None:
    core = FakeCore()
    core.always_fail["claim-next"] = NETWORK
    result = runtime(core).run_forever(stop_when_idle=True)
    assert result is RunResult.CORE_UNAVAILABLE


def test_main_reports_configuration_errors_without_values(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from agent.runtime.__main__ import main

    # Alembic's fileConfig (integration fixtures) disables loggers that already exist.
    monkeypatch.setattr(logging.getLogger("agent.runtime"), "disabled", False)
    for name in list(os.environ):
        if name.startswith("DPDPA_AGENT_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("DPDPA_AGENT_CORE_URL", f"http://{SECRET}@core.example")
    with caplog.at_level(logging.ERROR):
        assert main(["--once"]) == 2
    assert SECRET not in caplog.text
    assert "DPDPA_AGENT_" in caplog.text


def test_one_task_at_a_time() -> None:
    core = FakeCore()
    handler = StubHandler(delay=0.2)
    first, second = new_task(core), new_task(core)
    agent = runtime(core, handler)
    assert [agent.run_once(), agent.run_once()] == [RunResult.COMPLETED, RunResult.COMPLETED]
    order = [t for a, t, _ in core.calls if a in ("start", "status")]
    assert order == [str(first), str(first), str(second), str(second)]


# --------------------------------------------------------------------------- lease keeper


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_lease_keeper_deadline_is_conservative() -> None:
    core = FakeCore()
    core.tasks["t"] = task_json(uuid.uuid4())
    task_id = uuid.UUID(core.tasks["t"]["id"])
    core.tasks[str(task_id)] = core.tasks.pop("t")
    clock = FakeClock()
    cancel = CancelToken()
    keeper = LeaseKeeper(CoreClient(core), task_id, cancel, lease_seconds=300, clock=clock)
    assert keeper.renew() and keeper.owned()
    clock.now += 300 - 30 - 0.001  # just inside deadline minus margin
    assert keeper.owned()
    clock.now += 0.002
    assert not keeper.owned() and cancel.cancelled
    assert keeper.lost_reason == "lease_deadline_passed"


def test_lease_keeper_outage_keeps_the_old_deadline() -> None:
    core = FakeCore()
    task_id = uuid.uuid4()
    core.tasks[str(task_id)] = task_json(task_id)
    clock = FakeClock()
    keeper = LeaseKeeper(CoreClient(core), task_id, CancelToken(), lease_seconds=300, clock=clock)
    assert keeper.renew()
    core.always_fail["lease"] = NETWORK
    clock.now += 200
    assert keeper.renew()  # still within the confirmed lease
    clock.now += 100
    assert not keeper.renew()


@pytest.mark.parametrize(
    ("failure", "reason"),
    [((404, "task_not_found"), "task_not_found"), ((409, "task_lease_expired"),
     "task_lease_expired"), ((401, "agent_unauthenticated"), "agent_unauthorized")],
)  # fmt: skip
def test_lease_keeper_loses_ownership(failure: Any, reason: str) -> None:
    core = FakeCore()
    task_id = uuid.uuid4()
    core.tasks[str(task_id)] = task_json(task_id)
    core.fail("lease", failure)
    cancel = CancelToken()
    keeper = LeaseKeeper(CoreClient(core), task_id, cancel, lease_seconds=300)
    assert not keeper.renew() and cancel.cancelled and keeper.lost_reason == reason
    assert keeper.unauthorized is (failure[0] == 401)
    assert not keeper.renew() or keeper.lost_reason == reason  # never regained


# --------------------------------------------------------------------------- Core client


class Canned:
    def __init__(self, status: int, body: bytes) -> None:
        self.response = HttpResponse(status, body)

    def request(self, method: str, path: str, body: bytes | None) -> HttpResponse:
        return self.response


@pytest.mark.parametrize(
    ("status", "exc"),
    [(401, AgentUnauthorized), (404, TaskGone), (409, TaskConflict), (500, CoreUnavailable),
     (503, CoreUnavailable), (429, CoreUnavailable)],
)  # fmt: skip
def test_client_maps_status_codes(status: int, exc: type[Exception]) -> None:
    body = json.dumps({"error": {"code": "task_lease_expired", "message": SECRET}}).encode()
    with pytest.raises(exc) as info:
        CoreClient(Canned(status, body)).start(uuid.uuid4())
    assert SECRET not in str(info.value)
    assert getattr(info.value, "code", None) == "task_lease_expired"


@pytest.mark.parametrize(
    "body",
    [b"not json", b"{}", json.dumps({"task": {"id": "x"}, "changed": True}).encode(),
     json.dumps({"task": None}).encode(), b"x" * (1024 * 1024 + 2)],
)  # fmt: skip
def test_client_rejects_malformed_responses(body: bytes) -> None:
    with pytest.raises(CoreProtocolError) as info:
        CoreClient(Canned(200, body)).start(uuid.uuid4())
    assert "x" * 50 not in str(info.value)


def test_client_drops_unsafe_error_codes() -> None:
    body = json.dumps({"error": {"code": f"bad code {SECRET}"}}).encode()
    with pytest.raises(TaskConflict) as info:
        CoreClient(Canned(409, body)).start(uuid.uuid4())
    assert info.value.code is None and SECRET not in str(info.value)


def test_client_never_sends_unsafe_failure_fields() -> None:
    core = FakeCore()
    task_id = uuid.uuid4()
    core.tasks[str(task_id)] = task_json(task_id, status="running")
    CoreClient(core).fail(task_id, "made_up", f"{SECRET} with spaces")
    assert core.bodies("status") == [{"status": "failed", "failure_category": "internal"}]


def test_failure_categories_match_the_core() -> None:
    source = (REPO / "backend" / "store" / "models" / "enums.py").read_text(encoding="utf-8")
    block = source.split("class FailureCategory(StrEnum):", 1)[1].split("\nclass ", 1)[0]
    core_values = set(re.findall(r'^\s+[A-Z_]+ = "([a-z_]+)"', block, re.M))
    assert core_values == FAILURE_CATEGORIES


# --------------------------------------------------------------------------- handlers


def test_handler_registry_is_closed_and_rejects_duplicates() -> None:
    registry = TaskHandlerRegistry()
    registry.register(StubHandler())
    with pytest.raises(DuplicateHandlerError):
        registry.register(StubHandler())
    with pytest.raises(UnsupportedTaskTypeError):
        registry.get("shell_command")
    assert registry.task_types() == ["discover_assets"]

    class Nameless:
        task_type = ""

    with pytest.raises(ValueError, match="task_type"):
        registry.register(Nameless())  # type: ignore[arg-type]


def test_runtime_has_no_dynamic_execution_or_backend_imports() -> None:
    forbidden = re.compile(
        r"(?<![.\w])(eval|exec|compile|__import__)\(|\b(importlib|subprocess|os\.system|"
        r"pickle|shell=True)\b|^\s*(from|import)\s+(backend|celery|redis)\b",
        re.M,
    )
    for path in (REPO / "agent" / "runtime").glob("*.py"):
        assert not forbidden.search(path.read_text(encoding="utf-8")), path.name


# --------------------------------------------------------------------------- config


def config(**overrides: Any) -> dict[str, str]:
    env = {
        "DPDPA_AGENT_CORE_URL": "https://core.example.test",
        "DPDPA_AGENT_CLIENT_CERT": "cert.pem",
        "DPDPA_AGENT_CLIENT_KEY": "key.pem",
        "DPDPA_AGENT_CA_BUNDLE": "ca.pem",
    }
    env.update(overrides)
    return env


def test_config_defaults() -> None:
    cfg = AgentRuntimeConfig.from_env(config())
    assert (cfg.lease_seconds, cfg.poll_seconds, cfg.max_assets) == (300, 10.0, 10_000)
    assert cfg.sources_file is None


@pytest.mark.parametrize(
    "overrides",
    [{"DPDPA_AGENT_CORE_URL": "http://core.example.test"},
     {"DPDPA_AGENT_CORE_URL": "https://user:pw@core.example.test"},
     {"DPDPA_AGENT_CORE_URL": "https://core.example.test/?token=x"},
     {"DPDPA_AGENT_CORE_URL": "https://"},
     {"DPDPA_AGENT_CLIENT_KEY": ""},
     {"DPDPA_AGENT_LEASE_SECONDS": "59"}, {"DPDPA_AGENT_LEASE_SECONDS": "lots"},
     {"DPDPA_AGENT_MAX_ASSETS": "0"}, {"DPDPA_AGENT_POLL_SECONDS": "0.5"}],
)  # fmt: skip
def test_unsafe_config_is_refused(overrides: dict[str, str]) -> None:
    with pytest.raises(RuntimeConfigurationError) as info:
        AgentRuntimeConfig.from_env(config(**overrides))
    assert "pw@" not in str(info.value) and "token=x" not in str(info.value)


def test_missing_files_fail_closed(tmp_path: Path) -> None:
    cfg = AgentRuntimeConfig.from_env(config(DPDPA_AGENT_CLIENT_CERT=str(tmp_path / "none")))
    with pytest.raises(RuntimeConfigurationError, match="CLIENT_CERT"):
        cfg.check_files()


# --------------------------------------------------------------------------- credentials

SOURCE = uuid.UUID("1f4b2c6d-8e9a-4b3c-9d7e-5a6b7c8d9e0f")
BUCKET_SOURCE = uuid.UUID("7a1c3e5f-0b2d-4c6e-8f1a-3b5d7f9a1c3e")


def sources_file(tmp_path: Path, **override: Any) -> Path:
    pg = {
        "type": "postgresql", "host": "db.internal", "port": 5432, "database": "crm",
        "username": "dpdpa_reader", "password_env": "DPDPA_SRC_CRM_PASSWORD",
        "schemas": ["public"], "sslmode": "require",
    }  # fmt: skip
    pg.update(override)
    data = {"sources": {str(SOURCE): pg, str(BUCKET_SOURCE): {"type": "s3", "bucket": BUCKET}}}
    path = tmp_path / "sources.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_local_provider_resolves_with_runtime_only_secret(tmp_path: Path) -> None:
    provider = LocalSourceMaterialProvider(
        sources_file(tmp_path), env={"DPDPA_SRC_CRM_PASSWORD": SECRET}
    )
    material = provider.resolve(SOURCE, "postgresql")
    assert isinstance(material, DatabaseMaterial) and material.password == SECRET
    assert SECRET not in repr(material) and SECRET not in repr(provider)
    assert SECRET not in str(material.url()) and SECRET not in repr(material.url())
    assert material.url().drivername == "postgresql+psycopg"
    s3 = provider.resolve(BUCKET_SOURCE, "s3")
    assert isinstance(s3, S3Material) and s3.bucket == BUCKET


@pytest.mark.parametrize(
    ("source_id", "source_type", "env", "reason"),
    [(SOURCE, "postgresql", {}, "secret_missing"),
     (SOURCE, "mysql", {"DPDPA_SRC_CRM_PASSWORD": SECRET}, "type_mismatch"),
     (uuid.uuid4(), "postgresql", {"DPDPA_SRC_CRM_PASSWORD": SECRET}, "unknown_source")],
)  # fmt: skip
def test_local_provider_fails_closed(
    tmp_path: Path, source_id: uuid.UUID, source_type: str, env: dict[str, str], reason: str
) -> None:
    provider = LocalSourceMaterialProvider(sources_file(tmp_path), env=env)
    with pytest.raises(CredentialUnavailableError) as info:
        provider.resolve(source_id, source_type)
    assert info.value.reason == reason and SECRET not in str(info.value)


@pytest.mark.parametrize(
    "override",
    [{"password": SECRET}, {"url": f"postgresql://u:{SECRET}@h/db"},
     {"password_env": "AWS_SECRET_ACCESS_KEY"}, {"password_env": "PATH"},
     {"port": "5432"}, {"host": "db.internal; rm -rf /"}, {"schemas": ["public; drop"]},
     {"sslmode": "allow-anything"}, {"extra": 1}, {"type": "oracle"}],
)  # fmt: skip
def test_unsafe_source_definitions_are_refused(tmp_path: Path, override: dict[str, Any]) -> None:
    with pytest.raises(CredentialUnavailableError) as info:
        LocalSourceMaterialProvider(sources_file(tmp_path, **override), env={})
    assert info.value.reason == "invalid_definition" and SECRET not in str(info.value)


def test_unreadable_sources_file_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(CredentialUnavailableError, match="not_configured"):
        LocalSourceMaterialProvider(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(CredentialUnavailableError, match="invalid_definition"):
        LocalSourceMaterialProvider(bad)


def test_unconfigured_provider_fails_closed() -> None:
    with pytest.raises(CredentialUnavailableError, match="not_configured"):
        UnconfiguredSourceMaterialProvider().resolve(SOURCE, "postgresql")


# --------------------------------------------------------------------------- discovery


def context(source_type: str = "s3", source_id: uuid.UUID = BUCKET_SOURCE) -> TaskContext:
    from agent.runtime.core_client import parse_task

    task = parse_task(task_json(uuid.uuid4(), source_type=source_type, source_id=source_id))
    return TaskContext(task, CancelToken())


class S3Fixture:
    def __init__(self) -> None:
        self.client = raw_client()
        self.stubber = Stubber(self.client)

    def factory(self, _config: Any) -> Any:
        return self.client


def s3_handler(tmp_path: Path, fixture: S3Fixture, **kwargs: Any) -> DiscoverAssetsHandler:
    provider = LocalSourceMaterialProvider(sources_file(tmp_path), env={})
    return DiscoverAssetsHandler(provider, s3_client_factory=fixture.factory, **kwargs)


def test_s3_discovery_returns_safe_metadata_only(tmp_path: Path) -> None:
    fixture = S3Fixture()
    key = f"customers/{SENTINEL}/export.csv"
    fixture.stubber.add_response(
        "list_objects_v2",
        {"IsTruncated": False, "Contents": [obj(key, size=99), obj("b.json")]},
        {"Bucket": BUCKET, "MaxKeys": 1000},
    )
    with fixture.stubber:
        outcome = s3_handler(tmp_path, fixture).run(context(), {})
    result = outcome.result
    assert isinstance(result, DiscoveryResult)
    assert outcome.summary == {"assets": 2, "truncated": 0}
    assert {a.kind for a in result.assets} == {"object"}
    assert all(a.asset_id.startswith("obj:") for a in result.assets)
    assert SENTINEL not in repr(result) and SENTINEL not in json.dumps(
        [a.asset_id for a in result.assets]
    )


def test_s3_discovery_is_bounded(tmp_path: Path) -> None:
    fixture = S3Fixture()
    fixture.stubber.add_response(
        "list_objects_v2",
        {"IsTruncated": False, "Contents": [obj(f"f{i}.csv") for i in range(5)]},
        {"Bucket": BUCKET, "MaxKeys": 1000},
    )
    with fixture.stubber:
        outcome = s3_handler(tmp_path, fixture, max_assets=3).run(context(), {})
    assert outcome.summary == {"assets": 3, "truncated": 1}


def test_s3_incremental_discovery_counts_without_saving(tmp_path: Path) -> None:
    fixture = S3Fixture()
    state = tmp_path / "state"
    fixture.stubber.add_response(
        "list_objects_v2",
        {"IsTruncated": False, "Contents": [obj("a.csv"), obj("b.csv")]},
        {"Bucket": BUCKET, "MaxKeys": 1000},
    )
    with fixture.stubber:
        outcome = s3_handler(tmp_path, fixture, state_dir=state).run(
            context(), {"incremental": True}
        )
    assert outcome.summary["incremental_new"] == 2
    assert not any(state.glob("*.json"))  # discovery never writes the snapshot


def test_s3_access_denied_maps_to_a_category(tmp_path: Path) -> None:
    fixture = S3Fixture()
    fixture.stubber.add_client_error("list_objects_v2", "AccessDenied", f"denied for {SECRET}", 403)
    with fixture.stubber, pytest.raises(TaskFailure) as info:
        s3_handler(tmp_path, fixture).run(context(), {})
    assert info.value.category in ("authorization", "asset_discovery")
    assert SECRET not in str(info.value) and SECRET not in info.value.code


@pytest.mark.parametrize(
    "parameters",
    [{"schemas": "public"}, {"schemas": []}, {"schemas": ["a b"]}, {"schemas": ["x", "x"]},
     {"incremental": "yes"}, {"asset_refs": ["public.t"]}, {"command": "rm -rf /"}],
)  # fmt: skip
def test_discovery_parameters_are_validated(parameters: dict[str, Any]) -> None:
    handler = DiscoverAssetsHandler(UnconfiguredSourceMaterialProvider())
    with pytest.raises(TaskFailure) as info:
        handler.validate(parameters)
    assert (info.value.category, info.value.code) == ("configuration", "invalid_parameters")


@pytest.mark.parametrize(
    ("source_type", "provider_env", "code"),
    [("oracle", {}, "unsupported_source_type"),
     ("postgresql", {}, "credentials_secret_missing")],
)  # fmt: skip
def test_discovery_fails_closed(
    tmp_path: Path, source_type: str, provider_env: dict[str, str], code: str
) -> None:
    provider = LocalSourceMaterialProvider(sources_file(tmp_path), env=provider_env)
    handler = DiscoverAssetsHandler(provider)
    with pytest.raises(TaskFailure) as info:
        handler.run(context(source_type, SOURCE), {})
    assert info.value.code == code


def test_unconfigured_credentials_fail_the_task() -> None:
    handler = DiscoverAssetsHandler(UnconfiguredSourceMaterialProvider())
    with pytest.raises(TaskFailure) as info:
        handler.run(context("postgresql", SOURCE), {})
    assert (info.value.category, info.value.code) == (
        "configuration", "credentials_not_configured",
    )  # fmt: skip


def test_schema_outside_the_local_allow_list_is_refused(tmp_path: Path) -> None:
    provider = LocalSourceMaterialProvider(
        sources_file(tmp_path), env={"DPDPA_SRC_CRM_PASSWORD": SECRET}
    )
    calls: list[Any] = []

    def no_engine(material: DatabaseMaterial) -> Any:
        calls.append(material)
        raise AssertionError("no connection may be opened")

    handler = DiscoverAssetsHandler(provider, engine_factory=no_engine)
    with pytest.raises(TaskFailure) as info:
        handler.run(context("postgresql", SOURCE), {"schemas": ["payroll"]})
    assert (info.value.category, info.value.code) == ("authorization", "schema_not_allowed")
    assert calls == []


def test_task_failure_rejects_unknown_categories_and_unsafe_codes() -> None:
    assert TaskFailure("made_up", "x").category == "internal"
    assert TaskFailure("timeout", "has spaces and secrets").code == "unspecified"
