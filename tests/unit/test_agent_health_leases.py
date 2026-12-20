"""Day 14 unit tests: health evaluation rules, lease bounds, settings and schemas.

No database. Time is passed explicitly; nothing here reads the wall clock for
decisions.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from backend.agent_gateway import HealthThresholds, evaluate_health
from backend.agent_gateway.recovery import RecoveryReason, _reason
from backend.api.v1.agent_channel import AgentTaskResponse, ExtendLeaseRequest
from backend.api.v1.agents import AgentResponse
from backend.api.v1.schemas import TaskResponse
from backend.common.config import Settings
from backend.orchestrator.errors import (
    InvalidTaskConfigurationError,
    InvalidTaskTransitionError,
    TaskLeaseExpiredError,
)
from backend.orchestrator.task_service import (
    DEFAULT_LEASE,
    MAX_LEASE,
    MIN_LEASE,
    ScanTaskService,
    check_lease_duration,
)
from backend.store.models import (
    Agent,
    AgentHealth,
    AgentHealthReason,
    AgentOperationalStatus,
    AgentRegistrationStatus,
    ScanTask,
    TaskStatus,
)

NOW = datetime(2026, 12, 20, 9, 30, tzinfo=UTC)
T = HealthThresholds()
APPROVED = AgentRegistrationStatus.APPROVED
ACTIVE = AgentOperationalStatus.ACTIVE


def health(seconds_ago: float | None, **kwargs: Any) -> tuple[AgentHealth, AgentHealthReason]:
    seen = None if seconds_ago is None else NOW - timedelta(seconds=seconds_ago)
    result = evaluate_health(
        kwargs.get("registration", APPROVED), kwargs.get("operational", ACTIVE), seen, NOW, T
    )
    return result.health, result.reason


# --------------------------------------------------------------------------- health


@pytest.mark.parametrize(
    ("seconds_ago", "expected"),
    [
        (0, (AgentHealth.ACTIVE, AgentHealthReason.HEARTBEAT_OK)),
        (30, (AgentHealth.ACTIVE, AgentHealthReason.HEARTBEAT_OK)),
        (90, (AgentHealth.ACTIVE, AgentHealthReason.HEARTBEAT_OK)),  # boundary: inclusive
        (90.001, (AgentHealth.INACTIVE, AgentHealthReason.HEARTBEAT_LATE)),
        (600, (AgentHealth.INACTIVE, AgentHealthReason.HEARTBEAT_LATE)),  # boundary
        (600.001, (AgentHealth.UNREACHABLE, AgentHealthReason.HEARTBEAT_MISSING)),
        (86400 * 30, (AgentHealth.UNREACHABLE, AgentHealthReason.HEARTBEAT_MISSING)),
        (-120, (AgentHealth.ACTIVE, AgentHealthReason.HEARTBEAT_OK)),  # node clock skew
        (None, (AgentHealth.UNREACHABLE, AgentHealthReason.NEVER_SEEN)),
    ],
)
def test_health_thresholds(seconds_ago: float | None, expected: tuple[Any, Any]) -> None:
    assert health(seconds_ago) == expected


@pytest.mark.parametrize(
    ("registration", "operational", "reason"),
    [
        (AgentRegistrationStatus.REVOKED, AgentOperationalStatus.INACTIVE, "revoked"),
        (AgentRegistrationStatus.REVOKED, AgentOperationalStatus.ACTIVE, "revoked"),
        (AgentRegistrationStatus.PENDING, AgentOperationalStatus.INACTIVE, "not_approved"),
        (APPROVED, AgentOperationalStatus.INACTIVE, "deactivated"),
    ],
)
def test_agents_that_may_not_work_are_never_healthy(
    registration: AgentRegistrationStatus, operational: AgentOperationalStatus, reason: str
) -> None:
    for seconds_ago in (0, None, 10_000):
        assert health(seconds_ago, registration=registration, operational=operational) == (
            AgentHealth.INACTIVE,
            AgentHealthReason(reason),
        )


def test_custom_thresholds() -> None:
    tight = HealthThresholds.from_seconds(5, 10, 60)
    seen = NOW - timedelta(seconds=11)
    assert evaluate_health(APPROVED, ACTIVE, seen, NOW, tight).health is AgentHealth.INACTIVE


@pytest.mark.parametrize(("interval", "inactive", "unreachable"), [
    (0, 90, 600), (90, 90, 600), (30, 600, 600), (30, 700, 600), (-1, 5, 10),
])  # fmt: skip
def test_thresholds_must_be_ordered(interval: int, inactive: int, unreachable: int) -> None:
    with pytest.raises(ValueError, match="thresholds"):
        HealthThresholds.from_seconds(interval, inactive, unreachable)


# --------------------------------------------------------------------------- settings


def test_settings_defaults() -> None:
    s = Settings(_env_file=None)
    assert (s.agent_heartbeat_interval_seconds, s.agent_inactive_after_seconds) == (30, 90)
    assert (s.agent_unreachable_after_seconds, s.task_lease_seconds) == (600, 300)


@pytest.mark.parametrize("overrides", [
    {"task_lease_seconds": 59}, {"task_lease_seconds": 3601}, {"task_lease_seconds": 0},
    {"agent_heartbeat_interval_seconds": 4}, {"agent_unreachable_after_seconds": 86401},
    {"agent_heartbeat_interval_seconds": 120, "agent_inactive_after_seconds": 90},
    {"agent_inactive_after_seconds": 600, "agent_unreachable_after_seconds": 600},
])  # fmt: skip
def test_unsafe_settings_are_refused(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **overrides)


# --------------------------------------------------------------------------- leases


@pytest.mark.parametrize("value", [60, 300, 3600, timedelta(minutes=5)])
def test_lease_duration_bounds_accept(value: Any) -> None:
    assert MIN_LEASE <= check_lease_duration(value) <= MAX_LEASE


@pytest.mark.parametrize("value", [59, 3601, 0, -60, True, 300.0, "300", None,
                                   timedelta(seconds=59), timedelta(hours=2)])  # fmt: skip
def test_lease_duration_bounds_reject(value: Any) -> None:
    with pytest.raises(InvalidTaskConfigurationError, match="lease duration"):
        check_lease_duration(value)


def test_service_lease_is_validated() -> None:
    assert ScanTaskService(lambda: None).lease_duration == DEFAULT_LEASE  # type: ignore[arg-type,return-value]
    with pytest.raises(InvalidTaskConfigurationError):
        ScanTaskService(lambda: None, lease_duration=timedelta(hours=5))  # type: ignore[arg-type,return-value]


def test_lease_expired_is_a_conflict_with_its_own_code() -> None:
    err = TaskLeaseExpiredError("running", "completed")
    assert isinstance(err, InvalidTaskTransitionError) and err.code == "task_lease_expired"


def test_extend_request_is_strict() -> None:
    assert ExtendLeaseRequest().duration_seconds is None
    assert ExtendLeaseRequest(duration_seconds=600).duration_seconds == 600
    for bad in ({"duration_seconds": 59}, {"duration_seconds": 3601},
                {"duration_seconds": 600, "agent_id": str(uuid.uuid4())},
                {"lease_expires_at": "2099-01-01T00:00:00Z"}):  # fmt: skip
        with pytest.raises(ValidationError):
            ExtendLeaseRequest.model_validate(bad)


def test_responses_expose_the_lease() -> None:
    assert "lease_expires_at" in AgentTaskResponse.model_fields
    assert "lease_expires_at" in TaskResponse.model_fields
    assert {"health", "health_reason"} <= set(AgentResponse.model_fields)


# --------------------------------------------------------------------------- recovery rule


def _agent(registration: AgentRegistrationStatus, operational: AgentOperationalStatus) -> Agent:
    return Agent(registration_status=registration, operational_status=operational)


def _task(lease: datetime | None) -> ScanTask:
    return ScanTask(status=TaskStatus.RUNNING, lease_expires_at=lease)


@pytest.mark.parametrize(
    ("agent", "lease", "expected"),
    [
        (None, NOW + timedelta(hours=1), RecoveryReason.AGENT_MISSING),
        (_agent(AgentRegistrationStatus.REVOKED, AgentOperationalStatus.INACTIVE),
         NOW + timedelta(hours=1), RecoveryReason.AGENT_REVOKED),
        (_agent(AgentRegistrationStatus.PENDING, AgentOperationalStatus.INACTIVE),
         NOW + timedelta(hours=1), RecoveryReason.AGENT_NOT_APPROVED),
        (_agent(APPROVED, AgentOperationalStatus.INACTIVE), NOW + timedelta(hours=1),
         RecoveryReason.AGENT_DEACTIVATED),
        (_agent(APPROVED, ACTIVE), NOW, RecoveryReason.LEASE_EXPIRED),  # boundary
        (_agent(APPROVED, ACTIVE), NOW - timedelta(seconds=1), RecoveryReason.LEASE_EXPIRED),
        (_agent(APPROVED, ACTIVE), NOW + timedelta(microseconds=1), None),
    ],
)  # fmt: skip
def test_recovery_reason(agent: Agent | None, lease: datetime, expected: Any) -> None:
    assert _reason(agent, _task(lease), NOW) == expected


def test_agent_problems_take_precedence_over_expiry() -> None:
    revoked = _agent(AgentRegistrationStatus.REVOKED, AgentOperationalStatus.INACTIVE)
    assert _reason(revoked, _task(NOW - timedelta(hours=1)), NOW) is RecoveryReason.AGENT_REVOKED


def test_maintenance_modules_start_no_workers_or_queues() -> None:
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[2] / "backend" / "agent_gateway"
    forbidden = re.compile(r"^\s*(from|import)\s+(celery|redis|threading|asyncio|sched)\b", re.M)
    for name in ("health.py", "recovery.py", "maintenance.py"):
        assert not forbidden.search((root / name).read_text(encoding="utf-8")), name
