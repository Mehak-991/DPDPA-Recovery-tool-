"""Scan-task unit tests: state machine, parameter allow-list, validation, boundaries."""

import re
from pathlib import Path
from typing import Any

import pytest

from backend.orchestrator.errors import InvalidTaskConfigurationError, InvalidTaskTransitionError
from backend.orchestrator.task_parameters import ALLOWED_KEYS, validate_parameters
from backend.orchestrator.task_service import _require_agent_id
from backend.orchestrator.task_state_machine import (
    CLOSED_TASK_STATES,
    FINAL_TASK_STATES,
    TASK_TRANSITIONS,
    TaskEvent,
    plan_task_transition,
)
from backend.store.models import ScanTask
from backend.store.models.enums import TaskStatus, TaskType

T, E = TaskStatus, TaskEvent
REPO_ROOT = Path(__file__).resolve().parents[2]

# --------------------------------------------------------------------------- state machine

VALID = [
    (T.PENDING, E.CLAIM, T.CLAIMED),
    (T.CLAIMED, E.START, T.RUNNING),
    (T.CLAIMED, E.RELEASE, T.PENDING),
    (T.RUNNING, E.COMPLETE, T.COMPLETED),
    (T.RUNNING, E.FAIL, T.FAILED),
    (T.RUNNING, E.CANCEL, T.CANCELLED),
    (T.FAILED, E.RETRY, T.PENDING),
    (T.PENDING, E.CANCEL, T.CANCELLED),  # documented addition
    (T.CLAIMED, E.CANCEL, T.CANCELLED),  # documented addition
]


@pytest.mark.parametrize(("current", "event", "target"), VALID)
def test_valid_transitions(current: TaskStatus, event: TaskEvent, target: TaskStatus) -> None:
    t = plan_task_transition(current, event)
    assert (t.target, t.changed) == (target, True)
    assert target in TASK_TRANSITIONS[current]


def _all_pairs() -> list[tuple[TaskStatus, TaskEvent]]:
    valid = {(c, e) for c, e, _ in VALID}
    idempotent = {(T.COMPLETED, E.COMPLETE), (T.FAILED, E.FAIL), (T.CANCELLED, E.CANCEL)}
    return [(c, e) for c in T for e in E if (c, e) not in valid | idempotent]


@pytest.mark.parametrize(("current", "event"), _all_pairs())
def test_every_other_transition_is_rejected(current: TaskStatus, event: TaskEvent) -> None:
    with pytest.raises(InvalidTaskTransitionError) as exc_info:
        plan_task_transition(current, event)
    assert exc_info.value.current == current.value


@pytest.mark.parametrize(
    ("current", "event"),
    [(T.COMPLETED, E.COMPLETE), (T.FAILED, E.FAIL), (T.CANCELLED, E.CANCEL)],
)
def test_duplicate_terminal_operations_are_idempotent(
    current: TaskStatus, event: TaskEvent
) -> None:
    t = plan_task_transition(current, event)
    assert t.changed is False and t.target is current


def test_terminal_states_cannot_restart() -> None:
    assert {T.COMPLETED, T.CANCELLED} == FINAL_TASK_STATES
    assert {T.COMPLETED, T.FAILED, T.CANCELLED} == CLOSED_TASK_STATES
    for state in FINAL_TASK_STATES:
        assert TASK_TRANSITIONS[state] == frozenset()
        for event in (E.CLAIM, E.START, E.RETRY, E.RELEASE):
            with pytest.raises(InvalidTaskTransitionError):
                plan_task_transition(state, event)
    # A failed task restarts only through an explicit retry.
    assert TASK_TRANSITIONS[T.FAILED] == {T.PENDING}
    with pytest.raises(InvalidTaskTransitionError):
        plan_task_transition(T.FAILED, E.START)
    with pytest.raises(InvalidTaskTransitionError):
        plan_task_transition(T.FAILED, E.CLAIM)


# --------------------------------------------------------------------------- parameters


@pytest.mark.parametrize(
    ("task_type", "params"),
    [
        (TaskType.DISCOVER_ASSETS, {"schemas": ["public", "crm_2"], "incremental": True}),
        (TaskType.EXTRACT_METADATA, {"asset_refs": ["public.customers", "orders"]}),
        (TaskType.SAMPLE_DATA, {"asset_refs": ["obj:3f2a9c1b04d5.csv"], "max_rows": 500}),
        (TaskType.SAMPLE_DATA, {"max_object_bytes": 5 * 1024 * 1024}),
        (
            TaskType.CLASSIFY_DATA,
            {"asset_refs": ["obj:3f2a9c1b04d5"], "detector_version": "regex-1+luhn-1"},
        ),
        (TaskType.STORE_FINDINGS, {}),
    ],
)
def test_valid_parameters(task_type: TaskType, params: dict[str, Any]) -> None:
    assert validate_parameters(task_type, params) == params
    assert validate_parameters(task_type, None) == {}


SENTINEL = "9876543210"


@pytest.mark.parametrize(
    ("task_type", "params", "message"),
    [
        (TaskType.SAMPLE_DATA, {"query": "SELECT * FROM t"}, "unknown key"),
        (TaskType.SAMPLE_DATA, {"password": "hunter2"}, "unknown key"),
        (TaskType.SAMPLE_DATA, {"connection_string": "postgresql://u:p@h/db"}, "unknown key"),
        (
            TaskType.SAMPLE_DATA,
            {"asset_refs": [f"customers/{SENTINEL}/kyc.csv"]},
            "invalid reference",
        ),
        (TaskType.SAMPLE_DATA, {"asset_refs": ["public.t; DROP TABLE x"]}, "invalid reference"),
        (TaskType.SAMPLE_DATA, {"asset_refs": [f"note: {SENTINEL}"]}, "invalid reference"),
        (TaskType.SAMPLE_DATA, {"asset_refs": []}, "1-1000"),
        (TaskType.SAMPLE_DATA, {"asset_refs": ["a", "a"]}, "duplicates"),
        (TaskType.SAMPLE_DATA, {"asset_refs": "public.t"}, "list"),
        (TaskType.SAMPLE_DATA, {"max_rows": 5000}, "between 1 and 1000"),
        (TaskType.SAMPLE_DATA, {"max_rows": True}, "between 1 and 1000"),
        (TaskType.SAMPLE_DATA, {"schemas": ["public"]}, "not allowed for task type"),
        (TaskType.DISCOVER_ASSETS, {"incremental": "yes"}, "boolean"),
        (TaskType.CLASSIFY_DATA, {"detector_version": "v1 with spaces"}, "invalid format"),
        (TaskType.STORE_FINDINGS, {"asset_refs": [{"nested": "obj"}]}, "invalid reference"),
        (TaskType.STORE_FINDINGS, ["not", "a", "mapping"], "mapping"),
    ],
)
def test_invalid_parameters_rejected_without_echoing_values(
    task_type: TaskType, params: Any, message: str
) -> None:
    with pytest.raises(InvalidTaskConfigurationError, match=message) as exc_info:
        validate_parameters(task_type, params)
    text = str(exc_info.value)
    for secret in (SENTINEL, "hunter2", "postgresql://", "DROP TABLE", "SELECT"):
        assert secret not in text


def test_every_task_type_has_an_allow_list() -> None:
    assert set(ALLOWED_KEYS) == set(TaskType)


# --------------------------------------------------------------------------- validation


@pytest.mark.parametrize("agent_id", ["agent-01", "scanner.eu-1:pod7", "A", "a" * 128])
def test_valid_agent_ids(agent_id: str) -> None:
    assert _require_agent_id(agent_id) == agent_id


@pytest.mark.parametrize(
    "agent_id", ["", " ", "-leading", "a" * 129, "agent 1", "agent/1", None, 7]
)
def test_invalid_agent_ids(agent_id: Any) -> None:
    with pytest.raises(InvalidTaskConfigurationError, match="agent_id"):
        _require_agent_id(agent_id)


def test_model_has_no_sensitive_or_free_text_columns() -> None:
    columns = set(ScanTask.__table__.columns.keys())
    assert columns == {
        "id", "tenant_id", "scan_id", "task_type", "status", "priority", "assigned_agent_id",
        "attempt_count", "max_attempts", "created_at", "updated_at", "claimed_at",
        "started_at", "completed_at", "next_retry_at", "failure_category", "failure_code",
        "parameters", "lease_expires_at", "result_asset_count", "result_truncated",
    }  # fmt: skip
    for forbidden in ("message", "error", "password", "secret", "token", "payload", "url", "dsn"):
        assert not any(forbidden in c for c in columns)


def test_task_modules_do_not_reach_into_client_sources() -> None:
    forbidden = re.compile(
        r"^\s*(from|import)\s+(agent|boto3|botocore|psycopg|pymysql|celery|redis)\b|create_engine\(",
        re.MULTILINE,
    )
    for name in (
        "task_service.py",
        "task_repository.py",
        "task_state_machine.py",
        "task_parameters.py",
    ):
        source = (REPO_ROOT / "backend" / "orchestrator" / name).read_text(encoding="utf-8")
        assert not forbidden.search(source), name
