"""Scan Orchestrator unit tests: state machine, progress, boundaries (no database)."""

import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from backend.orchestrator import (
    SUPPORTED_SOURCE_TYPES,
    TERMINAL_STATES,
    CancellationNotPermittedError,
    FailureCategory,
    InMemoryProgressStore,
    InvalidProgressUpdateError,
    InvalidStateTransitionError,
    ProgressTracker,
    ScanAlreadyCompletedError,
    ScanAlreadyRunningError,
    ScanEvent,
    ScanStage,
    plan_transition,
)
from backend.orchestrator.state_machine import TRANSITIONS, can_transition, is_terminal
from backend.store.models.enums import ScanStatus

S = ScanStatus
E = ScanEvent
REPO_ROOT = Path(__file__).resolve().parents[2]

# --------------------------------------------------------------------------- state machine


def test_uses_existing_statuses_only() -> None:
    assert set(TRANSITIONS) == set(ScanStatus)
    assert {S.COMPLETED, S.FAILED, S.CANCELLED} == TERMINAL_STATES


@pytest.mark.parametrize(
    ("current", "event", "target"),
    [
        (S.PENDING, E.START, S.RUNNING),  # 1
        (S.RUNNING, E.COMPLETE, S.COMPLETED),  # 2
        (S.RUNNING, E.FAIL, S.FAILED),  # 3
        (S.RUNNING, E.CANCEL, S.CANCELLED),  # 4
        (S.PENDING, E.CANCEL, S.CANCELLED),
    ],
)
def test_valid_transitions(current: ScanStatus, event: ScanEvent, target: ScanStatus) -> None:
    t = plan_transition(current, event)
    assert (t.current, t.target, t.changed) == (current, target, True)


@pytest.mark.parametrize(
    ("current", "event", "error"),
    [
        (S.PENDING, E.COMPLETE, InvalidStateTransitionError),
        (S.PENDING, E.FAIL, InvalidStateTransitionError),
        (S.RUNNING, E.START, ScanAlreadyRunningError),
        (S.COMPLETED, E.START, ScanAlreadyCompletedError),
        (S.COMPLETED, E.FAIL, ScanAlreadyCompletedError),
        (S.COMPLETED, E.CANCEL, ScanAlreadyCompletedError),
        (S.FAILED, E.START, InvalidStateTransitionError),
        (S.FAILED, E.COMPLETE, InvalidStateTransitionError),
        (S.FAILED, E.CANCEL, CancellationNotPermittedError),
        (S.CANCELLED, E.START, InvalidStateTransitionError),
        (S.CANCELLED, E.COMPLETE, InvalidStateTransitionError),
        (S.CANCELLED, E.FAIL, InvalidStateTransitionError),
    ],
)
def test_invalid_transitions_rejected(
    current: ScanStatus, event: ScanEvent, error: type[Exception]
) -> None:
    with pytest.raises(error) as exc_info:
        plan_transition(current, event)
    err = exc_info.value
    assert isinstance(err, InvalidStateTransitionError)
    assert err.current is current


@pytest.mark.parametrize("terminal", sorted(TERMINAL_STATES))
def test_terminal_states_are_immutable(terminal: ScanStatus) -> None:
    assert is_terminal(terminal) and TRANSITIONS[terminal] == frozenset()
    for target in ScanStatus:
        assert not can_transition(terminal, target)
    # Never restarted implicitly:
    with pytest.raises(InvalidStateTransitionError):
        plan_transition(terminal, E.START)


@pytest.mark.parametrize(
    ("terminal", "event"),
    [(S.COMPLETED, E.COMPLETE), (S.FAILED, E.FAIL), (S.CANCELLED, E.CANCEL)],
)
def test_repeated_terminal_operation_is_idempotent(terminal: ScanStatus, event: ScanEvent) -> None:
    t = plan_transition(terminal, event)
    assert t.changed is False and t.target is terminal


# --------------------------------------------------------------------------- compatibility


def test_failure_categories_cover_agent_connector_errors() -> None:
    from agent.connectors.errors import ErrorCategory

    assert {c.value for c in ErrorCategory} <= {c.value for c in FailureCategory}


def test_supported_source_types_match_connector_registry() -> None:
    from agent.connectors.registry import build_default_registry

    assert set(build_default_registry().list_types()) == SUPPORTED_SOURCE_TYPES


def test_core_orchestrator_does_not_reach_into_client_sources() -> None:
    forbidden = re.compile(
        r"^\s*(from|import)\s+(agent|boto3|botocore|psycopg|pymysql)\b|create_engine\(",
        re.MULTILINE,
    )
    for path in (REPO_ROOT / "backend" / "orchestrator").glob("*.py"):
        assert not forbidden.search(path.read_text(encoding="utf-8")), path.name


# --------------------------------------------------------------------------- progress

SCAN = uuid.UUID("00000000-0000-4000-8000-000000000001")


def tracker(sink: InMemoryProgressStore | None = None) -> ProgressTracker:
    return ProgressTracker(SCAN, sink)


def test_valid_progress_updates_and_percentage() -> None:
    store = InMemoryProgressStore()
    t = tracker(store)
    assert store.get(SCAN) == t.current and t.current.stage is ScanStage.INITIALIZING
    t.update(stage=ScanStage.DISCOVERING_ASSETS, total_assets=8)
    p = t.update(stage=ScanStage.PROCESSING_ASSETS, assets_processed=5, assets_skipped=1)
    assert p.percentage == 75.0
    p = t.update(assets_processed=7, findings_count=12)
    assert (p.percentage, p.findings_count) == (100.0, 12)
    assert store.get(SCAN) == p
    assert p.last_updated.tzinfo is not None


def test_percentage_rounding_and_empty_total() -> None:
    t = tracker()
    t.update(total_assets=3)
    assert t.update(assets_processed=1).percentage == 33.33
    assert tracker().update(total_assets=0).percentage == 100.0


def test_unknown_total_gives_unknown_percentage() -> None:
    t = tracker()
    p = t.update(stage=ScanStage.PROCESSING_ASSETS, assets_processed=40)
    assert p.total_assets is None and p.percentage is None
    assert t.update(total_assets=50).percentage == 80.0  # known later


@pytest.mark.parametrize(
    "kwargs",
    [
        {"assets_processed": -1},
        {"assets_skipped": -3},
        {"findings_count": -1},
        {"total_assets": -5},
        {"assets_processed": 1.5},
        {"assets_processed": True},
    ],
)
def test_negative_or_non_integer_counters_rejected(kwargs: dict[str, object]) -> None:
    with pytest.raises(InvalidProgressUpdateError):
        tracker().update(**kwargs)  # type: ignore[arg-type]


def test_processed_exceeding_total_rejected() -> None:
    t = tracker()
    t.update(total_assets=5)
    with pytest.raises(InvalidProgressUpdateError, match="exceed"):
        t.update(assets_processed=4, assets_skipped=2)
    with pytest.raises(InvalidProgressUpdateError, match="exceed"):
        tracker().update(assets_processed=6, total_assets=5)
    assert t.current.assets_processed == 0  # rejected update left no trace


@pytest.mark.parametrize(
    ("first", "second", "message"),
    [
        ({"assets_processed": 5}, {"assets_processed": 4}, "must not decrease"),
        ({"findings_count": 9}, {"findings_count": 1}, "must not decrease"),
        ({"total_assets": 10}, {"total_assets": 9}, "total_assets must not decrease"),
        ({"stage": ScanStage.FINALIZING}, {"stage": ScanStage.PROCESSING_ASSETS}, "backwards"),
    ],
)
def test_progress_regression_rejected(
    first: dict[str, object], second: dict[str, object], message: str
) -> None:
    t = tracker()
    t.update(**first)  # type: ignore[arg-type]
    with pytest.raises(InvalidProgressUpdateError, match=message):
        t.update(**second)  # type: ignore[arg-type]


def test_status_follows_state_machine_and_terminal_freezes() -> None:
    t = tracker()
    with pytest.raises(InvalidProgressUpdateError, match="cannot move"):
        t.update(status=S.PENDING)
    t.update(stage=ScanStage.FINALIZING, status=S.COMPLETED)
    with pytest.raises(InvalidProgressUpdateError, match="finished"):
        t.update(findings_count=1)


def test_progress_events_contain_no_sensitive_values() -> None:
    events: list[dict[str, object]] = []
    t = ProgressTracker(SCAN, lambda p: events.append(p.to_dict()))
    t.update(stage=ScanStage.PROCESSING_ASSETS, total_assets=2, assets_processed=1)
    allowed = {
        "scan_id",
        "stage",
        "status",
        "total_assets",
        "assets_processed",
        "assets_skipped",
        "findings_count",
        "percentage",
        "last_updated",
    }
    for event in events:
        assert set(event) == allowed
        for key, value in event.items():
            if key in ("scan_id", "stage", "status", "last_updated"):
                assert isinstance(value, str)
            else:
                assert value is None or isinstance(value, int | float)
        json.dumps(event)
    # The model has no free-text field that could carry a value, key or credential.
    from dataclasses import fields

    from backend.orchestrator.progress import ScanProgress

    types = {f.name: f.type for f in fields(ScanProgress)}
    assert all("str" not in str(t) or k == "scan_id" for k, t in types.items())


def test_clock_is_injectable() -> None:
    times = iter([datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=i) for i in range(5)])
    t = ProgressTracker(SCAN, clock=lambda: next(times))
    assert t.update(assets_processed=1).last_updated == datetime(2026, 1, 1, 0, 0, 1, tzinfo=UTC)
