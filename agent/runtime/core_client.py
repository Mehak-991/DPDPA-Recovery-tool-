"""Typed client for the Core's agent API (``/api/v1/agent``, Days 13-14 and 20).

The agent is identified only by its mTLS client certificate; no request carries an
agent id or tenant id. Responses are parsed strictly. Error responses become typed
exceptions that carry the Core's short error *code* only. Response bodies, which could
contain unexpected data, are never logged or kept on an exception.

=================  =====================================================  ===============
Status             Meaning for the agent                                  Exception
=================  =====================================================  ===============
401                Not (or no longer) an approved, active agent:          AgentUnauthorized
                   stop working
404                The task is not (or no longer) visible to this agent:  TaskGone
                   ownership lost
409                Transition refused (``task_lease_expired``,            TaskConflict
                   ``invalid_task_transition``, ...)
400 / 422          The request was invalid (an agent bug)                 CoreRequestRejected
5xx / network      Transient; retry later                                 CoreUnavailable
=================  =====================================================  ===============
"""

import json
import re
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Final

from agent.runtime.errors import FAILURE_CATEGORIES, safe_code
from agent.runtime.transport import MAX_RESPONSE_BYTES, Transport, TransportError

API: Final = "/api/v1/agent"
ASSET_BATCH_SIZE: Final = 500
"""The Core's limit per upload."""
_ERROR_CODE_RE: Final = re.compile(r"[a-z][a-z0-9_]{0,63}", re.ASCII)
_SOURCE_TYPE_RE: Final = re.compile(r"[a-z0-9_]{1,50}", re.ASCII)


class CoreError(Exception):
    """Base class; ``code`` is the Core's error code when it sent a valid one."""

    def __init__(self, message: str, *, status: int | None = None, code: str | None = None):
        super().__init__(message)
        self.status = status
        self.code = code


class CoreUnavailable(CoreError):
    """Network failure, timeout or a 5xx answer: transient."""


class AgentUnauthorized(CoreError):
    """401: the agent is unknown, inactive, revoked or its certificate was refused."""


class TaskGone(CoreError):
    """404: the task is not visible to this agent (for example after recovery)."""


class TaskConflict(CoreError):
    """409: the Core refused the transition; ``code`` says why."""


class CoreRequestRejected(CoreError):
    """400 / 422 or another unexpected 4xx."""


class CoreProtocolError(CoreError):
    """The Core answered with something this client cannot parse."""


@dataclass(frozen=True, slots=True)
class TaskInfo:
    """A task as the agent sees it. Parameter values are kept out of ``repr``."""

    task_id: uuid.UUID
    scan_id: uuid.UUID
    source_id: uuid.UUID
    source_type: str
    task_type: str
    status: str
    attempt_count: int
    max_attempts: int
    lease_expires_at: datetime | None
    parameters: Mapping[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True, slots=True)
class TaskAction:
    task: TaskInfo
    changed: bool


@dataclass(frozen=True, slots=True)
class AssetUpload:
    """Metadata of one asset, as sent to the Core. ``path`` must be safe
    (:mod:`agent.runtime.asset_names`)."""

    path: str = field(repr=False)
    asset_type: str
    size_bytes: int | None = None
    source_modified_at: datetime | None = None

    def body(self) -> dict[str, Any]:
        data: dict[str, Any] = {"path": self.path, "asset_type": self.asset_type}
        if self.size_bytes is not None:
            data["size_bytes"] = self.size_bytes
        if self.source_modified_at is not None:
            data["source_modified_at"] = self.source_modified_at.isoformat()
        return data


@dataclass(frozen=True, slots=True)
class CheckIn:
    agent_id: uuid.UUID
    heartbeat_interval_seconds: int
    server_time: datetime


def _uuid(value: Any) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except ValueError:
        raise CoreProtocolError("invalid id in Core response") from None


def _time(value: Any, *, optional: bool = False) -> datetime | None:
    if value is None and optional:
        return None
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        raise CoreProtocolError("invalid timestamp in Core response") from None
    if parsed.tzinfo is None:
        raise CoreProtocolError("naive timestamp in Core response")
    return parsed


def _int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CoreProtocolError("invalid number in Core response")
    return value


def _text(value: Any, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise CoreProtocolError("invalid value in Core response")
    return value


def parse_task(data: Any) -> TaskInfo:
    if not isinstance(data, dict):
        raise CoreProtocolError("task missing from Core response")
    params = data.get("parameters")
    try:
        lease = _time(data.get("lease_expires_at"), optional=True)
        return TaskInfo(
            task_id=_uuid(data["id"]),
            scan_id=_uuid(data["scan_id"]),
            source_id=_uuid(data["source_id"]),
            source_type=_text(data["source_type"], _SOURCE_TYPE_RE),
            task_type=_text(data["task_type"], _SOURCE_TYPE_RE),
            status=_text(data["status"], _SOURCE_TYPE_RE),
            attempt_count=_int(data["attempt_count"]),
            max_attempts=_int(data["max_attempts"]),
            lease_expires_at=lease,
            parameters=dict(params) if isinstance(params, dict) else {},
        )
    except KeyError:
        raise CoreProtocolError("incomplete task in Core response") from None


class CoreClient:
    def __init__(self, transport: Transport) -> None:
        self._transport = transport

    def __repr__(self) -> str:
        return "CoreClient()"

    # ------------------------------------------------------------------ plumbing

    def _call(self, path: str, body: Mapping[str, Any] | None = None) -> Any:
        payload = json.dumps(body).encode() if body is not None else None
        try:
            response = self._transport.request("POST", API + path, payload)
        except TransportError as exc:
            raise CoreUnavailable(f"Core unreachable ({exc.cause_type})") from None
        status = response.status
        if len(response.body) > MAX_RESPONSE_BYTES:
            raise CoreProtocolError("Core response too large", status=status)
        if 200 <= status < 300:
            try:
                return json.loads(response.body)
            except ValueError:
                raise CoreProtocolError("Core response is not JSON", status=status) from None
        code = self._error_code(response.body)
        message = f"Core answered {status}" + (f" ({code})" if code else "")
        if status == 401:
            raise AgentUnauthorized(message, status=status, code=code)
        if status == 404:
            raise TaskGone(message, status=status, code=code)
        if status == 409:
            raise TaskConflict(message, status=status, code=code)
        if status >= 500 or status == 429:
            raise CoreUnavailable(message, status=status, code=code)
        raise CoreRequestRejected(message, status=status, code=code)

    @staticmethod
    def _error_code(body: bytes) -> str | None:
        try:
            code = json.loads(body)["error"]["code"]
        except (ValueError, KeyError, TypeError):
            return None
        return code if isinstance(code, str) and _ERROR_CODE_RE.fullmatch(code) else None

    def _action(self, path: str, body: Mapping[str, Any] | None = None) -> TaskAction:
        data = self._call(path, body)
        if not isinstance(data, dict) or not isinstance(data.get("changed"), bool):
            raise CoreProtocolError("invalid task action response")
        return TaskAction(parse_task(data.get("task")), data["changed"])

    # ------------------------------------------------------------------ presence

    def check_in(self) -> CheckIn:
        data = self._call("/check-in")
        if not isinstance(data, dict):
            raise CoreProtocolError("invalid check-in response")
        try:
            server_time = _time(data["server_time"])
            if server_time is None:
                raise CoreProtocolError("incomplete check-in response")
            return CheckIn(
                agent_id=_uuid(data["agent_id"]),
                heartbeat_interval_seconds=_int(data["heartbeat_interval_seconds"]),
                server_time=server_time,
            )
        except KeyError:
            raise CoreProtocolError("incomplete check-in response") from None

    def heartbeat(self) -> None:
        data = self._call("/heartbeat")
        if not isinstance(data, dict) or data.get("ack") is not True:
            raise CoreProtocolError("invalid heartbeat response")

    # ------------------------------------------------------------------ tasks

    def claim_next(self, task_types: Iterable[str]) -> TaskInfo | None:
        types = sorted(set(task_types))
        if not types:
            return None
        data = self._call("/tasks/claim-next", {"task_types": types})
        if not isinstance(data, dict) or "task" not in data:
            raise CoreProtocolError("invalid claim response")
        return None if data["task"] is None else parse_task(data["task"])

    def start(self, task_id: uuid.UUID) -> TaskAction:
        return self._action(f"/tasks/{task_id}/start")

    def release(self, task_id: uuid.UUID) -> TaskAction:
        return self._action(f"/tasks/{task_id}/release")

    def extend_lease(self, task_id: uuid.UUID, duration_seconds: int) -> TaskAction:
        return self._action(f"/tasks/{task_id}/lease", {"duration_seconds": duration_seconds})

    def complete(self, task_id: uuid.UUID) -> TaskAction:
        return self._action(f"/tasks/{task_id}/status", {"status": "completed"})

    def send_assets(self, task_id: uuid.UUID, attempt: int, assets: Sequence[AssetUpload]) -> None:
        """Upload one batch of discovered assets (at most :data:`ASSET_BATCH_SIZE`)."""
        data = self._call(
            f"/tasks/{task_id}/assets",
            {"attempt": attempt, "assets": [a.body() for a in assets]},
        )
        if not isinstance(data, dict) or data.get("received") != len(assets):
            raise CoreProtocolError("invalid asset upload response")

    def complete_assets(
        self, task_id: uuid.UUID, attempt: int, asset_count: int, truncated: bool
    ) -> TaskAction:
        """Confirm the uploaded assets as the task's complete result."""
        return self._action(
            f"/tasks/{task_id}/assets/complete",
            {"attempt": attempt, "asset_count": asset_count, "truncated": truncated},
        )

    def fail(self, task_id: uuid.UUID, category: str, code: str | None) -> TaskAction:
        if category not in FAILURE_CATEGORIES:
            category = "internal"
        body: dict[str, Any] = {"status": "failed", "failure_category": category}
        if safe_code(code):
            body["failure_code"] = code
        return self._action(f"/tasks/{task_id}/status", body)
