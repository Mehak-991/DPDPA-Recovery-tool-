"""In-memory fake of the Core's agent API for runtime unit tests. SYNTHETIC data only.

``FakeCore`` implements the runtime's ``Transport`` protocol and answers with the same
JSON shapes as ``backend/api/v1/agent_channel.py``. Failures can be queued per action:
an ``int`` status (with an optional error code) or ``NETWORK`` for a transport error.
"""

import json
import threading
import uuid
from collections import defaultdict, deque
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from agent.runtime.transport import HttpResponse, TransportError

NETWORK = "network"
AGENT_ID = uuid.UUID("5b7e2f90-3c1d-4a8e-b6f4-9d2c0e1a7b33")


def task_json(
    task_id: uuid.UUID,
    *,
    task_type: str = "discover_assets",
    status: str = "claimed",
    source_type: str = "postgresql",
    source_id: uuid.UUID | None = None,
    parameters: Mapping[str, Any] | None = None,
    attempt_count: int = 0,
) -> dict[str, Any]:
    now = datetime.now(UTC)
    return {
        "id": str(task_id),
        "scan_id": str(uuid.uuid4()),
        "source_id": str(source_id or uuid.uuid4()),
        "source_type": source_type,
        "task_type": task_type,
        "status": status,
        "priority": 50,
        "attempt_count": attempt_count,
        "max_attempts": 3,
        "retry_eligible": False,
        "held": True,
        "reserved": False,
        "created_at": now.isoformat(),
        "updated_at": now.isoformat(),
        "claimed_at": now.isoformat(),
        "started_at": None,
        "completed_at": None,
        "next_retry_at": None,
        "lease_expires_at": (now + timedelta(seconds=300)).isoformat(),
        "failure_category": None,
        "failure_code": None,
        "parameter_keys": sorted(parameters or {}),
        "parameters": dict(parameters or {}),
    }


class FakeCore:
    def __init__(self) -> None:
        self.queue: deque[dict[str, Any]] = deque()
        """Tasks handed out by claim-next, in order."""
        self.tasks: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, str | None, Any]] = []
        self.failures: dict[str, deque[Any]] = defaultdict(deque)
        self.always_fail: dict[str, Any] = {}
        self.lock = threading.Lock()
        self.staged: dict[tuple[str, int], dict[str, Any]] = {}
        """Uploaded assets by task and attempt."""

    # -------------------------------------------------------------- set-up

    def offer(self, task: dict[str, Any]) -> dict[str, Any]:
        self.queue.append(task)
        return task

    def fail(self, action: str, *outcomes: Any) -> None:
        self.failures[action].extend(outcomes)

    def actions(self, task_id: Any = None) -> list[str]:
        wanted = str(task_id) if task_id is not None else None
        return [a for a, t, _ in self.calls if wanted is None or t == wanted]

    def bodies(self, action: str) -> list[Any]:
        return [b for a, _, b in self.calls if a == action]

    # -------------------------------------------------------------- transport

    @staticmethod
    def _error(status: int, code: str | None) -> HttpResponse:
        body = {"error": {"code": code or "error", "message": "x", "request_id": None}}
        return HttpResponse(status, json.dumps(body).encode())

    @staticmethod
    def _ok(data: Any) -> HttpResponse:
        return HttpResponse(200, json.dumps(data).encode())

    def request(self, method: str, path: str, body: bytes | None) -> HttpResponse:
        assert method == "POST" and path.startswith("/api/v1/agent/")
        parts = path.removeprefix("/api/v1/agent/").split("/")
        payload = json.loads(body) if body else None
        if parts[0] == "tasks" and len(parts) >= 3:
            task_id: str | None = parts[1]
            action = "/".join(parts[2:])  # "assets/complete"
        else:
            task_id = None
            action = parts[-1]
        with self.lock:
            self.calls.append((action, task_id, payload))
            outcome = None
            if self.failures[action]:
                outcome = self.failures[action].popleft()
            elif action in self.always_fail:
                outcome = self.always_fail[action]
        if outcome == NETWORK:
            raise TransportError("ConnectionRefusedError")
        if outcome is not None:
            status, code = outcome if isinstance(outcome, tuple) else (outcome, None)
            return self._error(status, code)
        return self._handle(action, task_id, payload)

    def _handle(self, action: str, task_id: str | None, payload: Any) -> HttpResponse:
        now = datetime.now(UTC).isoformat()
        if action == "check-in":
            return self._ok(
                {
                    "agent_id": str(AGENT_ID),
                    "name": "agent",
                    "registration_status": "approved",
                    "operational_status": "active",
                    "cert_not_after": now,
                    "last_seen_at": now,
                    "server_time": now,
                    "heartbeat_interval_seconds": 1,
                }
            )
        if action == "heartbeat":
            return self._ok({"ack": True, "server_time": now})
        if action == "claim-next":
            if not self.queue:
                return self._ok({"task": None})
            task = self.queue.popleft()
            self.tasks[task["id"]] = task
            return self._ok({"task": task})
        assert task_id is not None
        task = self.tasks.get(task_id)
        if task is None:
            return self._error(404, "task_not_found")
        if action == "start":
            task["status"] = "running"
            task["attempt_count"] += 1
        elif action == "release":
            task["status"] = "pending"
        elif action == "status":
            task["status"] = payload["status"]
        elif action == "assets":
            staged = self.staged.setdefault((task_id, payload["attempt"]), {})
            staged.update({a["path"]: a for a in payload["assets"]})
            return self._ok({"received": len(payload["assets"]), "staged": len(staged)})
        elif action == "assets/complete":
            staged = self.staged.get((task_id, payload["attempt"]), {})
            if payload["asset_count"] != len(staged):
                return self._error(409, "asset_count_mismatch")
            task["status"] = "completed"
        return self._ok({"task": task, "changed": True})
