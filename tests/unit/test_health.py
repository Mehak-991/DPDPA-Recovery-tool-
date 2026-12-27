"""``/health`` and ``/ready`` depend on the database (Day 19). No server needed: the
probe runs against stand-in engines; see also test_health_postgres.py."""

import threading
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.pool import StaticPool

from backend import __version__
from backend.api.health import UNAVAILABLE, DatabaseProbe, DatabaseStatus, get_database_probe
from backend.api.main import create_app
from backend.store.database import DatabaseNotConfiguredError

SENTINEL = "zz-secret-host-5550001234"
HEAD = frozenset({"rev2"})


class Clock:
    now = 0.0

    def __call__(self) -> float:
        return self.now


class StubEngine:
    """An engine whose connections fail, counting the attempts."""

    def __init__(self) -> None:
        self.attempts = 0

    def connect(self) -> Any:
        self.attempts += 1
        raise OperationalError(SENTINEL, None, Exception(SENTINEL))


def database(revision: str | None) -> Engine:
    engine = create_engine(
        "sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False}
    )
    if revision is not None:
        with engine.begin() as conn:
            conn.execute(text("CREATE TABLE alembic_version (version_num TEXT)"))
            conn.execute(text("INSERT INTO alembic_version VALUES (:r)"), {"r": revision})
    return engine


def client(probe: DatabaseProbe) -> TestClient:
    app = create_app()
    app.dependency_overrides[get_database_probe] = lambda: probe
    return TestClient(app)


def test_healthy_and_ready() -> None:
    c = client(DatabaseProbe(lambda: database("rev2"), heads=lambda: HEAD))
    response = c.get("/health")
    assert response.status_code == 200 and response.json() == {"status": "ok"}
    assert response.headers["Cache-Control"] == "no-store"
    response = c.get("/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "checks": {"database": "ok", "schema": "ok"}}


def test_database_outage_is_unhealthy_and_reveals_nothing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    c = client(DatabaseProbe(lambda: StubEngine(), heads=lambda: HEAD))  # type: ignore[arg-type, return-value]
    health, ready = c.get("/health"), c.get("/ready")
    assert health.status_code == 503 and health.json() == {"status": "unavailable"}
    assert ready.status_code == 503
    assert ready.json() == {
        "status": "not_ready",
        "checks": {"database": "unavailable", "schema": "unknown"},
    }
    assert "OperationalError" in caplog.text
    assert SENTINEL not in health.text + ready.text + caplog.text


def test_missing_database_url_is_unhealthy() -> None:
    def unconfigured() -> Engine:
        raise DatabaseNotConfiguredError("x")

    assert client(DatabaseProbe(unconfigured)).get("/health").status_code == 503


def test_unmigrated_schema_is_healthy_but_not_ready() -> None:
    c = client(DatabaseProbe(lambda: database("rev1"), heads=lambda: HEAD))
    assert c.get("/health").status_code == 200
    response = c.get("/ready")
    assert response.status_code == 503
    assert response.json()["checks"] == {"database": "ok", "schema": "outdated"}


def test_recovery_is_noticed_after_the_ttl_and_load_is_bounded(
    caplog: pytest.LogCaptureFixture,
) -> None:
    clock, broken = Clock(), StubEngine()
    probe = DatabaseProbe(lambda: broken, heads=lambda: HEAD, monotonic=clock)  # type: ignore[arg-type, return-value]
    for _ in range(50):
        assert probe.check() == UNAVAILABLE
    assert broken.attempts == 1  # callers cannot turn health checks into database load
    probe._engine = database("rev2")
    assert probe.check() == UNAVAILABLE
    clock.now = 2.5
    assert probe.check() == DatabaseStatus("ok", "ok")
    assert len(caplog.records) == 1  # changes only: the outage (recovery is INFO)


def test_a_hanging_probe_does_not_block_other_callers() -> None:
    clock, started, release = Clock(), threading.Event(), threading.Event()
    probe = DatabaseProbe(lambda: database("rev2"), heads=lambda: HEAD, monotonic=clock)
    assert probe.check().ready

    class Hanging:
        def connect(self) -> Any:
            started.set()
            release.wait(10)
            raise OperationalError("x", None, Exception("x"))

    probe._engine = Hanging()  # type: ignore[assignment]
    clock.now = 5.0
    worker = threading.Thread(target=probe.check)
    worker.start()
    try:
        assert started.wait(5)
        assert probe.check().ready  # the previous result, immediately
    finally:
        release.set()
        worker.join(5)
    assert probe.check() == UNAVAILABLE


def test_root_returns_service_metadata() -> None:
    response = TestClient(create_app()).get("/")
    assert response.status_code == 200
    body = response.json()
    assert body["version"] == __version__
    assert "name" in body
