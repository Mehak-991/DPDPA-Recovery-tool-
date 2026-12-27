"""API responses carry UTC timestamps, whatever time zone the database session uses."""

import inspect
from datetime import UTC, datetime, timedelta, timezone
from typing import get_type_hints

import pytest
from pydantic import BaseModel, TypeAdapter, ValidationError

from backend.api.v1 import agent_channel, agents, assets, schemas
from backend.api.v1.schemas import UtcDatetime

INDIA = timezone(timedelta(hours=5, minutes=30))
REQUEST_MODELS = {agent_channel.DiscoveredAsset}


def test_another_offset_becomes_the_same_moment_in_utc() -> None:
    adapter: TypeAdapter[datetime] = TypeAdapter(UtcDatetime)
    local = datetime(2026, 12, 27, 21, 36, 7, tzinfo=INDIA)
    value = adapter.validate_python(local)
    assert value == local and value.tzinfo is UTC
    assert adapter.dump_json(value) == b'"2026-12-27T16:06:07Z"'


def test_a_time_without_a_zone_is_still_refused() -> None:
    adapter: TypeAdapter[datetime] = TypeAdapter(UtcDatetime)
    with pytest.raises(ValidationError):
        adapter.validate_python(datetime(2026, 12, 27, 21, 36, 7))


def test_every_response_timestamp_is_utc() -> None:
    models = {
        model
        for module in (agent_channel, agents, assets, schemas)
        for _, model in inspect.getmembers(module, inspect.isclass)
        if issubclass(model, BaseModel) and model not in REQUEST_MODELS
    }
    timestamps = {
        f"{model.__name__}.{name}": hint
        for model in models
        for name, hint in get_type_hints(model, include_extras=True).items()
        if "datetime" in str(hint).lower()
    }
    assert {"ScanResponse.created_at", "AssetResponse.last_seen_at"} <= set(timestamps)
    wrong = {k for k, hint in timestamps.items() if hint not in (UtcDatetime, UtcDatetime | None)}
    assert not wrong
