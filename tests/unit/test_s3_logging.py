"""AWS SDK DEBUG-log protection tests. SYNTHETIC object keys only.

Every test starts with the SDK loggers in their default (``NOTSET``) state and restores
the previous logging configuration afterwards, so no global state leaks between tests.
"""

import logging
from collections.abc import Iterator

import pytest

from agent.connectors.s3 import DEFAULT_MAX_OBJECT_BYTES, S3Connector, S3ConnectorConfig, log_safety
from agent.connectors.s3.log_safety import (
    PROTECTED_LEVEL,
    SDK_LOGGERS_WITH_REQUEST_DETAILS,
    protect_sdk_debug_logs,
)
from tests.unit.s3_stubs import BUCKET, asset, expect_get, get_object_response, raw_client, stubbed

SENTINEL_KEY = "customers/9876543210/kyc-zq7sentinel.csv"
KEY_FRAGMENTS = ("9876543210", "zq7sentinel", "customers/")
WATCHED = ("botocore", "botocore.endpoint", "urllib3", "urllib3.connectionpool", "boto3")


def _sdk_and_agent_loggers() -> list[logging.Logger]:
    names = set(WATCHED) | {
        n
        for n in logging.root.manager.loggerDict
        if n.startswith(("agent", "botocore", "urllib3", "boto3"))
    }
    return [logging.getLogger(n) for n in sorted(names)]


@pytest.fixture(autouse=True)
def clean_logging() -> Iterator[None]:
    """Default logging state per test: SDK loggers NOTSET and enabled.

    Alembic's ``fileConfig`` (run by the integration fixtures earlier in a full session)
    *disables* every logger that already exists, including botocore's, so both the
    ``level`` and the ``disabled`` flag are reset here and restored afterwards.
    """
    loggers = _sdk_and_agent_loggers()
    saved = {lg.name: (lg.level, lg.disabled) for lg in loggers}
    root_level = logging.getLogger().level
    saved_warned = set(log_safety._warned)
    for lg in loggers:
        lg.disabled = False
        if lg.name in WATCHED:
            lg.setLevel(logging.NOTSET)
    log_safety._warned.clear()
    yield
    for lg in _sdk_and_agent_loggers():
        level, disabled = saved.get(lg.name, (logging.NOTSET, False))
        lg.setLevel(level)
        lg.disabled = disabled
    logging.getLogger().setLevel(root_level)
    log_safety._warned.clear()
    log_safety._warned.update(saved_warned)


def _sample_with_sentinel_key(protect: bool) -> None:
    data = b"a,b\n1,2\n"
    with stubbed(protect_sdk_debug_logs=protect) as (connector, stubber, _):
        expect_get(stubber, SENTINEL_KEY, DEFAULT_MAX_OBJECT_BYTES, get_object_response(data))
        connector.sample(asset(SENTINEL_KEY, len(data)))


def _leaks(text: str) -> bool:
    return any(fragment in text for fragment in KEY_FRAGMENTS)


def test_root_debug_does_not_leak_object_keys(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.DEBUG):  # root logger at DEBUG
        assert logging.getLogger("botocore").getEffectiveLevel() == logging.DEBUG
        _sample_with_sentinel_key(protect=True)
    assert caplog.records  # the agent's own metadata logs are still emitted
    if _leaks(caplog.text):
        pytest.fail("object key leaked into DEBUG logs", pytrace=False)
    assert logging.getLogger("botocore").level == PROTECTED_LEVEL
    assert logging.getLogger("urllib3.connectionpool").level == PROTECTED_LEVEL


def test_negative_control_unprotected_sdk_logs_do_leak(caplog: pytest.LogCaptureFixture) -> None:
    # Proves both the risk and the sensitivity of the test above.
    with caplog.at_level(logging.DEBUG):
        _sample_with_sentinel_key(protect=False)
    assert _leaks(caplog.text)
    assert logging.getLogger("botocore").level == logging.NOTSET  # opt-out: untouched


def test_only_request_detail_loggers_are_changed() -> None:
    root_before = logging.getLogger().level
    changed = protect_sdk_debug_logs()
    assert changed == list(SDK_LOGGERS_WITH_REQUEST_DETAILS)
    # No wider side effects: parent / sibling / root loggers keep their levels.
    assert logging.getLogger("urllib3").level == logging.NOTSET
    assert logging.getLogger("boto3").level == logging.NOTSET
    assert logging.getLogger().level == root_before
    # Only DEBUG is suppressed; INFO and above still pass.
    assert logging.getLogger("botocore").isEnabledFor(logging.INFO)
    assert not logging.getLogger("botocore").isEnabledFor(logging.DEBUG)


def test_idempotent() -> None:
    assert protect_sdk_debug_logs() != []
    assert protect_sdk_debug_logs() == []


@pytest.mark.parametrize("level", [logging.INFO, logging.WARNING, logging.ERROR])
def test_explicitly_configured_sdk_levels_are_respected(
    level: int, caplog: pytest.LogCaptureFixture
) -> None:
    logging.getLogger("botocore").setLevel(level)
    logging.getLogger("urllib3.connectionpool").setLevel(level)
    with caplog.at_level(logging.DEBUG):
        S3Connector(S3ConnectorConfig(bucket=BUCKET), raw_client())
    assert logging.getLogger("botocore").level == level
    assert logging.getLogger("urllib3.connectionpool").level == level
    assert not [r for r in caplog.records if r.name == log_safety.__name__]


def test_explicit_debug_is_respected_with_a_one_time_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    logging.getLogger("botocore").setLevel(logging.DEBUG)
    with caplog.at_level(logging.DEBUG):
        S3Connector(S3ConnectorConfig(bucket=BUCKET), raw_client())
        S3Connector(S3ConnectorConfig(bucket=BUCKET), raw_client())
    assert logging.getLogger("botocore").level == logging.DEBUG  # operator's choice kept
    warnings = [r for r in caplog.records if r.name == log_safety.__name__]
    assert len(warnings) == 1 and warnings[0].levelno == logging.WARNING
    assert "'botocore'" in warnings[0].getMessage()


def test_explicit_debug_on_a_child_logger_is_reported(caplog: pytest.LogCaptureFixture) -> None:
    logging.getLogger("botocore.endpoint").setLevel(logging.DEBUG)
    with caplog.at_level(logging.WARNING, logger=log_safety.__name__):
        protect_sdk_debug_logs()
    assert logging.getLogger("botocore").level == PROTECTED_LEVEL  # parent still protected
    assert logging.getLogger("botocore.endpoint").level == logging.DEBUG  # child respected
    assert any("'botocore.endpoint'" in r.getMessage() for r in caplog.records)


def test_opt_out_leaves_logging_untouched() -> None:
    S3Connector(S3ConnectorConfig(bucket=BUCKET, protect_sdk_debug_logs=False), raw_client())
    for name in SDK_LOGGERS_WITH_REQUEST_DETAILS:
        assert logging.getLogger(name).level == logging.NOTSET


def test_creating_a_client_wrapper_has_no_logging_side_effect() -> None:
    from agent.connectors.s3 import ReadOnlyS3Client

    ReadOnlyS3Client(raw_client())
    for name in SDK_LOGGERS_WITH_REQUEST_DETAILS:
        assert logging.getLogger(name).level == logging.NOTSET


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("false", False), ("0", False), ("off", False), ("true", True), ("1", True), ("", True)],
)
def test_protection_flag_from_env(raw: str, expected: bool) -> None:
    cfg = S3ConnectorConfig.from_env({"S3_BUCKET": BUCKET, "S3_PROTECT_SDK_DEBUG_LOGS": raw})
    assert cfg.protect_sdk_debug_logs is expected
