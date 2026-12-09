"""AWS SDK DEBUG-log protection tests. SYNTHETIC object keys only.

Every test starts with the SDK loggers in their default (``NOTSET``) state and restores
the previous logging configuration afterwards, so no global state leaks between tests.
"""

import logging
from collections.abc import Iterator

import pytest

from agent.connectors.s3 import (
    DEFAULT_MAX_OBJECT_BYTES,
    S3Connector,
    S3ConnectorConfig,
    key_ref,
    log_safety,
)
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
    saved = {lg.name: (lg.level, lg.disabled, list(lg.filters)) for lg in loggers}
    root_level = logging.getLogger().level
    saved_warned = set(log_safety._warned)
    saved_keys = log_safety.REDACTOR._keys.copy()
    for lg in loggers:
        lg.disabled = False
        lg.removeFilter(log_safety.REDACTOR)
        if lg.name in WATCHED:
            lg.setLevel(logging.NOTSET)
    log_safety._warned.clear()
    log_safety.REDACTOR._keys.clear()
    yield
    for lg in _sdk_and_agent_loggers():
        level, disabled, filters = saved.get(lg.name, (logging.NOTSET, False, []))
        lg.setLevel(level)
        lg.disabled = disabled
        lg.filters = filters
    logging.getLogger().setLevel(root_level)
    log_safety._warned.clear()
    log_safety._warned.update(saved_warned)
    log_safety.REDACTOR._keys.clear()
    log_safety.REDACTOR._keys.update(saved_keys)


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
    assert logging.getLogger("botocore").level == logging.DEBUG  # level kept; output redacted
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


# --------------------------------------------------------------------------- explicit DEBUG


def _assert_redacted_and_no_leak(caplog: pytest.LogCaptureFixture, source: str) -> None:
    sdk = [r for r in caplog.records if r.name.split(".")[0] in ("botocore", "urllib3")]
    assert sdk, f"expected {source} records to still be emitted"
    if _leaks(caplog.text):
        pytest.fail(f"object key leaked through explicitly configured {source}", pytrace=False)
    assert any(r.getMessage() == log_safety.REDACTED_DEBUG_MESSAGE for r in sdk)


@pytest.mark.parametrize(
    "explicit_logger", ["botocore", "botocore.endpoint", "botocore.hooks", "botocore.regions"]
)
def test_explicit_botocore_debug_cannot_expose_keys(
    explicit_logger: str, caplog: pytest.LogCaptureFixture
) -> None:
    logging.getLogger(explicit_logger).setLevel(logging.DEBUG)
    logging.getLogger("botocore").setLevel(logging.DEBUG)
    with caplog.at_level(logging.DEBUG):
        _sample_with_sentinel_key(protect=True)
    assert logging.getLogger(explicit_logger).level == logging.DEBUG  # not overridden
    _assert_redacted_and_no_leak(caplog, explicit_logger)


def test_explicit_debug_on_root_and_every_sdk_logger(caplog: pytest.LogCaptureFixture) -> None:
    for name in ("botocore", "urllib3", "urllib3.connectionpool", "boto3"):
        logging.getLogger(name).setLevel(logging.DEBUG)
    with caplog.at_level(logging.DEBUG):
        _sample_with_sentinel_key(protect=True)
        # A urllib3 request line, as emitted for a real HTTP call:
        logging.getLogger("urllib3.connectionpool").debug(
            '%s://%s:%s "%s %s %s" %s',
            "https",
            "bucket.s3.amazonaws.com",
            443,
            "GET",
            "/" + SENTINEL_KEY,
            "HTTP/1.1",
            200,
        )
    _assert_redacted_and_no_leak(caplog, "root + SDK DEBUG")


def test_listing_response_bodies_are_redacted(caplog: pytest.LogCaptureFixture) -> None:
    logging.getLogger("botocore").setLevel(logging.DEBUG)
    with caplog.at_level(logging.DEBUG), stubbed() as (connector, stubber, _):
        stubber.add_response(
            "list_objects_v2",
            {"IsTruncated": False, "Contents": [{"Key": SENTINEL_KEY, "Size": 1}]},
        )
        connector.list_assets()
    _assert_redacted_and_no_leak(caplog, "botocore listing DEBUG")


def test_info_and_warning_records_are_kept_with_known_keys_scrubbed(
    caplog: pytest.LogCaptureFixture,
) -> None:
    _sample_with_sentinel_key(protect=True)  # the connector has now used SENTINEL_KEY
    pool = logging.getLogger("urllib3.connectionpool")
    from urllib.parse import quote

    with caplog.at_level(logging.INFO):
        pool.warning("Retrying after connection broken: %s", "/" + quote(SENTINEL_KEY))
        pool.warning("Retrying after timeout: %s", "/" + SENTINEL_KEY)
        logging.getLogger("botocore.credentials").info(
            "Found credentials in environment variables."
        )
    messages = [r.getMessage() for r in caplog.records]
    assert "Found credentials in environment variables." in messages  # safe INFO unchanged
    assert sum(key_ref(SENTINEL_KEY) in m for m in messages) == 2  # keys -> fingerprints
    if _leaks(caplog.text):
        pytest.fail("object key leaked through an INFO/WARNING SDK record", pytrace=False)


def test_lazily_created_sdk_loggers_are_covered(caplog: pytest.LogCaptureFixture) -> None:
    data = b"a\n1\n"
    with stubbed() as (connector, stubber, _):
        late = logging.getLogger("botocore.zz_created_after_connector")
        late.setLevel(logging.DEBUG)
        assert log_safety.REDACTOR not in late.filters
        expect_get(stubber, SENTINEL_KEY, DEFAULT_MAX_OBJECT_BYTES, get_object_response(data))
        connector.sample(asset(SENTINEL_KEY, len(data)))  # re-attaches before the call
        assert log_safety.REDACTOR in late.filters
        with caplog.at_level(logging.DEBUG):
            late.debug("params: %s", {"Key": SENTINEL_KEY})
    assert caplog.records[-1].getMessage() == log_safety.REDACTED_DEBUG_MESSAGE
    assert not _leaks(caplog.text)


def test_redaction_drops_exception_text_and_args() -> None:
    record = logging.LogRecord(
        "botocore.endpoint", logging.DEBUG, __file__, 1, "Key=%s", (SENTINEL_KEY,), None
    )
    record.exc_text = f"Traceback ... {SENTINEL_KEY}"
    assert log_safety.REDACTOR.filter(record) is True  # kept, not dropped
    assert record.getMessage() == log_safety.REDACTED_DEBUG_MESSAGE
    assert record.args is None and record.exc_text is None


def test_filter_attached_once_and_agent_logs_untouched() -> None:
    protect_sdk_debug_logs()
    protect_sdk_debug_logs()
    for name in ("botocore", "botocore.endpoint", "urllib3.connectionpool", "boto3"):
        filters = logging.getLogger(name).filters
        assert filters.count(log_safety.REDACTOR) == 1, name
    assert log_safety.REDACTOR not in logging.getLogger("agent.connectors.s3.connector").filters
    assert log_safety.REDACTOR not in logging.getLogger().filters
    assert log_safety.REDACTOR not in logging.getLogger("urllib3").filters
