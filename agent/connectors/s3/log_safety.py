"""Keep AWS SDK logs from exposing S3 object keys, even with explicit DEBUG logging.

**Problem.** At DEBUG level, ``botocore`` logs request parameters (including ``Key``),
endpoint resolution details and full response bodies (a ``ListObjectsV2`` response
lists every key). ``urllib3`` logs every request line (``GET /<object key> HTTP/1.1``)
and retry URLs, some of them at WARNING. Object keys can contain personal data such as
``customers/9876543210/kyc.csv``.

Two layers, applied by :class:`S3Connector` unless
``S3ConnectorConfig.protect_sdk_debug_logs`` is ``False``:

1. **Redaction filter** (:class:`SdkLogRedactionFilter`), which holds whatever log level
   anyone configures. It is attached to every logger in :data:`REDACTED_LOGGER_PREFIXES`
   (``botocore.*``, ``boto3.*``, ``s3transfer.*``, ``urllib3.connectionpool``,
   ``urllib3.util.retry``):

   * **DEBUG (and lower) records** keep their logger name, level and timestamp, but
     their message is replaced with :data:`REDACTED_DEBUG_MESSAGE`. Arguments,
     exception text and stack information are dropped. botocore's DEBUG payloads
     (parameters, headers, XML bodies) are too varied to scrub reliably, so they are
     never emitted. This applies **even when DEBUG was configured explicitly** on these
     loggers or on the root logger.
   * **INFO and higher records** are kept. Any object key or prefix this agent process
     has used (raw or URL-encoded) is replaced with its ``key_ref`` fingerprint.

   The filter is re-attached before every connector operation, so loggers botocore
   creates lazily are covered too. It is idempotent: one filter instance per logger.

2. **Level default** (cost and noise only). ``botocore`` and ``urllib3.connectionpool``
   are set to ``INFO`` while their level is ``NOTSET``; explicit levels are respected.

Not touched: the root logger, handlers, formatters, other ``urllib3`` loggers and
unrelated libraries. Other code in the same process that uses these SDK loggers also
gets redacted DEBUG output; that is deliberate in a process that handles personal data.
When protection is disabled through configuration, none of this applies (documented
opt-out for local debugging with synthetic data only).
"""

import logging
from collections import OrderedDict
from typing import Final
from urllib.parse import quote

from agent.connectors.s3.models import key_ref

logger = logging.getLogger(__name__)

SDK_LOGGERS_WITH_REQUEST_DETAILS: Final = ("botocore", "urllib3.connectionpool")
REDACTED_LOGGER_PREFIXES: Final = (
    "botocore",
    "boto3",
    "s3transfer",
    "urllib3.connectionpool",
    "urllib3.util.retry",
)
PROTECTED_LEVEL: Final = logging.INFO
REDACTED_DEBUG_MESSAGE: Final = (
    "[AWS SDK debug output redacted by the DPDPA agent: it can contain S3 object keys]"
)
MAX_REMEMBERED_KEYS: Final = 4096


class SdkLogRedactionFilter(logging.Filter):
    """Redacts SDK log records; see the module docstring."""

    def __init__(self) -> None:
        super().__init__()
        self._keys: OrderedDict[str, str] = OrderedDict()

    def remember(self, key: str) -> None:
        """Register an object key (or prefix) to scrub from INFO+ records."""
        if not key:
            return
        replacement = key_ref(key)
        for form in {key, quote(key, safe="/~"), quote(key, safe="")}:
            self._keys[form] = replacement
            self._keys.move_to_end(form)
        while len(self._keys) > MAX_REMEMBERED_KEYS:
            self._keys.popitem(last=False)

    def _scrub(self, text: str) -> str:
        # Longest first, so a key is replaced before any prefix of it.
        for form in sorted(self._keys, key=len, reverse=True):
            if form in text:
                text = text.replace(form, self._keys[form])
        return text

    def filter(self, record: logging.LogRecord) -> bool:
        if record.levelno < logging.INFO:
            record.msg = REDACTED_DEBUG_MESSAGE
            record.args = None
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
            return True
        if self._keys:
            try:
                message = record.getMessage()
            except (TypeError, ValueError):
                message = str(record.msg)
            scrubbed = self._scrub(message)
            if scrubbed != message:
                record.msg = scrubbed
                record.args = None
            if record.exc_text:
                record.exc_text = self._scrub(record.exc_text)
        return True


REDACTOR: Final = SdkLogRedactionFilter()

_warned: set[str] = set()


def _protected_logger_names() -> list[str]:
    existing = list(logging.root.manager.loggerDict)
    names: set[str] = set(REDACTED_LOGGER_PREFIXES)
    for prefix in REDACTED_LOGGER_PREFIXES:
        names.update(n for n in existing if n.startswith(prefix + "."))
    return sorted(names)


def _explicit_debug_loggers(prefix: str) -> list[str]:
    """Names of ``prefix`` or its descendants with an explicit level of DEBUG or lower."""
    names = [prefix] + [
        n for n in list(logging.root.manager.loggerDict) if n.startswith(prefix + ".")
    ]
    found = []
    for name in names:
        lg = logging.getLogger(name)
        if lg.level != logging.NOTSET and lg.level <= logging.DEBUG:
            found.append(name)
    return found


def attach_redaction_filter() -> int:
    """Attach :data:`REDACTOR` to every protected logger that lacks it. Returns the
    number of loggers newly covered (0 when nothing changed)."""
    added = 0
    for name in _protected_logger_names():
        lg = logging.getLogger(name)
        if REDACTOR not in lg.filters:
            lg.addFilter(REDACTOR)
            added += 1
    return added


def protect_sdk_debug_logs() -> list[str]:
    """Apply both layers. Returns the names of loggers whose *level* was changed."""
    attach_redaction_filter()
    changed: list[str] = []
    for name in SDK_LOGGERS_WITH_REQUEST_DETAILS:
        lg = logging.getLogger(name)
        if lg.level == logging.NOTSET:
            lg.setLevel(PROTECTED_LEVEL)
            changed.append(name)
        for explicit in _explicit_debug_loggers(name):
            if explicit not in _warned:
                _warned.add(explicit)
                logger.warning(
                    "Logger %r is explicitly set to DEBUG; its AWS SDK debug output is "
                    "redacted because it can contain S3 object keys.",
                    explicit,
                )
    return changed


def remember_object_key(key: str) -> None:
    """Register a key or prefix for scrubbing (see ``SdkLogRedactionFilter.remember``)."""
    REDACTOR.remember(key)
