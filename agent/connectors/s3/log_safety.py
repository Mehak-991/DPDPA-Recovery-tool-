"""Keep AWS SDK DEBUG logs from exposing S3 object keys, with minimal side effects.

**Problem.** At DEBUG level, ``botocore`` logs request parameters (including ``Key``)
and endpoint resolution details, and ``urllib3.connectionpool`` logs every request line
(``GET /<object key> HTTP/1.1``). If an operator enables DEBUG on the root logger, these
SDK loggers inherit it and object keys, which can contain personal data such as
``customers/9876543210/kyc.csv``, reach the logs.

**Policy** (:func:`protect_sdk_debug_logs`), applied by :class:`S3Connector` unless
``S3ConnectorConfig.protect_sdk_debug_logs`` is ``False``:

* Only the two loggers known to print request details are touched:
  :data:`SDK_LOGGERS_WITH_REQUEST_DETAILS`. Other ``urllib3`` loggers, ``boto3``, the root
  logger and all handlers are left alone.
* A logger is changed only while its level is ``NOTSET`` (inherited). It is set to
  ``INFO``, which suppresses DEBUG records only. INFO and WARNING records still flow
  as before.
* A level configured explicitly (on the logger or on any of its descendants, such as
  ``botocore.endpoint``) is **respected**. If that explicit level is DEBUG or lower, the
  agent logs a one-time warning naming the logger (never a key) so the operator knows
  object keys may be logged.
* The call is idempotent.
"""

import logging
from typing import Final

logger = logging.getLogger(__name__)

SDK_LOGGERS_WITH_REQUEST_DETAILS: Final = ("botocore", "urllib3.connectionpool")
PROTECTED_LEVEL: Final = logging.INFO

_warned: set[str] = set()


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


def protect_sdk_debug_logs() -> list[str]:
    """Apply the policy above. Returns the names of loggers whose level was changed."""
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
                    "Logger %r is explicitly set to DEBUG; AWS SDK debug output can include "
                    "S3 object keys. Disable it in production.",
                    explicit,
                )
    return changed
