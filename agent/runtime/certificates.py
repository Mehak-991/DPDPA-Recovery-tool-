"""Client certificate validity check at start-up (Day 17).

The agent refuses to start with a client certificate that is expired or not yet valid
(the Core would reject it anyway, after a confusing stream of TLS failures), and warns
when it expires within :data:`WARN_DAYS`. Only the certificate's validity dates are
read; nothing from it is logged except the number of days left.
"""

import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

from cryptography import x509

from agent.runtime.errors import RuntimeConfigurationError

logger = logging.getLogger(__name__)

WARN_DAYS: Final = 30
MAX_CERT_BYTES: Final = 1024 * 1024


def check_client_certificate(
    path: Path, *, now: Callable[[], datetime] = lambda: datetime.now(UTC)
) -> datetime:
    """Return the certificate's ``notAfter``; raise if it is not currently valid."""
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_CERT_BYTES + 1)
        if len(data) > MAX_CERT_BYTES:
            raise ValueError("too large")
        certificate = x509.load_pem_x509_certificate(data)
    except (OSError, ValueError):
        raise RuntimeConfigurationError(
            "DPDPA_AGENT_CLIENT_CERT is not a readable PEM certificate"
        ) from None
    current = now()
    not_before = certificate.not_valid_before_utc
    not_after = certificate.not_valid_after_utc
    if current < not_before:
        raise RuntimeConfigurationError("DPDPA_AGENT_CLIENT_CERT is not valid yet")
    if current >= not_after:
        raise RuntimeConfigurationError("DPDPA_AGENT_CLIENT_CERT has expired")
    left = not_after - current
    if left < timedelta(days=WARN_DAYS):
        logger.warning("The client certificate expires in %d day(s); renew it", left.days)
    return not_after
