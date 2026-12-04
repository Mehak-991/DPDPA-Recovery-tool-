"""Central, conservative masking of detected identifiers.

Every category is masked here, so masking is consistent everywhere. Rules:

* Only well-formed values are partially revealed; a malformed value is fully redacted
  (``[REDACTED]``). Partial masking of a value we do not understand could leak it.
* ``None`` and empty / whitespace-only input return ``None``.
* The output has a fixed length per category, so it does not reveal the original length
  (cards are 13-19 digits) or its separators.

==============  ======================  ========================================
Category        Example output          Revealed
==============  ======================  ========================================
aadhaar         ``XXXXXXXX1234``        last 4 digits (as on UIDAI masked Aadhaar)
card_number     ``XXXXXXXXXXXX1234``    last 4 digits (stricter than PCI's 6+4)
indian_mobile   ``XXXXXX1234``          last 4 digits; country prefix dropped
pan             ``XXXXXX234F``          last 4 characters
gstin           ``27XXXXXXXXXX1Z5``     state code + last 3 (entity no., Z, check)
ifsc            ``SBIN0XXXXXX``         bank code (identifies a bank, not a person)
email           ``t***@e***.com``       first char of local part and domain, TLD
==============  ======================  ========================================
"""

import re
from collections.abc import Callable
from typing import Final

from agent.classifier.categories import PIICategory
from agent.classifier.detectors.email import EMAIL_PATTERN
from agent.classifier.detectors.gstin import GSTIN_PATTERN
from agent.classifier.detectors.ifsc import IFSC_PATTERN
from agent.classifier.detectors.indian_mobile import INDIAN_MOBILE_PATTERN
from agent.classifier.detectors.pan import PAN_PATTERN
from agent.classifier.validators.aadhaar import normalize_aadhaar
from agent.classifier.validators.luhn import normalize_card_number

REDACTED: Final = "[REDACTED]"
MASK_CHAR: Final = "X"

_NON_DIGITS = re.compile(r"\D", re.ASCII)


def _last4(digits: str, hidden: int) -> str:
    return MASK_CHAR * hidden + digits[-4:]


def mask_aadhaar(value: str) -> str:
    digits = normalize_aadhaar(value)
    return REDACTED if digits is None else _last4(digits, 8)


def mask_card_number(value: str) -> str:
    digits = normalize_card_number(value)
    return REDACTED if digits is None else _last4(digits, 12)


def mask_indian_mobile(value: str) -> str:
    if INDIAN_MOBILE_PATTERN.fullmatch(value) is None:
        return REDACTED
    return _last4(_NON_DIGITS.sub("", value)[-10:], 6)


def mask_pan(value: str) -> str:
    if PAN_PATTERN.fullmatch(value) is None:
        return REDACTED
    return MASK_CHAR * 6 + value[-4:]


def mask_gstin(value: str) -> str:
    if GSTIN_PATTERN.fullmatch(value) is None:
        return REDACTED
    return value[:2] + MASK_CHAR * 10 + value[-3:]


def mask_ifsc(value: str) -> str:
    if IFSC_PATTERN.fullmatch(value) is None:
        return REDACTED
    return value[:5] + MASK_CHAR * 6


def mask_email(value: str) -> str:
    if EMAIL_PATTERN.fullmatch(value) is None:
        return REDACTED
    local, domain = value.rsplit("@", 1)
    tld = domain.rsplit(".", 1)[1]
    return f"{local[0]}***@{domain[0]}***.{tld}"


_MASKERS: Final[dict[PIICategory, Callable[[str], str]]] = {
    PIICategory.AADHAAR: mask_aadhaar,
    PIICategory.CARD_NUMBER: mask_card_number,
    PIICategory.INDIAN_MOBILE: mask_indian_mobile,
    PIICategory.PAN: mask_pan,
    PIICategory.GSTIN: mask_gstin,
    PIICategory.IFSC: mask_ifsc,
    PIICategory.EMAIL: mask_email,
}


def mask_value(category: PIICategory, value: str | None) -> str | None:
    """Return the masked form of ``value`` for ``category``.

    Returns ``None`` for ``None`` / empty / whitespace-only input, and ``REDACTED`` for
    non-string or malformed input or an unknown category. Never raises, logs or keeps
    the input.
    """
    if value is None:
        return None
    if not isinstance(value, str):
        return REDACTED
    if not value.strip():
        return None
    masker = _MASKERS.get(category)
    return REDACTED if masker is None else masker(value)
